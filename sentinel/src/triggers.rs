//! Your TriggerBook, kept as is, with one behavioural fix: a line that matches no pattern
//! is now IGNORED (it used to count as Weak, so every stream line inflated the counters
//! and filled the ring when patterns were placeholders).
use crate::config::{is_todo, TriggersConfig};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventClass {
    Weak,
    Strong,
    StateChange,
}

#[derive(Debug, Clone)]
pub struct TriggerBatch {
    pub weak_lines: Vec<String>,
    pub weak_count: u64,
    pub strong_count: u64,
    pub state_change_count: u64,
    pub dropped_weak_count: u64,
}

impl TriggerBatch {
    pub fn is_empty(&self) -> bool {
        self.weak_count == 0 && self.strong_count == 0 && self.state_change_count == 0
    }
}

pub struct TriggerBook {
    weak_cap: usize,
    weak_count: u64,
    strong_count: u64,
    state_change_count: u64,
    dropped_weak_count: u64,
    weak_ring: VecDeque<String>,
    strong_pending: bool,
    last_flush: Instant,
    last_snapshot: Instant,
}

impl TriggerBook {
    pub fn new(weak_cap: usize, now: Instant) -> Self {
        Self {
            weak_cap,
            weak_count: 0,
            strong_count: 0,
            state_change_count: 0,
            dropped_weak_count: 0,
            weak_ring: VecDeque::with_capacity(weak_cap),
            strong_pending: false,
            last_flush: now,
            last_snapshot: now,
        }
    }

    pub fn record(&mut self, class: EventClass, raw_line: Option<String>, escalate_strong: bool) {
        match class {
            EventClass::Weak => {
                self.weak_count += 1;
                if let Some(line) = raw_line {
                    if self.weak_ring.len() == self.weak_cap {
                        self.weak_ring.pop_front();
                        self.dropped_weak_count += 1;
                    }
                    self.weak_ring.push_back(line);
                }
            }
            EventClass::Strong => {
                self.strong_count += 1;
                self.strong_pending = true;
            }
            EventClass::StateChange => {
                self.state_change_count += 1;
                if escalate_strong {
                    self.strong_pending = true;
                }
            }
        }
    }

    pub fn take_if_ready(&mut self, now: Instant, cooldown_secs: u64) -> (Option<TriggerBatch>, bool) {
        let has_any = self.weak_count > 0 || self.strong_count > 0 || self.state_change_count > 0;
        if !has_any {
            return (None, false);
        }
        let elapsed = now.saturating_duration_since(self.last_flush).as_secs();
        if elapsed < cooldown_secs {
            return (None, false);
        }
        let batch = TriggerBatch {
            weak_lines: self.weak_ring.drain(..).collect(),
            weak_count: self.weak_count,
            strong_count: self.strong_count,
            state_change_count: self.state_change_count,
            dropped_weak_count: self.dropped_weak_count,
        };
        self.weak_count = 0;
        self.strong_count = 0;
        self.state_change_count = 0;
        self.dropped_weak_count = 0;
        self.last_flush = now;
        let snap_elapsed = now.saturating_duration_since(self.last_snapshot).as_secs();
        let need_heavy = self.strong_pending && snap_elapsed >= cooldown_secs;
        if need_heavy {
            self.strong_pending = false;
            self.last_snapshot = now;
        }
        (Some(batch), need_heavy)
    }
}

fn hit(lower: &str, pats: &[String]) -> bool {
    pats.iter().any(|p| {
        // placeholder check must run before lowercasing ("<TODO_" is upper case)
        !is_todo(p) && lower.contains(&p.trim().to_ascii_lowercase())
    })
}

pub fn classify_event_line(line: &str, rules: &TriggersConfig) -> Option<EventClass> {
    let lower = line.to_ascii_lowercase();
    if hit(&lower, &rules.ignore_patterns) {
        None
    } else if hit(&lower, &rules.strong_patterns) {
        Some(EventClass::Strong)
    } else if hit(&lower, &rules.weak_patterns) {
        Some(EventClass::Weak)
    } else {
        None
    }
}

pub fn should_escalate_fp(sample: &str, rules: &TriggersConfig) -> bool {
    hit(&sample.to_ascii_lowercase(), &rules.fp_escalate_patterns)
}

pub type SharedTriggers = Mutex<TriggerBook>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rules() -> TriggersConfig {
        TriggersConfig {
            weak_patterns: vec!["BIG_DATA_INFO".into(), "<TODO_X>".into()],
            strong_patterns: vec!["nitz".into()],
            fp_escalate_patterns: vec!["gsm.operator".into()],
            ignore_patterns: vec!["no changes".into()],
        }
    }

    #[test]
    fn strong_beats_weak_and_unmatched_is_ignored() {
        let r = rules();
        assert_eq!(classify_event_line("got NITZ and BIG_DATA_INFO", &r), Some(EventClass::Strong));
        assert_eq!(classify_event_line("big_data_info x", &r), Some(EventClass::Weak));
        assert_eq!(classify_event_line("random line", &r), None);
        assert_eq!(classify_event_line("got NITZ, no changes", &r), None); // ignore wins
        assert_eq!(classify_event_line("<TODO_X>", &r), None); // placeholders never match
    }

    #[test]
    fn cooldown_batches_and_heavy_once() {
        let t0 = Instant::now();
        let mut b = TriggerBook::new(2, t0);
        b.record(EventClass::Weak, Some("a".into()), false);
        b.record(EventClass::Weak, Some("b".into()), false);
        b.record(EventClass::Weak, Some("c".into()), false); // drops "a"
        b.record(EventClass::Strong, None, true);
        assert!(b.take_if_ready(t0 + Duration::from_secs(10), 60).0.is_none());
        let (batch, heavy) = b.take_if_ready(t0 + Duration::from_secs(61), 60);
        let batch = batch.unwrap();
        assert_eq!((batch.weak_count, batch.strong_count, batch.dropped_weak_count), (3, 1, 1));
        assert_eq!(batch.weak_lines, vec!["b", "c"]);
        assert!(heavy);
        assert!(b.take_if_ready(t0 + Duration::from_secs(200), 60).0.is_none()); // nothing new
    }
}
