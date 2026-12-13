//! Your TOML schema, unchanged, plus optional additive keys (all have defaults).
//! `<TODO_...>` or empty values mean "not configured": the engine skips that source
//! and records it once in a SESSION_START event.
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Clone)]
pub struct SentinelConfig {
    pub paths: PathsConfig,
    pub intervals: IntervalsConfig,
    pub channels: ChannelsConfig,
    pub sources: SourcesConfig,
    pub triggers: TriggersConfig,
    #[serde(default)]
    pub logcat: LogcatConfig,
    #[serde(default)]
    pub compression: crate::seal::Compression,
    /// feed label -> runner name. Built in: "sh", "none". Others ("adb", "native") are registered by the host.
    /// A feed with no entry uses the default shell runner.
    #[serde(default)]
    pub runners: std::collections::HashMap<String, String>,
    /// optional per-section collectors; when a list has live entries it replaces the single *_cmd
    #[serde(default)]
    pub items: Items,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct Items {
    #[serde(default)]
    pub snapshot: Vec<Item>,
    #[serde(default)]
    pub light: Vec<Item>,
    #[serde(default)]
    pub heavy: Vec<Item>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Item {
    pub name: String,
    pub cmd: String,
    /// access class of the source: A app/no grant, D DUMP, R READ_LOGS, S shell-only ...
    #[serde(default = "d_feed")]
    pub feed: String,
}
fn d_feed() -> String {
    "A".into()
}

#[derive(Debug, Deserialize, Clone)]
pub struct PathsConfig {
    pub output_dir: PathBuf,
    pub state_dir: PathBuf,
    /// unused since plaintext is no longer staged on disk; kept so existing files still parse
    #[serde(default)]
    pub temp_dir: Option<PathBuf>,
    pub recipient_public_key: String,
    pub boot_id_file: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct IntervalsConfig {
    pub chunk_secs: u64,
    pub snap_secs: u64,
    pub conn_secs: u64,
    pub snap_cooldown_secs: u64,
    pub trigger_poll_secs: u64,
    pub fp_interval_secs: u64,
    pub guard_secs: u64,
    pub weak_cap: usize,
    pub ble_log_max_bytes: usize,
    #[serde(default = "d_item_timeout")]
    pub cmd_timeout_secs: u64,
}
fn d_item_timeout() -> u64 {
    60
}

#[derive(Debug, Deserialize, Clone)]
pub struct ChannelsConfig {
    /// kept for compatibility; triggers now use a coalescing wake signal instead of a queue
    #[serde(default)]
    pub trigger_channel_cap: usize,
    pub seal_channel_cap: usize,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SourcesConfig {
    pub event_stream_cmd: String,
    pub fp_probe_cmd: String,
    pub heavy_conn_cmd: String,
    pub logcat_chunk_cmd: String,
    pub snapshot_cmd: String,
    pub ble_stream_cmd: String,
    /// sealed every conn_secs; its hash decides whether the heavy dump runs
    #[serde(default = "d_todo_light")]
    pub light_conn_cmd: String,
    /// regexes deleted from the light output before hashing (rssi, speed, lifetimes ...)
    #[serde(default)]
    pub light_normalize: Vec<String>,
    #[serde(default = "d_shell")]
    pub shell: String,
}
fn d_todo_light() -> String {
    "<TODO_LIGHT_CONN_CMD>".into()
}
fn d_shell() -> String {
    "sh".into()
}

#[derive(Debug, Deserialize, Clone)]
pub struct TriggersConfig {
    pub weak_patterns: Vec<String>,
    pub strong_patterns: Vec<String>,
    pub fp_escalate_patterns: Vec<String>,
    /// lines matching any of these are never classified (checked first)
    #[serde(default)]
    pub ignore_patterns: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
pub struct LogcatConfig {
    /// named groups required: ts (whole timestamp). mo,d,h,mi,s enable gap detection.
    pub ts_regex: String,
    pub gap_secs: u64,
    /// substituted for {cursor} until a cursor exists
    pub start_cursor: String,
    /// optional one-shot dump at start (everything still in the buffers)
    pub boot_cmd: Option<String>,
}
impl Default for LogcatConfig {
    fn default() -> Self {
        LogcatConfig {
            ts_regex: r"^(?P<ts>(?P<mo>\d\d)-(?P<d>\d\d) (?P<h>\d\d):(?P<mi>\d\d):(?P<s>\d\d)\.\d{3})".into(),
            gap_secs: 3,
            start_cursor: "1".into(),
            boot_cmd: None,
        }
    }
}

impl SentinelConfig {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref()).map_err(|e| format!("failed reading config: {e}"))?;
        Self::parse(&raw)
    }
    pub fn parse(raw: &str) -> Result<Self, String> {
        let cfg: Self = toml::from_str(raw).map_err(|e| format!("failed parsing config TOML: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }
    fn validate(&self) -> Result<(), String> {
        let pk = self.paths.recipient_public_key.trim();
        if pk.is_empty() || pk.starts_with("<TODO_") {
            return Err("recipient_public_key must be set in config".into());
        }
        for (n, p) in [("output_dir", &self.paths.output_dir), ("state_dir", &self.paths.state_dir)] {
            if is_todo(&p.to_string_lossy()) {
                return Err(format!("{n} must be set in config"));
            }
        }
        if self.intervals.weak_cap == 0 {
            return Err("weak_cap must be > 0".into());
        }
        if self.intervals.ble_log_max_bytes == 0 {
            return Err("ble_log_max_bytes must be > 0".into());
        }
        if self.channels.seal_channel_cap == 0 {
            return Err("seal_channel_cap must be > 0".into());
        }
        regex::Regex::new(&self.logcat.ts_regex).map_err(|e| format!("logcat.ts_regex: {e}"))?;
        for n in &self.sources.light_normalize {
            regex::Regex::new(n).map_err(|e| format!("light_normalize {n:?}: {e}"))?;
        }
        Ok(())
    }
}

impl SentinelConfig {
    fn feed_uses_helper(&self, feed: &str) -> bool {
        self.runners.get(feed).map(|n| n.split('|').any(|p| p.trim() == "adb")).unwrap_or(false)
    }
    /// Exact command templates the shell-uid helper may run ({cursor} is the only wildcard).
    pub fn helper_commands(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        if self.feed_uses_helper("R") {
            let s = &self.sources;
            for c in [Some(&s.event_stream_cmd), Some(&s.ble_stream_cmd), Some(&s.logcat_chunk_cmd), self.logcat.boot_cmd.as_ref()].into_iter().flatten() {
                v.push(c.clone());
            }
        }
        for it in self.items.snapshot.iter().chain(&self.items.light).chain(&self.items.heavy) {
            if self.feed_uses_helper(&it.feed) {
                v.push(it.cmd.clone());
            }
        }
        v.retain(|c| !is_todo(c) && !c.contains('\n'));
        v.sort();
        v.dedup();
        v
    }
}

pub fn is_todo(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t.starts_with("<TODO_")
}
