//! Tasks: watcher, coordinator, logger, snapshot, connection collector, sealer, supervisor.
//! Everything behavioural comes from `SentinelConfig`; commands run through per-feed `Runner`s.
use crate::config::{is_todo, Item, SentinelConfig};
use crate::runner::{Runner, Runners};
use crate::seal::Sealer;
use crate::triggers::{classify_event_line, should_escalate_fp, EventClass, SharedTriggers, TriggerBook};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub struct SealJob {
    pub kind: &'static str,
    pub payload: Vec<u8>,
    pub cursor: Option<String>,
}

/// Coalescing wake-up flag (many requests = one). `take` consumes it BEFORE the work starts,
/// so a request arriving mid-work survives for the next round.
pub struct Signal {
    flag: AtomicBool,
    mu: Mutex<()>,
    cv: Condvar,
}
impl Signal {
    pub fn new() -> Self {
        Signal { flag: AtomicBool::new(false), mu: Mutex::new(()), cv: Condvar::new() }
    }
    pub fn request(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
    pub fn take(&self) -> bool {
        self.flag.swap(false, Ordering::SeqCst)
    }
    pub fn wait_or_timeout(&self, d: Duration) {
        if self.flag.load(Ordering::SeqCst) {
            return;
        }
        let g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.cv.wait_timeout_while(g, d, |_| !self.flag.load(Ordering::SeqCst)).unwrap_or_else(|e| e.into_inner());
    }
}

#[derive(Clone)]
struct Ctx {
    cfg: Arc<SentinelConfig>,
    running: Arc<AtomicBool>,
    tx: SyncSender<SealJob>,
    book: Arc<SharedTriggers>,
    heavy: Arc<Signal>,
    trig: Arc<Signal>,
    sealer: Arc<Sealer>,
    runners: Arc<Runners>,
    health: Arc<Mutex<HashMap<String, bool>>>,
}

enum Cmd {
    Skipped,
    Ok(String),
    Fail(String),
}

fn run_feed(ctx: &Ctx, feed: &str, cmd: &str) -> Cmd {
    if is_todo(cmd) {
        return Cmd::Skipped;
    }
    match ctx.runners.get(feed).run(cmd, Duration::from_secs(ctx.cfg.intervals.cmd_timeout_secs.max(1))) {
        Ok(r) if r.code == Some(0) || r.timed_out => Cmd::Ok(r.out),
        Ok(r) => Cmd::Fail(format!("exit={:?} {}", r.code, r.out.chars().take(200).collect::<String>())),
        Err(e) => Cmd::Fail(e),
    }
}

fn submit(ctx: &Ctx, kind: &'static str, payload: Vec<u8>, cursor: Option<String>) {
    let _ = ctx.tx.send(SealJob { kind, payload, cursor });
}
fn event_text(msg: &str) -> Vec<u8> {
    format!("{msg} t={}", crate::seal::now()).into_bytes()
}
fn event(ctx: &Ctx, msg: &str) {
    submit(ctx, "event", event_text(msg), None);
}
/// non-blocking variant for the supervisor: it must never stall behind a full queue
fn event_nb(ctx: &Ctx, msg: &str) {
    let _ = ctx.tx.try_send(SealJob { kind: "event", payload: event_text(msg), cursor: None });
}
fn nap(running: &AtomicBool, secs: f64) {
    let end = Instant::now() + Duration::from_secs_f64(secs);
    while running.load(Ordering::SeqCst) && Instant::now() < end {
        thread::sleep(Duration::from_millis(50));
    }
}

/// FEED-LOST / FEED-BACK events when a feed's availability flips (e.g. the shell tier after a reboot).
fn report(ctx: &Ctx, feed: &str, ok: bool, why: &str) {
    let prev = ctx.health.lock().unwrap_or_else(|e| e.into_inner()).insert(feed.to_string(), ok);
    let changed = match prev {
        Some(p) => p != ok,
        None => !ok, // first sample: silent when healthy
    };
    if changed {
        let why: String = why.replace('\n', " ").chars().take(160).collect();
        event(ctx, &format!("{} feed={feed}{}", if ok { "FEED-BACK" } else { "FEED-LOST" }, if ok || why.is_empty() { String::new() } else { format!(" why={why}") }));
    }
}

/// Runs the per-section items if any are configured, else the legacy single command.
/// Every section records its own result; a failing item never aborts the collection.
fn collect(ctx: &Ctx, single: &str, single_feed: &str, items: &[Item]) -> Cmd {
    let live: Vec<&Item> = items.iter().filter(|i| !is_todo(&i.cmd)).collect();
    if live.is_empty() {
        return run_feed(ctx, single_feed, single);
    }
    let mut out = String::new();
    let mut feeds: BTreeMap<String, (bool, String)> = BTreeMap::new();
    for it in live {
        let (status, body, ok, why) = match run_feed(ctx, &it.feed, &it.cmd) {
            Cmd::Ok(b) => (if b.trim().is_empty() { "empty".to_string() } else { "ok".to_string() }, b, true, String::new()),
            Cmd::Fail(e) => (format!("fail: {}", e.replace('\n', " ")), String::new(), false, e),
            Cmd::Skipped => continue,
        };
        let e = feeds.entry(it.feed.clone()).or_insert((false, why.clone()));
        if ok { e.0 = true } else if !e.0 { e.1 = why }
        out.push_str(&format!("##### {} | feed={} | {}\n{}\n", it.name, it.feed, status, body.trim_end()));
    }
    for (f, (ok, why)) in feeds {
        report(ctx, &f, ok, &why);
    }
    Cmd::Ok(out)
}

fn source_missing(single: &str, items: &[Item]) -> bool {
    is_todo(single) && items.iter().all(|i| is_todo(&i.cmd))
}

// ---------------------------------------------------------------- logcat chunking (pure)

fn secs_of(re: &Regex, line: &str) -> Option<u64> {
    let c = re.captures(line)?;
    let g = |n: &str| c.name(n)?.as_str().parse::<u64>().ok();
    const CUM: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let mo = g("mo")?;
    if !(1..=12).contains(&mo) {
        return None;
    }
    Some((CUM[(mo - 1) as usize] + g("d")?) * 86400 + g("h")? * 3600 + g("mi")? * 60 + g("s")?)
}

/// Keeps only timestamped lines newer than `prev` (logcat -T re-emits the boundary line),
/// inserts a GAP marker when time jumps. Known limit: year rollover (string compare).
pub fn filter_chunk(raw: &str, re: &Regex, prev: Option<&str>, gap_secs: u64) -> Option<(String, String)> {
    let mut out = String::new();
    let mut last: Option<String> = None;
    for line in raw.lines() {
        let Some(c) = re.captures(line) else { continue };
        let Some(ts) = c.name("ts").map(|m| m.as_str().to_string()) else { continue };
        if let Some(p) = prev {
            if ts.as_str() <= p {
                continue;
            }
        }
        if last.is_none() {
            if let (Some(p), Some(a), Some(b)) = (prev, secs_of(re, prev.unwrap_or("")), secs_of(re, line)) {
                if b > a + gap_secs {
                    out.push_str(&format!("##### GAP prev={p} first={ts} secs={}\n", b - a));
                }
            }
        }
        out.push_str(line);
        out.push('\n');
        last = Some(ts);
    }
    last.map(|l| (out, l))
}

// ---------------------------------------------------------------- BLE capture buffer (pure)

pub struct BleCap {
    buf: Vec<u8>,
    max: usize,
}
impl BleCap {
    pub fn new(max: usize) -> Self {
        BleCap { buf: Vec::new(), max }
    }
    /// returns a full chunk to seal when adding the line would exceed the cap
    pub fn push(&mut self, line: &str) -> Option<Vec<u8>> {
        let need = line.len() + 1;
        if need > self.max {
            return None;
        }
        let out = if self.buf.len() + need > self.max { Some(std::mem::take(&mut self.buf)) } else { None };
        self.buf.extend_from_slice(line.as_bytes());
        self.buf.push(b'\n');
        out
    }
    pub fn take(&mut self) -> Option<Vec<u8>> {
        if self.buf.is_empty() { None } else { Some(std::mem::take(&mut self.buf)) }
    }
}

// ---------------------------------------------------------------- tasks

fn logger(ctx: Ctx) {
    let cfg = &ctx.cfg;
    let re = Regex::new(&cfg.logcat.ts_regex).expect("validated");
    let mut cursor = ctx.sealer.cursor();
    if let Some(bc) = cfg.logcat.boot_cmd.as_deref() {
        if let Cmd::Ok(raw) = run_feed(&ctx, "R", bc) {
            if let Some((t, last)) = filter_chunk(&raw, &re, cursor.as_deref(), cfg.logcat.gap_secs) {
                submit(&ctx, "logcat", t.into_bytes(), Some(last.clone()));
                cursor = Some(last);
            }
        }
    }
    let (mut empty, mut fails) = (0u32, 0u32);
    while ctx.running.load(Ordering::SeqCst) {
        let cmd = cfg.sources.logcat_chunk_cmd.replace("{cursor}", cursor.as_deref().unwrap_or(&cfg.logcat.start_cursor));
        match run_feed(&ctx, "R", &cmd) {
            Cmd::Skipped => nap(&ctx.running, cfg.intervals.chunk_secs.max(1) as f64),
            Cmd::Fail(e) => {
                report(&ctx, "R", false, &e);
                fails += 1;
                if fails == 1 || fails % 100 == 0 {
                    event(&ctx, &format!("LOG-CMD-FAIL n={fails} {e}")); // streaks are one event, not one per retry
                }
                nap(&ctx.running, (cfg.intervals.chunk_secs.max(1) as f64).min(30.0));
            }
            Cmd::Ok(raw) => {
                fails = 0;
                report(&ctx, "R", true, "");
                match filter_chunk(&raw, &re, cursor.as_deref(), cfg.logcat.gap_secs) {
                    Some((t, last)) => {
                        empty = 0;
                        submit(&ctx, "logcat", t.into_bytes(), Some(last.clone()));
                        cursor = Some(last);
                        // the command is expected to block ~chunk_secs (e.g. `timeout N logcat`); avoid a hot loop
                        nap(&ctx.running, 0.2);
                    }
                    None => {
                        empty += 1;
                        if empty == 1 || empty % 10 == 0 {
                            event(&ctx, &format!("EMPTY_LOG_CHUNK n={empty}"));
                        }
                        nap(&ctx.running, (cfg.intervals.chunk_secs.max(1) as f64).min(30.0));
                    }
                }
            }
        }
    }
}

fn snapshot_task(ctx: Ctx) {
    while ctx.running.load(Ordering::SeqCst) {
        match collect(&ctx, &ctx.cfg.sources.snapshot_cmd, "A", &ctx.cfg.items.snapshot) {
            Cmd::Ok(s) if !s.trim().is_empty() => submit(&ctx, "snapshot", s.into_bytes(), None),
            Cmd::Fail(e) => event(&ctx, &format!("SNAPSHOT-FAIL {e}")),
            _ => {}
        }
        nap(&ctx.running, ctx.cfg.intervals.snap_secs.max(1) as f64);
    }
}

fn normalized_hash(text: &str, pats: &[Regex]) -> [u8; 32] {
    let mut t = text.to_string();
    for p in pats {
        t = p.replace_all(&t, "").into_owned();
    }
    *blake3::hash(t.as_bytes()).as_bytes()
}

fn connection_collector(ctx: Ctx) {
    let cfg = &ctx.cfg;
    let pats: Vec<Regex> = cfg.sources.light_normalize.iter().filter_map(|p| Regex::new(p).ok()).collect();
    let mut last_hash: Option<[u8; 32]> = None;
    while ctx.running.load(Ordering::SeqCst) {
        ctx.heavy.wait_or_timeout(Duration::from_secs(cfg.intervals.conn_secs.max(1)));
        if !ctx.running.load(Ordering::SeqCst) {
            break;
        }
        let want_heavy = ctx.heavy.take(); // consumed before collecting
        let mut light_changed = false;
        match collect(&ctx, &cfg.sources.light_conn_cmd, "A", &cfg.items.light) {
            Cmd::Ok(l) => {
                let h = normalized_hash(&l, &pats);
                light_changed = last_hash != Some(h);
                last_hash = Some(h);
                submit(&ctx, "conn_light", l.into_bytes(), None); // sealed every cycle
            }
            Cmd::Fail(e) => event(&ctx, &format!("LIGHT-FAIL {e}")),
            Cmd::Skipped => {}
        }
        if light_changed || want_heavy {
            match collect(&ctx, &cfg.sources.heavy_conn_cmd, "A", &cfg.items.heavy) {
                Cmd::Ok(h) => submit(&ctx, "conn_heavy", h.into_bytes(), None),
                Cmd::Fail(e) => {
                    event(&ctx, &format!("HEAVY-FAIL {e}"));
                    if want_heavy {
                        ctx.heavy.request(); // restore the request
                        nap(&ctx.running, 1.0);
                    }
                }
                Cmd::Skipped => {}
            }
        }
    }
}

fn coordinator(ctx: Ctx) {
    let poll = Duration::from_secs(ctx.cfg.intervals.trigger_poll_secs.max(1));
    while ctx.running.load(Ordering::SeqCst) {
        ctx.trig.wait_or_timeout(poll);
        ctx.trig.take();
        let (batch, need_heavy) = ctx
            .book
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_if_ready(Instant::now(), ctx.cfg.intervals.snap_cooldown_secs);
        if let Some(b) = batch {
            if !b.weak_lines.is_empty() {
                submit(&ctx, "watchlines", b.weak_lines.join("\n").into_bytes(), None);
            }
            let s = format!(
                "weak={} strong={} state_change={} dropped_weak={}",
                b.weak_count, b.strong_count, b.state_change_count, b.dropped_weak_count
            );
            submit(&ctx, "trigger_summary", s.into_bytes(), None);
        }
        if need_heavy {
            ctx.heavy.request();
        }
        // events inside the cooldown stay counted in the book; the next wake (event or poll tick) flushes them
    }
}

struct AliveGuard(Arc<AtomicBool>);
impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn stream_thread(ctx: Ctx, alive: Arc<AtomicBool>, name: &'static str, cmd: String, mut on_line: impl FnMut(&str) + Send + 'static) -> JoinHandle<()> {
    thread::spawn(move || {
        while ctx.running.load(Ordering::SeqCst) && alive.load(Ordering::SeqCst) {
            match ctx.runners.get("R").stream(&cmd) {
                Ok(rx) => {
                    loop {
                        if !ctx.running.load(Ordering::SeqCst) || !alive.load(Ordering::SeqCst) {
                            return;
                        }
                        match rx.recv_timeout(Duration::from_millis(300)) {
                            Ok(l) => on_line(&l),
                            Err(RecvTimeoutError::Timeout) => {}
                            Err(RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    event(&ctx, &format!("STREAM-DOWN {name}"));
                }
                Err(e) => event(&ctx, &format!("STREAM-FAIL {name} {e}")),
            }
            nap(&ctx.running, 5.0);
        }
    })
}

fn watcher(ctx: Ctx) {
    let alive = Arc::new(AtomicBool::new(true));
    let guard = AliveGuard(alive.clone());
    let cfg = ctx.cfg.clone();
    let mut hs = Vec::new();

    if !is_todo(&cfg.sources.event_stream_cmd) {
        let c2 = ctx.clone();
        hs.push(stream_thread(ctx.clone(), alive.clone(), "event", cfg.sources.event_stream_cmd.clone(), move |l| {
            if let Some(cls) = classify_event_line(l, &c2.cfg.triggers) {
                let keep = cls == EventClass::Weak;
                c2.book.lock().unwrap_or_else(|e| e.into_inner()).record(cls, keep.then(|| l.to_string()), cls == EventClass::Strong);
                c2.trig.request();
            }
        }));
    }
    let ble = Arc::new(Mutex::new(BleCap::new(cfg.intervals.ble_log_max_bytes)));
    if !is_todo(&cfg.sources.ble_stream_cmd) {
        let (c2, b2) = (ctx.clone(), ble.clone());
        hs.push(stream_thread(ctx.clone(), alive.clone(), "ble", cfg.sources.ble_stream_cmd.clone(), move |l| {
            let full = b2.lock().unwrap_or_else(|e| e.into_inner()).push(l);
            if let Some(chunk) = full {
                submit(&c2, "ble_log", chunk, None);
            }
        }));
    }

    let fp_every = Duration::from_secs(cfg.intervals.fp_interval_secs.max(1));
    let mut last_fp = Instant::now().checked_sub(fp_every).unwrap_or_else(Instant::now);
    let mut last_ble_flush = Instant::now();
    let mut prev: Option<String> = None;
    let mut fp_fail_reported = false;
    while ctx.running.load(Ordering::SeqCst) {
        if last_fp.elapsed() >= fp_every {
            last_fp = Instant::now();
            match run_feed(&ctx, "A", &cfg.sources.fp_probe_cmd) {
                Cmd::Ok(s) => {
                    fp_fail_reported = false;
                    if let Some(p) = &prev {
                        if *p != s {
                            let esc = should_escalate_fp(&s, &cfg.triggers);
                            ctx.book.lock().unwrap_or_else(|e| e.into_inner()).record(EventClass::StateChange, None, esc);
                            ctx.trig.request();
                        }
                    }
                    prev = Some(s); // first sample is a silent baseline
                }
                Cmd::Fail(e) if !fp_fail_reported => {
                    fp_fail_reported = true;
                    event(&ctx, &format!("FP-FAIL {e}"));
                }
                _ => {}
            }
        }
        if last_ble_flush.elapsed() >= Duration::from_secs(cfg.intervals.chunk_secs.max(1)) {
            last_ble_flush = Instant::now();
            let c = ble.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(c) = c {
                submit(&ctx, "ble_log", c, None);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    drop(guard);
    for h in hs {
        let _ = h.join();
    }
    let rest = ble.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(c) = rest {
        submit(&ctx, "ble_log", c, None);
    }
}

// ---------------------------------------------------------------- sealer thread

type SharedRx = Arc<Mutex<Receiver<SealJob>>>;

/// Retries a failing seal with backoff while running (producers back up on the bounded queue
/// instead of losing data); at shutdown it gives up after 3 attempts.
fn start_sealer(sealer: Arc<Sealer>, running: Arc<AtomicBool>, errors: Arc<AtomicU64>, rx: SharedRx) -> JoinHandle<()> {
    thread::spawn(move || {
        let do_job = |job: SealJob| {
            let (mut attempts, mut delay) = (0u32, 0.5f64);
            loop {
                match sealer.seal(job.kind, &job.payload, job.cursor.clone()) {
                    Ok(_) => return,
                    Err(e) => {
                        errors.fetch_add(1, Ordering::SeqCst);
                        eprintln!("sentinel: seal {} failed (attempt {}): {e}", job.kind, attempts + 1);
                        attempts += 1;
                        let up = running.load(Ordering::SeqCst);
                        if !up && attempts >= 3 {
                            return;
                        }
                        thread::sleep(Duration::from_secs_f64(if up { delay } else { 0.2 }));
                        delay = (delay * 2.0).min(30.0);
                    }
                }
            }
        };
        while running.load(Ordering::SeqCst) {
            let msg = rx.lock().unwrap_or_else(|e| e.into_inner()).recv_timeout(Duration::from_millis(300));
            match msg {
                Ok(j) => do_job(j),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        loop {
            let j = rx.lock().unwrap_or_else(|e| e.into_inner()).try_recv();
            match j {
                Ok(j) => do_job(j),
                Err(_) => break,
            }
        }
    })
}

// ---------------------------------------------------------------- engine + supervisor

type SpawnFn = Box<dyn Fn() -> JoinHandle<()> + Send>;
struct Task {
    name: &'static str,
    spawn: SpawnFn,
    h: Option<JoinHandle<()>>,
}

pub struct Engine {
    running: Arc<AtomicBool>,
    sealer_running: Arc<AtomicBool>,
    pub seal_errors: Arc<AtomicU64>,
    pub sealer: Arc<Sealer>,
    sup: Option<JoinHandle<()>>,
    sealer_h: Arc<Mutex<Option<JoinHandle<()>>>>,
}

fn read_boot_id(path: &str) -> String {
    std::fs::read_to_string(path.trim()).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "unknown".into())
}

impl Engine {
    pub fn start(cfg: SentinelConfig) -> Result<Engine, String> {
        Engine::start_with(cfg, HashMap::new())
    }

    /// `extra`: host-registered runners by name (e.g. "adb", "native") referenced from `[runners]`.
    pub fn start_with(cfg: SentinelConfig, extra: HashMap<String, Arc<dyn Runner>>) -> Result<Engine, String> {
        let boot = read_boot_id(&cfg.paths.boot_id_file);
        let sealer = Arc::new(Sealer::open_with(
            &cfg.paths.output_dir.to_string_lossy(),
            &cfg.paths.state_dir.to_string_lossy(),
            &cfg.paths.recipient_public_key,
            &boot,
            cfg.compression.clone(),
        )?);
        let runners = Arc::new(Runners::from_config(&cfg.sources.shell, &cfg.runners, &extra));
        let cfg = Arc::new(cfg);
        let (tx, rx) = mpsc::sync_channel::<SealJob>(cfg.channels.seal_channel_cap);
        let rx: SharedRx = Arc::new(Mutex::new(rx));
        let running = Arc::new(AtomicBool::new(true));
        let sealer_running = Arc::new(AtomicBool::new(true));
        let seal_errors = Arc::new(AtomicU64::new(0));
        let ctx = Ctx {
            cfg: cfg.clone(),
            running: running.clone(),
            tx,
            book: Arc::new(Mutex::new(TriggerBook::new(cfg.intervals.weak_cap, Instant::now()))),
            heavy: Arc::new(Signal::new()),
            trig: Arc::new(Signal::new()),
            sealer: sealer.clone(),
            runners,
            health: Arc::new(Mutex::new(HashMap::new())),
        };

        let sealer_h = Arc::new(Mutex::new(Some(start_sealer(sealer.clone(), sealer_running.clone(), seal_errors.clone(), rx.clone()))));

        let s = &cfg.sources;
        let it = &cfg.items;
        let unconfigured: Vec<&str> = [
            ("event_stream_cmd", is_todo(&s.event_stream_cmd)),
            ("fp_probe_cmd", is_todo(&s.fp_probe_cmd)),
            ("heavy_conn_cmd", source_missing(&s.heavy_conn_cmd, &it.heavy)),
            ("light_conn_cmd", source_missing(&s.light_conn_cmd, &it.light)),
            ("logcat_chunk_cmd", is_todo(&s.logcat_chunk_cmd)),
            ("snapshot_cmd", source_missing(&s.snapshot_cmd, &it.snapshot)),
            ("ble_stream_cmd", is_todo(&s.ble_stream_cmd)),
        ]
        .iter()
        .filter(|(_, missing)| *missing)
        .map(|(n, _)| *n)
        .collect();
        event(&ctx, &format!("SESSION_START unconfigured=[{}]", unconfigured.join(",")));
        ctx.heavy.request(); // one heavy dump at start

        let mk = |name: &'static str, f: fn(Ctx)| -> Task {
            let c = ctx.clone();
            Task { name, spawn: Box::new(move || { let c = c.clone(); thread::spawn(move || f(c)) }), h: None }
        };
        let mut tasks = vec![
            mk("watcher", watcher),
            mk("coordinator", coordinator),
            mk("logger", logger),
            mk("snapshot", snapshot_task),
            mk("connection", connection_collector),
        ];
        for t in tasks.iter_mut() {
            t.h = Some((t.spawn)());
        }
        let sup_ctx = ctx.clone();
        let (s_sealer, s_run, s_err, s_rx, s_h) = (sealer.clone(), sealer_running.clone(), seal_errors.clone(), rx.clone(), sealer_h.clone());
        let sup = thread::spawn(move || {
            let guard = Duration::from_secs(sup_ctx.cfg.intervals.guard_secs.max(1));
            while sup_ctx.running.load(Ordering::SeqCst) {
                nap(&sup_ctx.running, guard.as_secs_f64());
                if !sup_ctx.running.load(Ordering::SeqCst) {
                    break;
                }
                for t in tasks.iter_mut() {
                    if t.h.as_ref().map(|h| h.is_finished()).unwrap_or(true) {
                        let panicked = t.h.take().map(|h| h.join().is_err()).unwrap_or(false);
                        event_nb(&sup_ctx, &format!("TASK-RESTART {} panicked={panicked}", t.name));
                        t.h = Some((t.spawn)());
                        if t.name == "connection" {
                            sup_ctx.heavy.request(); // reassert a possibly lost request
                        }
                    }
                }
                {
                    let mut g = s_h.lock().unwrap_or_else(|e| e.into_inner());
                    if s_run.load(Ordering::SeqCst) && g.as_ref().map(|h| h.is_finished()).unwrap_or(true) {
                        let panicked = g.take().map(|h| h.join().is_err()).unwrap_or(false);
                        event_nb(&sup_ctx, &format!("SEALER-RESTART panicked={panicked}"));
                        *g = Some(start_sealer(s_sealer.clone(), s_run.clone(), s_err.clone(), s_rx.clone()));
                    }
                }
                let probe = sup_ctx.cfg.paths.output_dir.join(".probe");
                if std::fs::write(&probe, b"x").and_then(|_| std::fs::remove_file(&probe)).is_err() {
                    event_nb(&sup_ctx, "STORAGE-ERROR output_dir not writable");
                }
            }
            sup_ctx.heavy.request();
            sup_ctx.trig.request();
            for t in tasks.iter_mut() {
                if let Some(h) = t.h.take() {
                    let _ = h.join();
                }
            }
        });
        drop(ctx); // senders now live only in tasks

        Ok(Engine { running, sealer_running, seal_errors, sealer, sup: Some(sup), sealer_h })
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.sup.take() {
            let _ = h.join();
        }
        self.sealer_running.store(false, Ordering::SeqCst);
        let h = self.sealer_h.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = h {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn re() -> Regex {
        Regex::new(&crate::config::LogcatConfig::default().ts_regex).unwrap()
    }

    #[test]
    fn chunk_dedupes_boundary_and_marks_gap() {
        let raw = "--------- beginning of main\n01-01 00:00:05.000 1 2 I a: x\n01-01 00:00:20.500 1 2 I a: y\n";
        let (t, last) = filter_chunk(raw, &re(), Some("01-01 00:00:05.000"), 3).unwrap();
        assert_eq!(last, "01-01 00:00:20.500");
        assert!(t.starts_with("##### GAP prev=01-01 00:00:05.000 first=01-01 00:00:20.500 secs=15"));
        assert!(!t.contains(" x"));
        assert!(filter_chunk("junk\n", &re(), None, 3).is_none());
    }

    #[test]
    fn ble_cap_rolls_at_limit() {
        let mut b = BleCap::new(10);
        assert!(b.push("aaaa").is_none());
        assert!(b.push("bbbb").is_none());
        let full = b.push("cc").unwrap();
        assert_eq!(full, b"aaaa\nbbbb\n");
        assert_eq!(b.take().unwrap(), b"cc\n");
        assert!(b.push("0123456789ab").is_none());
    }

    #[test]
    fn signal_keeps_request_made_during_work() {
        let s = Signal::new();
        s.request();
        assert!(s.take());
        s.request();
        assert!(s.take());
        assert!(!s.take());
    }

    #[test]
    fn normalization_hides_volatile_fields() {
        let p = vec![Regex::new(r"rssi=-?\d+").unwrap()];
        assert_eq!(normalized_hash("wifi up rssi=-50", &p), normalized_hash("wifi up rssi=-71", &p));
        assert_ne!(normalized_hash("wifi up rssi=-50", &p), normalized_hash("wifi down rssi=-50", &p));
    }
}
