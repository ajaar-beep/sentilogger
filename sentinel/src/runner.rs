//! Where command output comes from. `ShellRunner` runs `<shell> -c cmd` (host, Termux, tests).
//! The phone-specific transports (embedded adb client, in-app APIs, JNI) implement `Runner`
//! later without touching the engine.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

pub struct RunOut {
    pub out: String,
    pub code: Option<i32>,
    pub timed_out: bool,
}

pub trait Runner: Send + Sync {
    fn run(&self, cmd: &str, timeout: Duration) -> Result<RunOut, String>;
    /// long-running line source; ends (disconnects) when the command exits
    fn stream(&self, cmd: &str) -> Result<mpsc::Receiver<String>, String>;
}

pub struct ShellRunner {
    pub shell: String,
}

impl Runner for ShellRunner {
    fn run(&self, cmd: &str, timeout: Duration) -> Result<RunOut, String> {
        let mut child = Command::new(&self.shell)
            .arg("-c")
            .arg(cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.shell))?;
        let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
        let pipes: [(bool, Box<dyn Read + Send>); 2] = [
            (true, Box::new(child.stdout.take().unwrap())),
            (false, Box::new(child.stderr.take().unwrap())),
        ];
        for (is_out, mut pipe) in pipes {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut b = Vec::new();
                let _ = pipe.read_to_end(&mut b);
                let _ = tx.send((is_out, b));
            });
        }
        drop(tx);
        let start = Instant::now();
        let mut timed_out = false;
        let code;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    code = st.code();
                    break;
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        let _ = child.kill();
                        code = child.wait().ok().and_then(|s| s.code());
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        // grandchildren can keep a pipe open after a kill: never wait unbounded
        let (mut so, mut se) = (Vec::new(), Vec::new());
        for _ in 0..2 {
            if let Ok((is_out, b)) = rx.recv_timeout(Duration::from_secs(2)) {
                if is_out {
                    so = b
                } else {
                    se = b
                }
            }
        }
        let mut out = String::from_utf8_lossy(&so).into_owned();
        if timed_out {
            out.push_str("\n[timed out]\n");
        }
        if code != Some(0) && !timed_out && !se.is_empty() {
            out.push_str("\n[stderr]\n");
            out.push_str(&String::from_utf8_lossy(&se));
        }
        Ok(RunOut { out, code, timed_out })
    }

    fn stream(&self, cmd: &str) -> Result<mpsc::Receiver<String>, String> {
        let mut child = Command::new(&self.shell)
            .arg("-c")
            .arg(cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.shell))?;
        let out = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel::<String>();
        thread::spawn(move || {
            for line in BufReader::new(out).split(b'\n') {
                match line {
                    Ok(b) => {
                        if tx.send(String::from_utf8_lossy(&b).into_owned()).is_err() {
                            break; // consumer gone
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        });
        Ok(rx)
    }
}

/// Every call fails and is recorded: used for feeds with no available transport.
pub struct NullRunner(pub String);
impl Runner for NullRunner {
    fn run(&self, _: &str, _: Duration) -> Result<RunOut, String> {
        Err(format!("no runner: {}", self.0))
    }
    fn stream(&self, _: &str) -> Result<mpsc::Receiver<String>, String> {
        Err(format!("no runner: {}", self.0))
    }
}

/// Tries `first`; when it errors (e.g. adb link down) uses `second`. Name syntax in [runners]: "adb|sh".
pub struct FallbackRunner(pub Arc<dyn Runner>, pub Arc<dyn Runner>);
impl Runner for FallbackRunner {
    fn run(&self, cmd: &str, t: Duration) -> Result<RunOut, String> {
        self.0.run(cmd, t).or_else(|_| self.1.run(cmd, t))
    }
    fn stream(&self, cmd: &str) -> Result<mpsc::Receiver<String>, String> {
        self.0.stream(cmd).or_else(|_| self.1.stream(cmd))
    }
}

/// feed label -> runner. The embedded-adb or in-app transports register here later.
pub struct Runners {
    default: Arc<dyn Runner>,
    by_feed: HashMap<String, Arc<dyn Runner>>,
}
impl Runners {
    pub fn from_config(shell: &str, map: &HashMap<String, String>, extra: &HashMap<String, Arc<dyn Runner>>) -> Runners {
        let default: Arc<dyn Runner> = Arc::new(ShellRunner { shell: shell.to_string() });
        let mut by_feed = HashMap::new();
        let resolve = |name: &str| -> Arc<dyn Runner> {
            match name.trim() {
                "sh" => default.clone(),
                "none" => Arc::new(NullRunner("disabled".into())),
                other => extra.get(other).cloned().unwrap_or_else(|| Arc::new(NullRunner(format!("runner {other:?} not registered")))),
            }
        };
        for (feed, name) in map {
            let r: Arc<dyn Runner> = match name.split_once('|') {
                Some((a, b)) => Arc::new(FallbackRunner(resolve(a), resolve(b))),
                None => resolve(name),
            };
            by_feed.insert(feed.clone(), r);
        }
        Runners { default, by_feed }
    }
    pub fn get(&self, feed: &str) -> Arc<dyn Runner> {
        self.by_feed.get(feed).cloned().unwrap_or_else(|| self.default.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fallback_uses_second_when_first_errors() {
        let mut m = HashMap::new();
        m.insert("D".to_string(), "none|sh".to_string());
        m.insert("R".to_string(), "adb".to_string()); // unregistered -> NullRunner
        let r = Runners::from_config("sh", &m, &HashMap::new());
        let o = r.get("D").run("echo hi", Duration::from_secs(5)).unwrap();
        assert_eq!(o.out.trim(), "hi");
        assert!(r.get("R").run("echo hi", Duration::from_secs(5)).is_err());
    }
}
