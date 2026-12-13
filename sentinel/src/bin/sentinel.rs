//! usage: sentinel <config.toml> [run_for_secs]
//! No second argument = run until killed.
use sentinel::{config::SentinelConfig, engine::Engine};

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().unwrap_or_else(|| "sentinel.toml".into());
    let secs: Option<u64> = a.next().and_then(|s| s.parse().ok());
    let cfg = SentinelConfig::load(&path).unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(2);
    });
    let mut eng = Engine::start(cfg).unwrap_or_else(|e| {
        eprintln!("start error: {e}");
        std::process::exit(3);
    });
    match secs {
        Some(s) => {
            std::thread::sleep(std::time::Duration::from_secs(s));
            eng.stop();
            let (seq, chain) = eng.sealer.head();
            println!("stopped: head seq={seq} chain={chain} seal_errors={}", eng.seal_errors.load(std::sync::atomic::Ordering::SeqCst));
        }
        None => loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        },
    }
}
