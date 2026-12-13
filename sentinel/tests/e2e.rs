use age::secrecy::ExposeSecret;
use sentinel::config::SentinelConfig;
use sentinel::engine::Engine;
use sentinel::seal::{Fault, Sealer};
use sentinel::verify::verify_dir;
use std::fs;
use std::path::Path;

fn keys() -> (String, String) {
    let id = age::x25519::Identity::generate();
    (id.to_public().to_string(), id.to_string().expose_secret().to_string())
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".snt")).collect();
    v.sort();
    v
}

#[test]
fn seal_verify_roundtrip_and_resume() {
    let t = tempfile::tempdir().unwrap();
    let (out, st) = (t.path().join("out"), t.path().join("st"));
    let (rcp, sec) = keys();
    let s = Sealer::open(out.to_str().unwrap(), st.to_str().unwrap(), &rcp, "boot1").unwrap();
    for i in 0..3 {
        s.seal("log", format!("line {i}").as_bytes(), Some(format!("c{i}"))).unwrap();
    }
    let rep = verify_dir(&out, &sec, None).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(rep.files, 4); // genesis + 3
    assert_eq!(rep.head_seq, 4);
    assert_eq!(rep.plain[3].2, b"line 2");
    assert_eq!(s.cursor().as_deref(), Some("c2"));
    // laptop keeps resume, phone files deleted, new files still verify
    let resume = rep.resume.clone().unwrap();
    for n in names(&out) {
        fs::remove_file(out.join(n)).unwrap();
    }
    s.seal("log", b"after", None).unwrap();
    let rep2 = verify_dir(&out, &sec, Some(resume)).unwrap();
    assert!(rep2.problems.is_empty(), "{:?}", rep2.problems);
    assert_eq!(rep2.head_seq, 5);
}

#[test]
fn tamper_delete_and_reorder_are_detected() {
    let t = tempfile::tempdir().unwrap();
    let (out, st) = (t.path().join("out"), t.path().join("st"));
    let (rcp, sec) = keys();
    let s = Sealer::open(out.to_str().unwrap(), st.to_str().unwrap(), &rcp, "b").unwrap();
    for i in 0..4 {
        s.seal("log", format!("l{i}").as_bytes(), None).unwrap();
    }
    let n = names(&out);
    // 1) flip a byte in the ciphertext of seq 3
    let p = out.join(&n[2]);
    let mut b = fs::read(&p).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1;
    fs::write(&p, &b).unwrap();
    let r = verify_dir(&out, &sec, None).unwrap();
    assert!(r.problems.iter().any(|x| x.contains("seq 3")), "{:?}", r.problems);
    // 2) restore, then delete seq 2 -> gap
    b[last] ^= 1;
    fs::write(&p, &b).unwrap();
    assert!(verify_dir(&out, &sec, None).unwrap().problems.is_empty());
    fs::remove_file(out.join(&n[1])).unwrap();
    let r = verify_dir(&out, &sec, None).unwrap();
    assert!(r.problems.iter().any(|x| x.contains("GAP")), "{:?}", r.problems);
    // 3) forged manifest with a valid-looking chain but no key: swap two files' contents
    fs::write(out.join(&n[1]), fs::read(out.join(&n[3])).unwrap()).unwrap();
    let r = verify_dir(&out, &sec, None).unwrap();
    assert!(!r.problems.is_empty());
}

#[test]
fn crash_recovery_at_every_fault_point() {
    for fault in [Fault::AfterJournal, Fault::AfterEnvelope, Fault::AfterState] {
        let t = tempfile::tempdir().unwrap();
        let (out, st) = (t.path().join("out"), t.path().join("st"));
        let (rcp, sec) = keys();
        {
            let s = Sealer::open(out.to_str().unwrap(), st.to_str().unwrap(), &rcp, "b").unwrap();
            s.seal("log", b"one", None).unwrap();
            assert!(s.seal_fault("log", b"two", Some("cur".into()), fault).is_err());
        } // "process dies"
        let s = Sealer::open(out.to_str().unwrap(), st.to_str().unwrap(), &rcp, "b").unwrap();
        s.seal("log", b"three", None).unwrap();
        let rep = verify_dir(&out, &sec, None).unwrap();
        assert!(rep.problems.is_empty(), "{fault:?}: {:?}", rep.problems);
        let texts: Vec<_> = rep.plain.iter().map(|p| String::from_utf8_lossy(&p.2).into_owned()).collect();
        let has_two = texts.iter().any(|t| t == "two");
        // before the envelope rename the record is legitimately lost; after it, it must survive
        assert_eq!(has_two, fault != Fault::AfterJournal, "{fault:?} {texts:?}");
        assert!(texts.iter().any(|t| t == "three"));
        let want_cur = fault != Fault::AfterJournal;
        assert_eq!(s.cursor().as_deref(), if want_cur { Some("cur") } else { None });
    }
}

#[test]
fn engine_end_to_end_with_shell_sources() {
    let t = tempfile::tempdir().unwrap();
    let (rcp, sec) = keys();
    let toml = format!(
        r#"
[paths]
output_dir = "{o}"
state_dir = "{s}"
recipient_public_key = "{rcp}"
boot_id_file = "/proc/sys/kernel/random/boot_id"
[intervals]
chunk_secs = 1
snap_secs = 3600
conn_secs = 1
snap_cooldown_secs = 1
trigger_poll_secs = 1
fp_interval_secs = 1
guard_secs = 1
weak_cap = 10
ble_log_max_bytes = 4096
[channels]
seal_channel_cap = 16
[sources]
event_stream_cmd = "while :; do echo 'x BIG_DATA_INFO y'; echo 'x NITZ y'; echo noise; sleep 0.3; done"
fp_probe_cmd = "date +%S"
heavy_conn_cmd = "echo HEAVY"
light_conn_cmd = "echo light rssi=-$((RANDOM%90))"
light_normalize = ["rssi=-?[0-9]+"]
logcat_chunk_cmd = "sleep 1; echo \"{{cursor}}\" >/dev/null; date +'%m-%d %H:%M:%S.000 1 2 I tag: hello'"
snapshot_cmd = "echo SNAP"
ble_stream_cmd = "while :; do echo ble-adv; sleep 0.2; done"
[triggers]
weak_patterns = ["big_data_info"]
strong_patterns = ["nitz"]
fp_escalate_patterns = ["<TODO_FP>"]
"#,
        o = t.path().join("out").display(),
        s = t.path().join("st").display(),
    );
    let cfg = SentinelConfig::parse(&toml).unwrap();
    let mut eng = Engine::start(cfg).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(6));
    eng.stop();
    assert_eq!(eng.seal_errors.load(std::sync::atomic::Ordering::SeqCst), 0);
    let rep = verify_dir(&t.path().join("out"), &sec, None).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    let kinds: std::collections::BTreeSet<_> = rep.plain.iter().map(|p| p.1.clone()).collect();
    for k in ["genesis", "event", "snapshot", "logcat", "conn_light", "conn_heavy", "watchlines", "trigger_summary", "ble_log"] {
        assert!(kinds.contains(k), "missing kind {k}; got {kinds:?}");
    }
    let ev = rep.plain.iter().find(|p| p.1 == "event").unwrap();
    assert!(String::from_utf8_lossy(&ev.2).contains("SESSION_START unconfigured=[]"));
    // placeholder pattern + unmatched 'noise' must not appear as weak lines
    let wl: String = rep.plain.iter().filter(|p| p.1 == "watchlines").map(|p| String::from_utf8_lossy(&p.2).into_owned()).collect();
    assert!(wl.contains("BIG_DATA_INFO") && !wl.contains("noise"));
}

#[test]
fn compression_shrinks_and_roundtrips() {
    let t = tempfile::tempdir().unwrap();
    let (out, st) = (t.path().join("out"), t.path().join("st"));
    let (rcp, sec) = keys();
    let s = Sealer::open(out.to_str().unwrap(), st.to_str().unwrap(), &rcp, "b").unwrap();
    let big = "01-01 00:00:00.000 1 2 I tag: repeated line\n".repeat(5000);
    s.seal("logcat", big.as_bytes(), None).unwrap();
    let f = names(&out).into_iter().find(|n| n.contains("logcat")).unwrap();
    assert!(fs::metadata(out.join(&f)).unwrap().len() < (big.len() / 10) as u64);
    let rep = verify_dir(&out, &sec, None).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    assert_eq!(rep.plain.last().unwrap().2, big.as_bytes());
}

#[test]
fn feed_loss_and_return_are_recorded() {
    let t = tempfile::tempdir().unwrap();
    let (rcp, sec) = keys();
    let marker = t.path().join("up");
    let toml = format!(
        r#"
[paths]
output_dir = "{o}"
state_dir = "{s}"
recipient_public_key = "{rcp}"
boot_id_file = "/proc/sys/kernel/random/boot_id"
[intervals]
chunk_secs = 1
snap_secs = 3600
conn_secs = 1
snap_cooldown_secs = 1
trigger_poll_secs = 1
fp_interval_secs = 3600
guard_secs = 1
weak_cap = 10
ble_log_max_bytes = 4096
[channels]
seal_channel_cap = 16
[sources]
event_stream_cmd = "<TODO_E>"
fp_probe_cmd = "<TODO_F>"
heavy_conn_cmd = "<TODO_H>"
logcat_chunk_cmd = "<TODO_L>"
snapshot_cmd = "<TODO_S>"
ble_stream_cmd = "<TODO_B>"
[triggers]
weak_patterns = []
strong_patterns = []
fp_escalate_patterns = []
[[items.light]]
name = "a"
cmd = "echo fine"
[[items.light]]
name = "shellonly"
cmd = "test -e {m} && echo up"
feed = "S"
"#,
        o = t.path().join("out").display(),
        s = t.path().join("st").display(),
        m = marker.display(),
    );
    let mut eng = Engine::start(SentinelConfig::parse(&toml).unwrap()).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    fs::write(&marker, "x").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    eng.stop();
    let rep = verify_dir(&t.path().join("out"), &sec, None).unwrap();
    assert!(rep.problems.is_empty(), "{:?}", rep.problems);
    let ev: String = rep.plain.iter().filter(|p| p.1 == "event").map(|p| String::from_utf8_lossy(&p.2).into_owned()).collect::<Vec<_>>().join("\n");
    let lost = ev.find("FEED-LOST feed=S").expect(&ev);
    let back = ev.find("FEED-BACK feed=S").expect(&ev);
    assert!(lost < back);
    let light: String = rep.plain.iter().filter(|p| p.1 == "conn_light").map(|p| String::from_utf8_lossy(&p.2).into_owned()).collect();
    assert!(light.contains("##### shellonly | feed=S | fail") && light.contains("##### shellonly | feed=S | ok"));
}

#[test]
fn shipped_phone_config_parses() {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/sentinel.phone.toml")).unwrap();
    let (rcp, _) = keys();
    let raw = raw.replace("{RECIPIENT}", &rcp).replace("{EXT_FILES}", "/tmp/x").replace("{INT_FILES}", "/tmp/y").replace("{LINEAGE}", "full");
    let c = SentinelConfig::parse(&raw).unwrap();
    assert!(c.items.heavy.len() > 10 && c.items.light.len() == 6);
    assert_eq!(c.runners.get("R").map(String::as_str), Some("adb"));
}

#[test]
fn shipped_patterns_classify_real_log_lines() {
    use sentinel::triggers::{classify_event_line, EventClass::*};
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/sentinel.phone.toml")).unwrap();
    let (rcp, _) = keys();
    let c = SentinelConfig::parse(&raw.replace("{RECIPIENT}", &rcp).replace("{EXT_FILES}", "/t").replace("{INT_FILES}", "/t").replace("{LINEAGE}", "full")).unwrap();
    let t = &c.triggers;
    assert_eq!(classify_event_line("11-25 19:50:00.1 1312 1312 D RILJ: [UNSL]< UNSOL_NITZ_TIME_RECEIVED x", t), Some(Strong));
    assert_eq!(classify_event_line("D GsmCdmaCallTracker: [0] updatePhoneState oldState=IDLE, newState=OFFHOOK", t), Some(Strong));
    assert_eq!(classify_event_line("D GsmCdmaCallTracker: [0] updatePhoneState oldState=IDLE, newState=IDLE", t), None);
    assert_eq!(classify_event_line("D RILJ: [UNSL]< UNSOL_DATA_CALL_LIST_CHANGED", t), Some(Weak));
    assert_eq!(classify_event_line("D wpa_supplicant: nl80211: Supported vendor event", t), None);
}

#[test]
fn helper_allowlist_is_the_adb_feeds_only() {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/sentinel.phone.toml")).unwrap();
    let (rcp, _) = keys();
    let c = SentinelConfig::parse(&raw.replace("{RECIPIENT}", &rcp).replace("{EXT_FILES}", "/t").replace("{INT_FILES}", "/t").replace("{LINEAGE}", "full")).unwrap();
    let v = c.helper_commands();
    assert!(v.iter().any(|x| x.contains("{cursor}") && x.contains("logcat")));
    assert!(v.contains(&"dumpsys wifi".to_string()));
    assert!(v.iter().any(|x| x.starts_with("cat /proc/net/tcp")));
    assert!(!v.contains(&"getprop".to_string())); // feed A runs in the app
    assert!(v.iter().all(|x| !x.starts_with("<TODO")));
}
