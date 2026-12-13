//! usage: sentinel-verify <dir-with-.snt> <identity-file> [--out DIR] [--resume FILE]
//! identity-file: age secret key file (the line starting AGE-SECRET-KEY-).
//! --resume FILE: read/update the laptop-side ratchet position so later runs verify new
//! files after the old ones were deleted from the phone. Keep that file on the laptop only.
use sentinel::verify::{verify_dir, Resume};
use std::path::Path;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 2 {
        eprintln!("usage: sentinel-verify <dir> <identity-file> [--out DIR] [--resume FILE]");
        std::process::exit(2);
    }
    let opt = |name: &str| a.iter().position(|x| x == name).and_then(|i| a.get(i + 1)).cloned();
    let idtxt = std::fs::read_to_string(&a[1]).unwrap_or_else(|e| {
        eprintln!("identity: {e}");
        std::process::exit(2)
    });
    let id = idtxt.lines().find(|l| l.starts_with("AGE-SECRET-KEY-")).unwrap_or_else(|| {
        eprintln!("no AGE-SECRET-KEY line in identity file");
        std::process::exit(2)
    });
    let resume_path = opt("--resume");
    let resume: Option<Resume> = resume_path.as_ref().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok());
    let rep = verify_dir(Path::new(&a[0]), id, resume).unwrap_or_else(|e| {
        eprintln!("verify: {e}");
        std::process::exit(2)
    });
    println!("files={} head_seq={} head_chain={}", rep.files, rep.head_seq, rep.head_chain);
    for p in &rep.problems {
        println!("PROBLEM: {p}");
    }
    if let Some(out) = opt("--out") {
        let _ = std::fs::create_dir_all(&out);
        for (seq, kind, bytes) in &rep.plain {
            let _ = std::fs::write(Path::new(&out).join(format!("{seq:08}_{kind}.txt")), bytes);
        }
    }
    if rep.problems.is_empty() {
        if let (Some(p), Some(r)) = (resume_path, &rep.resume) {
            let _ = std::fs::write(p, serde_json::to_vec(r).unwrap());
        }
        println!("OK");
    } else {
        std::process::exit(1);
    }
}
