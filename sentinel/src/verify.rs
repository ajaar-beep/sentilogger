//! Laptop-side verifier: decrypts, checks chain continuity, MACs, ciphertext hashes.
//! The initial ratchet key is read from the genesis record (seq 1). `Resume` lets a later
//! run continue after the phone's old files were deleted (store it on the laptop only).
use crate::seal::{chain_of, next_key, Manifest, MAGIC};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Resume {
    pub seq: u64,
    pub chain: String,
    pub key: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub files: usize,
    pub head_seq: u64,
    pub head_chain: String,
    pub problems: Vec<String>,
    pub resume: Option<Resume>,
    /// (seq, kind, plaintext) for every file that decrypted
    pub plain: Vec<(u64, String, Vec<u8>)>,
}

fn h32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s.trim()).ok()?.try_into().ok()
}

fn decrypt(id: &age::x25519::Identity, ct: &[u8]) -> Result<Vec<u8>, String> {
    let d = age::Decryptor::new(ct).map_err(|e| e.to_string())?;
    let mut r = d.decrypt(std::iter::once(id as &dyn age::Identity)).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    r.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn verify_dir(dir: &Path, identity: &str, resume: Option<Resume>) -> Result<Report, String> {
    let id: age::x25519::Identity = identity.trim().parse().map_err(|e: &str| format!("identity: {e}"))?;
    let mut files: Vec<(u64, PathBuf)> = Vec::new();
    for e in fs::read_dir(dir).map_err(|e| format!("{dir:?}: {e}"))?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with("sentinel_") && n.ends_with(".snt") {
            if let Ok(s) = n[9..].split('_').next().unwrap_or("").parse::<u64>() {
                files.push((s, e.path()));
            }
        }
    }
    files.sort();
    let mut rep = Report { files: files.len(), ..Default::default() };
    let (mut expect, mut chain, mut key): (u64, [u8; 32], Option<[u8; 32]>) = match &resume {
        Some(r) => (r.seq + 1, h32(&r.chain).ok_or("resume.chain")?, Some(h32(&r.key).ok_or("resume.key")?)),
        None => (1, [0u8; 32], None),
    };
    let mut broken = false;
    for (seq, path) in files {
        if seq < expect {
            continue; // already covered by the resume point
        }
        if seq != expect {
            rep.problems.push(format!("GAP: expected seq {expect}, found {seq}"));
            broken = true;
            expect = seq;
        }
        expect += 1;
        let env = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                rep.problems.push(format!("seq {seq}: read: {e}"));
                broken = true;
                continue;
            }
        };
        if env.len() < 8 + 64 || &env[..4] != MAGIC {
            rep.problems.push(format!("seq {seq}: bad envelope"));
            broken = true;
            continue;
        }
        let ml = u32::from_le_bytes(env[4..8].try_into().unwrap()) as usize;
        if env.len() < 8 + ml + 64 {
            rep.problems.push(format!("seq {seq}: truncated"));
            broken = true;
            continue;
        }
        let mb = &env[8..8 + ml];
        let mac: [u8; 32] = env[8 + ml..8 + ml + 32].try_into().unwrap();
        let chain_stored: [u8; 32] = env[8 + ml + 32..8 + ml + 64].try_into().unwrap();
        let ct = &env[8 + ml + 64..];
        let m: Manifest = match serde_json::from_slice(mb) {
            Ok(m) => m,
            Err(e) => {
                rep.problems.push(format!("seq {seq}: manifest: {e}"));
                broken = true;
                continue;
            }
        };
        if m.seq != seq {
            rep.problems.push(format!("seq {seq}: manifest says {}", m.seq));
            broken = true;
        }
        let ct_hash = blake3::hash(ct);
        if ct_hash.to_hex().to_string() != m.ct_hash {
            rep.problems.push(format!("seq {seq}: ciphertext hash mismatch"));
            broken = true;
        }
        if !broken && h32(&m.prev_chain) != Some(chain) {
            rep.problems.push(format!("seq {seq}: prev_chain mismatch"));
            broken = true;
        }
        let plain = match decrypt(&id, ct) {
            Ok(p) => Some(p),
            Err(e) => {
                rep.problems.push(format!("seq {seq}: decrypt: {e}"));
                None
            }
        };
        let plain = match (plain, m.codec.as_str()) {
            (Some(p), "deflate") => {
                let mut out = Vec::new();
                // cap output so a corrupt record cannot exhaust laptop memory
                match flate2::read::DeflateDecoder::new(&p[..]).take(1 << 30).read_to_end(&mut out) {
                    Ok(_) => Some(out),
                    Err(e) => {
                        rep.problems.push(format!("seq {seq}: inflate: {e}"));
                        None
                    }
                }
            }
            (p, _) => p,
        };
        if seq == 1 && resume.is_none() {
            if let Some(k) = plain.as_ref().and_then(|p| h32(std::str::from_utf8(p).unwrap_or(""))) {
                key = Some(k);
            } else {
                rep.problems.push("genesis key unreadable".into());
            }
        }
        if !broken {
            if let Some(k) = key {
                let mac_exp = *blake3::keyed_hash(&k, mb).as_bytes();
                if mac_exp != mac {
                    rep.problems.push(format!("seq {seq}: MAC mismatch"));
                    broken = true;
                } else if chain_of(&chain, mb, &mac, ct_hash.as_bytes()) != chain_stored {
                    rep.problems.push(format!("seq {seq}: chain mismatch"));
                    broken = true;
                } else {
                    key = Some(next_key(&k, &chain_stored));
                }
            } else {
                rep.problems.push(format!("seq {seq}: no key (genesis missing and no resume)"));
                broken = true;
            }
        }
        chain = chain_stored; // best-effort resync after a break
        rep.head_seq = seq;
        if let Some(p) = plain {
            rep.plain.push((seq, m.kind, p));
        }
    }
    rep.head_chain = hex::encode(chain);
    if !broken {
        if let Some(k) = key {
            rep.resume = Some(Resume { seq: rep.head_seq.max(resume.as_ref().map(|r| r.seq).unwrap_or(0)), chain: rep.head_chain.clone(), key: hex::encode(k) });
        }
    }
    Ok(rep)
}
