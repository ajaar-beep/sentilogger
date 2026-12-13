//! Sealer: age-encrypt, BLAKE3 chain, keyed MAC, forward ratchet, crash-safe commit.
//!
//! Deviations from the pseudocode (it left these undefined or broken):
//!  * genesis record: the initial ratchet key is random on the phone and is sealed (age) in
//!    record #1 so the laptop can verify every MAC. The phone deletes it after the first ratchet.
//!  * payload is encrypted from memory; no plaintext staging file is written.
//!  * the envelope temp file lives in the OUTPUT dir (rename across filesystems is not atomic).
//!  * the journal stores the final file name (the pseudocode used a `kind` that was not in state).
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const MAGIC: &[u8; 4] = b"SNT1";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct State {
    pub seq: u64,
    pub chain: String, // hex
    pub key: String,   // hex, current ratchet key
    pub boot_id: String,
    pub session_id: String,
    pub cursor: Option<String>,
}

impl Drop for State {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize(); // replaced states (old ratchet keys) are wiped from RAM
    }
}

/// Payload compression applied BEFORE encryption (age output is incompressible).
/// Recorded per record in the manifest so the verifier knows how to unpack.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Compression {
    #[serde(default = "d_codec")]
    pub codec: String, // "deflate" | "none"
    #[serde(default = "d_level")]
    pub level: u32,
    #[serde(default = "d_min")]
    pub min_bytes: usize,
}
fn d_codec() -> String { "deflate".into() }
fn d_level() -> u32 { 6 }
fn d_min() -> usize { 256 }
fn d_none() -> String { "none".into() }
impl Default for Compression {
    fn default() -> Self {
        Compression { codec: d_codec(), level: d_level(), min_bytes: d_min() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Manifest {
    #[serde(default = "d_none")]
    pub codec: String,
    pub seq: u64,
    pub prev_chain: String,
    pub boot_id: String,
    pub session_id: String,
    pub kind: String,
    pub timestamp: u64,
    pub cursor: Option<String>,
    pub ct_hash: String,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    next: State,
    env_hash: String,
    name: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Fault {
    None,
    AfterJournal,
    AfterEnvelope,
    AfterState,
}

pub struct Sealer {
    out: PathBuf,
    state_dir: PathBuf,
    recipient: age::x25519::Recipient,
    comp: Compression,
    st: Mutex<State>,
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn dec32(h: &str) -> Result<[u8; 32], String> {
    let v = hex::decode(h).map_err(|e| e.to_string())?;
    v.try_into().map_err(|_| "bad 32-byte hex".to_string())
}

pub fn next_key(key: &[u8; 32], chain: &[u8; 32]) -> [u8; 32] {
    let mut m = Vec::with_capacity(64);
    m.extend_from_slice(key);
    m.extend_from_slice(chain);
    blake3::derive_key("sentinel/v1/ratchet", &m)
}

pub fn chain_of(prev: &[u8; 32], manifest: &[u8], mac: &[u8; 32], ct_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(manifest);
    h.update(mac);
    h.update(ct_hash);
    *h.finalize().as_bytes()
}

fn sync_dir(p: &Path) {
    if let Ok(d) = File::open(p) {
        let _ = d.sync_all();
    }
}

fn write_fsync(p: &Path, b: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(p).map_err(|e| format!("{p:?}: {e}"))?;
    f.write_all(b).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())
}

fn write_atomic(p: &Path, b: &[u8]) -> Result<(), String> {
    let tmp = p.with_extension("tmp");
    write_fsync(&tmp, b)?;
    fs::rename(&tmp, p).map_err(|e| e.to_string())?;
    if let Some(d) = p.parent() {
        sync_dir(d);
    }
    Ok(())
}

fn mkdir_private(p: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(|e| format!("{p:?}: {e}"))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(p).map_err(|e| e.to_string())
    }
}

pub fn encrypt(r: &age::x25519::Recipient, data: &[u8]) -> Result<Vec<u8>, String> {
    let enc = age::Encryptor::with_recipients(std::iter::once(r as &dyn age::Recipient)).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).map_err(|e| e.to_string())?;
    w.write_all(data).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

fn sanitize(kind: &str) -> String {
    kind.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

impl Sealer {
    pub fn open(out: &str, state_dir: &str, recipient: &str, boot_id: &str) -> Result<Sealer, String> {
        Sealer::open_with(out, state_dir, recipient, boot_id, Compression::default())
    }

    pub fn open_with(out: &str, state_dir: &str, recipient: &str, boot_id: &str, comp: Compression) -> Result<Sealer, String> {
        let recipient: age::x25519::Recipient = recipient.parse().map_err(|e| format!("recipient: {e}"))?;
        let (out, state_dir) = (PathBuf::from(out), PathBuf::from(state_dir));
        fs::create_dir_all(&out).map_err(|e| format!("{out:?}: {e}"))?;
        mkdir_private(&state_dir)?;
        recover(&out, &state_dir)?;
        let sp = state_dir.join("state.bin");
        let mut st: State = if sp.exists() {
            serde_json::from_slice(&fs::read(&sp).map_err(|e| e.to_string())?).map_err(|e| format!("state.bin: {e}"))?
        } else {
            let mut k = [0u8; 32];
            getrandom::getrandom(&mut k).map_err(|e| e.to_string())?;
            let mut sid = [0u8; 8];
            getrandom::getrandom(&mut sid).map_err(|e| e.to_string())?;
            let s = State {
                seq: 0,
                chain: hex::encode([0u8; 32]),
                key: hex::encode(k),
                boot_id: boot_id.into(),
                session_id: hex::encode(sid),
                cursor: None,
            };
            write_atomic(&sp, &serde_json::to_vec(&s).unwrap())?;
            s
        };
        // new boot/session identity on every open; chain, key and cursor persist
        let mut sid = [0u8; 8];
        getrandom::getrandom(&mut sid).map_err(|e| e.to_string())?;
        st.boot_id = boot_id.into();
        st.session_id = hex::encode(sid);
        let genesis_key = st.key.clone();
        let needs_genesis = st.seq == 0;
        let s = Sealer { out, state_dir, recipient, comp, st: Mutex::new(st) };
        if needs_genesis {
            // crash-safe: seq stays 0 (same key) until this commit succeeds
            s.seal("genesis", genesis_key.as_bytes(), None)?;
        }
        Ok(s)
    }

    pub fn cursor(&self) -> Option<String> {
        self.st.lock().unwrap().cursor.clone()
    }
    pub fn head(&self) -> (u64, String) {
        let s = self.st.lock().unwrap();
        (s.seq, s.chain.clone())
    }

    pub fn seal(&self, kind: &str, payload: &[u8], cursor: Option<String>) -> Result<u64, String> {
        self.seal_fault(kind, payload, cursor, Fault::None)
    }

    pub fn seal_fault(&self, kind: &str, payload: &[u8], cursor: Option<String>, fault: Fault) -> Result<u64, String> {
        let mut st = self.st.lock().unwrap(); // also serialises commits (seal_io_mu)
        let (data, codec) = self.pack(kind, payload);
        let ct = encrypt(&self.recipient, &data)?;
        let ct_hash = blake3::hash(&ct);
        let seq = st.seq + 1;
        let m = Manifest {
            codec: codec.to_string(),
            seq,
            prev_chain: st.chain.clone(),
            boot_id: st.boot_id.clone(),
            session_id: st.session_id.clone(),
            kind: kind.into(),
            timestamp: now(),
            cursor: cursor.clone(),
            ct_hash: ct_hash.to_hex().to_string(),
        };
        let mb = serde_json::to_vec(&m).map_err(|e| e.to_string())?;
        let (mut key, prev) = (dec32(&st.key)?, dec32(&st.chain)?);
        let mac = *blake3::keyed_hash(&key, &mb).as_bytes();
        let chain = chain_of(&prev, &mb, &mac, ct_hash.as_bytes());
        let mut nk = next_key(&key, &chain);
        let next_key_hex = hex::encode(nk);
        zeroize::Zeroize::zeroize(&mut key);
        zeroize::Zeroize::zeroize(&mut nk);
        let next = State {
            seq,
            chain: hex::encode(chain),
            key: next_key_hex,
            boot_id: st.boot_id.clone(),
            session_id: st.session_id.clone(),
            cursor: cursor.or_else(|| st.cursor.clone()),
        };
        let mut env = Vec::with_capacity(ct.len() + mb.len() + 72);
        env.extend_from_slice(MAGIC);
        env.extend_from_slice(&(mb.len() as u32).to_le_bytes());
        env.extend_from_slice(&mb);
        env.extend_from_slice(&mac);
        env.extend_from_slice(&chain);
        env.extend_from_slice(&ct);
        let name = format!("sentinel_{:08}_{}.snt", seq, sanitize(kind));
        self.commit(&name, &env, &next, fault)?;
        *st = next;
        Ok(seq)
    }

    /// genesis (the key) is never compressed; a record is stored raw if deflate does not shrink it
    fn pack(&self, kind: &str, payload: &[u8]) -> (Vec<u8>, &'static str) {
        if self.comp.codec == "deflate" && kind != "genesis" && payload.len() >= self.comp.min_bytes {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(self.comp.level.min(9)));
            if e.write_all(payload).is_ok() {
                if let Ok(v) = e.finish() {
                    if v.len() < payload.len() {
                        return (v, "deflate");
                    }
                }
            }
        }
        (payload.to_vec(), "none")
    }

    fn commit(&self, name: &str, env: &[u8], next: &State, fault: Fault) -> Result<(), String> {
        let tmp_env = self.out.join(format!(".{name}.tmp"));
        write_fsync(&tmp_env, env)?;
        let j = Journal { next: next.clone(), env_hash: blake3::hash(env).to_hex().to_string(), name: name.into() };
        write_atomic(&self.state_dir.join("commit.prepared"), &serde_json::to_vec(&j).unwrap())?;
        if fault == Fault::AfterJournal {
            return Err("fault: after journal".into());
        }
        fs::rename(&tmp_env, self.out.join(name)).map_err(|e| e.to_string())?;
        sync_dir(&self.out);
        if fault == Fault::AfterEnvelope {
            return Err("fault: after envelope".into());
        }
        write_atomic(&self.state_dir.join("state.bin"), &serde_json::to_vec(next).unwrap())?;
        if fault == Fault::AfterState {
            return Err("fault: after state".into());
        }
        let _ = fs::remove_file(self.state_dir.join("commit.prepared"));
        sync_dir(&self.state_dir);
        Ok(())
    }
}

/// Finish or discard an interrupted commit; drop stale temp files.
fn recover(out: &Path, state_dir: &Path) -> Result<(), String> {
    let jp = state_dir.join("commit.prepared");
    if jp.exists() {
        if let Ok(j) = serde_json::from_slice::<Journal>(&fs::read(&jp).unwrap_or_default()) {
            if let Ok(env) = fs::read(out.join(&j.name)) {
                if blake3::hash(&env).to_hex().to_string() == j.env_hash {
                    write_atomic(&state_dir.join("state.bin"), &serde_json::to_vec(&j.next).unwrap())?;
                }
            }
        }
        let _ = fs::remove_file(&jp);
    }
    if let Ok(rd) = fs::read_dir(out) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with('.') && n.ends_with(".tmp") {
                let _ = fs::remove_file(e.path());
            }
        }
    }
    Ok(())
}
