//! LocalSend private attachments. Only the random salt and authentication tags are public.
use argon2::{Algorithm, Argon2, Params, Version};
use camellia::Camellia256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{LazyLock, Mutex},
};
use zeroize::{Zeroize, Zeroizing};

const PAGE: usize = 65536;
const BODY: usize = PAGE - 32;
const HEADER: usize = BODY - 32;
type Keys = Zeroizing<[u8; 64]>;
type Tag = Hmac<Sha256>;
pub fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid attachment or credentials",
    )
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn keys(password: &[u8], salt: &[u8; 32]) -> io::Result<Keys> {
    let mut result = Zeroizing::new([0; 64]);
    let params = Params::new(65536, 3, 1, Some(64)).map_err(|_| invalid())?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut *result)
        .map_err(|_| invalid())?;
    Ok(result)
}
fn cipher(k: &Keys, seq: u64, data: &mut [u8]) {
    let mut iv = [0; 16];
    iv[..8].copy_from_slice(&seq.to_be_bytes());
    ctr::Ctr128BE::<Camellia256>::new((&k[..32]).into(), (&iv).into()).apply_keystream(data);
}
fn mac(k: &Keys, seq: u64, data: &[u8]) -> Tag {
    let mut h = Tag::new_from_slice(&k[32..]).expect("HMAC key");
    h.update(b"LocalSend private attachment v1");
    h.update(&seq.to_be_bytes());
    h.update(data);
    h
}
fn seal_page(out: &mut File, k: &Keys, seq: u64, buf: &mut [u8]) -> io::Result<()> {
    cipher(k, seq, buf);
    out.write_all(buf)?;
    out.write_all(&mac(k, seq, buf).finalize().into_bytes())
}
fn read_page(input: &mut impl Read, k: &Keys, seq: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut tag = [0; 32];
    input.read_exact(buf)?;
    input.read_exact(&mut tag)?;
    mac(k, seq, buf).verify_slice(&tag).map_err(|_| invalid())?;
    cipher(k, seq, buf);
    Ok(())
}
pub fn create_new(path: &Path) -> io::Result<File> {
    let mut opt = OpenOptions::new();
    opt.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opt.share_mode(0);
    }
    opt.open(path)
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Info {
    pub name: String,
    pub size: u64,
    pub digest: String,
}
pub fn valid_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !name.is_empty()
        && name.len() <= 255
        && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| {
            c.is_control()
                || "/\\:*?\"<>|".contains(c)
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
        })
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        && !(stem.starts_with("COM") || stem.starts_with("LPT"))
            .then(|| stem[3..].chars().count() == 1 && "123456789¹²³".contains(&stem[3..]))
            .unwrap_or(false)
}
fn valid_info(i: &Info) -> bool {
    valid_name(&i.name) && i.digest.len() == 64 && i.digest.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn encrypt(
    mut input: impl Read,
    out: &mut File,
    name: &str,
    password: &[u8],
) -> io::Result<Info> {
    if !valid_name(name) || password.is_empty() {
        return Err(invalid());
    }
    let mut salt = [0; 32];
    getrandom::getrandom(&mut salt).map_err(|_| invalid())?;
    let k = keys(password, &salt)?;
    out.seek(SeekFrom::Start(PAGE as u64))?;
    let mut page = Zeroizing::new(vec![0; BODY]);
    let mut digest = Sha256::new();
    let mut size = 0u64;
    let mut seq = 1;
    loop {
        let mut n = 0;
        while n < BODY {
            match input.read(&mut page[n..]) {
                Ok(0) => break,
                Ok(got) => n += got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if n == 0 {
            break;
        }
        digest.update(&page[..n]);
        size += n as u64;
        page[n..].fill(0);
        seal_page(out, &k, seq, &mut page)?;
        seq += 1;
        if n < BODY {
            break;
        }
    }
    let info = Info {
        name: name.to_owned(),
        size,
        digest: hex(&digest.finalize()),
    };
    let meta = Zeroizing::new(serde_json::to_vec(&info)?);
    page[..HEADER].fill(0);
    page[..2].copy_from_slice(&(meta.len() as u16).to_be_bytes());
    page[2..2 + meta.len()].copy_from_slice(&meta);
    out.seek(SeekFrom::Start(0))?;
    out.write_all(&salt)?;
    seal_page(out, &k, 0, &mut page[..HEADER])?;
    out.sync_all()?;
    out.rewind()?;
    // Verify the durable snapshot before it can enter the queue.
    let mut saved_salt = [0; 32];
    out.read_exact(&mut saved_salt)?;
    if saved_salt != salt || open_records(out, &k, io::sink())? != info {
        return Err(invalid());
    }
    Ok(info)
}
fn open_records(mut input: impl Read, k: &Keys, mut dst: impl Write) -> io::Result<Info> {
    let mut page = Zeroizing::new(vec![0; BODY]);
    read_page(&mut input, k, 0, &mut page[..HEADER])?;
    let len = u16::from_be_bytes([page[0], page[1]]) as usize;
    let info: Info =
        serde_json::from_slice(page.get(2..2 + len).ok_or_else(invalid)?).map_err(|_| invalid())?;
    if !valid_info(&info) {
        return Err(invalid());
    }
    let mut left = info.size;
    let mut digest = Sha256::new();
    let mut seq = 1;
    while left > 0 {
        read_page(&mut input, k, seq, &mut page)?;
        let n = left.min(BODY as u64) as usize;
        digest.update(&page[..n]);
        dst.write_all(&page[..n])?;
        left -= n as u64;
        seq += 1;
    }
    if input.read(&mut [0])? != 0 || hex(&digest.finalize()) != info.digest {
        return Err(invalid());
    }
    dst.flush()?;
    Ok(info)
}
pub fn decrypt(mut input: impl Read, password: &[u8], out: impl Write) -> io::Result<Info> {
    let mut salt = [0; 32];
    input.read_exact(&mut salt)?;
    open_records(input, &keys(password, &salt)?, out)
}
pub fn hash(mut input: impl Read) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = Zeroizing::new(vec![0; BODY]);
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}
// The transport sees only a random, process-local handle for a plain queued snapshot.
pub struct Snapshot {
    pub path: String,
    pub password: Zeroizing<Vec<u8>>,
}
static STREAMS: LazyLock<Mutex<HashMap<String, Snapshot>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
pub fn register(path: String, password: Vec<u8>) -> io::Result<String> {
    let mut token = [0; 24];
    getrandom::getrandom(&mut token).map_err(|_| invalid())?;
    let id = format!("localsend-stream-{}", hex(&token));
    STREAMS.lock().unwrap().insert(
        id.clone(),
        Snapshot {
            path,
            password: Zeroizing::new(password),
        },
    );
    Ok(id)
}
pub fn lookup(path: &Path) -> Option<Snapshot> {
    let id = path.to_str()?;
    if !id.starts_with("localsend-stream-") {
        return None;
    }
    STREAMS.lock().ok()?.get(id).map(|v| Snapshot {
        path: v.path.clone(),
        password: v.password.clone(),
    })
}
pub fn unregister(id: &str) {
    if let Ok(mut m) = STREAMS.lock() {
        m.remove(id);
    }
}
pub mod bridge;
