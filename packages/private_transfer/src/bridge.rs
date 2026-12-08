use super::*;
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CStr, CString},
    path::PathBuf,
};
fn field<'a>(v: &'a Value, key: &str) -> io::Result<&'a str> {
    v[key].as_str().ok_or_else(invalid)
}
fn unhex(s: &str) -> io::Result<Vec<u8>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return Err(invalid());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| invalid()))
        .collect()
}
fn input(v: &Value) -> io::Result<File> {
    #[cfg(target_os = "android")]
    if let Some(fd) = v["fd"].as_i64() {
        use std::os::fd::FromRawFd;
        return Ok(unsafe { File::from_raw_fd(fd as i32) });
    }
    File::open(field(v, "input")?)
}
#[cfg(windows)]
fn device_key(path: &Path) -> io::Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let existing = path.exists();
    let mut data = if existing {
        std::fs::read(path)?
    } else {
        let mut b = vec![0; 32];
        getrandom::getrandom(&mut b).map_err(|_| invalid())?;
        b
    };
    let ib = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_mut_ptr(),
    };
    let mut ob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        if existing {
            CryptUnprotectData(
                &ib,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut ob,
            )
        } else {
            CryptProtectData(
                &ib,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut ob,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(ob.pbData, ob.cbData as usize) };
    let result = (|| {
        if existing {
            if bytes.len() != 32 {
                return Err(invalid());
            }
            Ok(hex(bytes))
        } else {
            let mut temp = path.to_owned();
            temp.set_extension("new");
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(temp, path)?;
            Ok(hex(&data))
        }
    })();
    bytes.zeroize();
    unsafe {
        LocalFree(ob.pbData.cast());
    }
    data.zeroize();
    result
}
#[cfg(windows)]
fn remove_original(path: &Path, digest: &str) -> io::Result<()> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };
    let f = OpenOptions::new()
        .access_mode(0x80000000 | 0x10000)
        .share_mode(1)
        .open(path)?;
    if hash(&f)? != digest {
        return Err(invalid());
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            f.as_raw_handle(),
            FileDispositionInfo,
            (&disposition as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn meta_keys(device: &str, salt: &[u8]) -> io::Result<Keys> {
    let secret = Zeroizing::new(unhex(device)?);
    if secret.len() != 32 || salt.len() != 32 {
        return Err(invalid());
    }
    let mut keys = Zeroizing::new([0; 64]);
    for (i, chunk) in keys.chunks_mut(32).enumerate() {
        let mut h = Tag::new_from_slice(&secret).map_err(|_| invalid())?;
        h.update(b"LocalSend local queue metadata v1");
        h.update(&[i as u8]);
        h.update(salt);
        chunk.copy_from_slice(&h.finalize().into_bytes());
    }
    Ok(keys)
}
#[cfg(windows)]
fn pick_document(suggested: Option<&str>) -> io::Result<Value> {
    use windows_sys::Win32::UI::{Controls::Dialogs::*, WindowsAndMessaging::GetForegroundWindow};
    let filter: Vec<u16> = "Files\0*.*\0\0".encode_utf16().collect();
    let mut name = vec![0u16; 32768];
    if let Some(s) = suggested {
        for (a, b) in name.iter_mut().zip(s.encode_utf16()) {
            *a = b;
        }
    }
    let mut dlg: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dlg.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    dlg.hwndOwner = unsafe { GetForegroundWindow() };
    dlg.lpstrFilter = filter.as_ptr();
    dlg.lpstrFile = name.as_mut_ptr();
    dlg.nMaxFile = name.len() as u32;
    dlg.Flags = OFN_DONTADDTORECENT | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    let ok = if suggested.is_some() {
        unsafe { GetSaveFileNameW(&mut dlg) }
    } else {
        dlg.Flags |= OFN_FILEMUSTEXIST;
        unsafe { GetOpenFileNameW(&mut dlg) }
    };
    if ok == 0 {
        return if unsafe { CommDlgExtendedError() } == 0 {
            Ok(Value::Null)
        } else {
            Err(invalid())
        };
    }
    Ok(json!(String::from_utf16(
        &name[..name.iter().position(|v| *v == 0).ok_or_else(invalid)?]
    )
    .map_err(|_| invalid())?))
}
fn ensure_same(info: Info, expected: &Value) -> io::Result<Info> {
    if serde_json::to_value(&info)? != *expected {
        return Err(invalid());
    }
    Ok(info)
}
fn execute(v: &Value) -> io::Result<Value> {
    match field(v, "op")? {
        #[cfg(windows)]
        "pick" => pick_document(v["name"].as_str()),
        "seal" => {
            let src = input(v)?;
            let path = PathBuf::from(field(v, "out")?);
            let mut out = create_new(&path)?;
            let r = encrypt(
                src,
                &mut out,
                field(v, "name")?,
                field(v, "password")?.as_bytes(),
            );
            drop(out);
            if r.is_err() {
                let _ = std::fs::remove_file(path);
            }
            Ok(json!(r?))
        }
        "probe" => Ok(json!(decrypt(
            input(v)?,
            field(v, "password")?.as_bytes(),
            io::sink()
        )?)),
        "open" => {
            #[cfg(target_os = "android")]
            if let Some(fd) = v["outFd"].as_i64() {
                use std::os::fd::FromRawFd;
                let mut out = unsafe { File::from_raw_fd(fd as i32) };
                let info = ensure_same(
                    decrypt(input(v)?, field(v, "password")?.as_bytes(), &mut out)?,
                    &v["expected"],
                )?;
                out.sync_all()?;
                return Ok(json!(info));
            }
            let src = input(v)?;
            let path = PathBuf::from(field(v, "out")?);
            let mut out = create_new(&path)?;
            let r = decrypt(src, field(v, "password")?.as_bytes(), &mut out)
                .and_then(|i| ensure_same(i, &v["expected"]))
                .and_then(|i| {
                    out.sync_all()?;
                    Ok(i)
                });
            drop(out);
            if r.is_err() {
                let _ = std::fs::remove_file(path);
            }
            Ok(json!(r?))
        }
        "hash" => Ok(json!(hash(input(v)?)?)),
        "register" => Ok(json!(register(
            field(v, "input")?.into(),
            field(v, "password")?.as_bytes().into()
        )?)),
        "unregister" => {
            unregister(field(v, "token")?);
            Ok(Value::Null)
        }
        #[cfg(windows)]
        "device" => Ok(json!(device_key(Path::new(field(v, "path")?))?)),
        #[cfg(windows)]
        "remove" => {
            remove_original(Path::new(field(v, "input")?), field(v, "digest")?)?;
            Ok(Value::Null)
        }
        "wrap" => {
            let mut salt = [0; 32];
            getrandom::getrandom(&mut salt).map_err(|_| invalid())?;
            let k = meta_keys(field(v, "key")?, &salt)?;
            let mut b = field(v, "text")?.as_bytes().to_vec();
            cipher(&k, 0, &mut b);
            let tag = mac(&k, 0, &b).finalize().into_bytes();
            Ok(json!(format!("{}{}{}", hex(&salt), hex(&b), hex(&tag))))
        }
        "unwrap" => {
            let b = unhex(field(v, "text")?)?;
            if b.len() < 64 {
                return Err(invalid());
            }
            let k = meta_keys(field(v, "key")?, &b[..32])?;
            let mut body = Zeroizing::new(b[32..b.len() - 32].to_vec());
            mac(&k, 0, &body)
                .verify_slice(&b[b.len() - 32..])
                .map_err(|_| invalid())?;
            cipher(&k, 0, &mut body);
            Ok(json!(std::str::from_utf8(&body).map_err(|_| invalid())?))
        }
        _ => Err(invalid()),
    }
}
/// The caller owns the input and must release the result with private_free.
pub unsafe fn call(request: *const c_char) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        if request.is_null() {
            return Err(invalid());
        }
        let mut v: Value =
            serde_json::from_slice(CStr::from_ptr(request).to_bytes()).map_err(|_| invalid())?;
        let r = execute(&v);
        for key in ["password", "key", "text"] {
            if let Some(Value::String(s)) = v.get_mut(key) {
                s.zeroize();
            }
        }
        r
    });
    let value = match result {
        Ok(Ok(value)) => json!({"ok":value}),
        _ => json!({"error":true}),
    };
    CString::new(value.to_string()).unwrap().into_raw()
}
pub unsafe fn free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let mut b = CString::from_raw(ptr).into_bytes_with_nul();
        b.zeroize();
    }
}
