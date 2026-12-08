use localsend_private_transfer::{create_new, decrypt, encrypt, hash, valid_name};
use std::{fs, io::Cursor};
#[test]
fn authenticated_padded_attachment() {
    let dir = std::env::temp_dir().join(format!("ls-private-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    for n in [0, 1, 65504, 65505, 131109] {
        let plain = vec![0x6b; n];
        let path = dir.join(n.to_string());
        let mut f = create_new(&path).unwrap();
        let info = encrypt(&plain[..], &mut f, "资料.txt", b"example password").unwrap();
        drop(f);
        let blob = fs::read(&path).unwrap();
        assert_eq!(blob.len(), 65536 * (1 + n.div_ceil(65504)));
        let mut restored = Vec::new();
        assert_eq!(
            decrypt(&blob[..], b"example password", &mut restored).unwrap(),
            info
        );
        assert_eq!(restored, plain);
        assert_eq!(info.digest, hash(Cursor::new(plain)).unwrap());
        if n == 65505 {
            assert!(decrypt(&blob[..], b"incorrect", Vec::new()).is_err());
            for i in [0, 32, 65535, 65536, blob.len() - 1] {
                let mut bad = blob.clone();
                bad[i] ^= 1;
                assert!(decrypt(&bad[..], b"example password", Vec::new()).is_err());
            }
            assert!(decrypt(&blob[..blob.len() - 1], b"example password", Vec::new()).is_err());
            let mut tail = blob.clone();
            tail.push(0);
            assert!(decrypt(&tail[..], b"example password", Vec::new()).is_err());
        }
        assert!(create_new(&path).is_err());
        fs::remove_file(path).unwrap();
    }
    for n in ["..", "CON.txt", "a/b", "COM1", "lpt9.txt", "NUL", "f."] {
        assert!(!valid_name(n));
    }
    fs::remove_dir(dir).unwrap();
}
