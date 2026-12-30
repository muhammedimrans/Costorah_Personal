//! Looks at the names of the files in an archive before it leaves the computer: a zip, a tar or a tar.gz that holds an
//! `.env` or a private key is not only "a zip file". Names only; nothing is unpacked to the disk, and nothing in here
//! trusts what the archive says about its own sizes.
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The most this reads of a packed file, and the most it unpacks in memory.
const MOST: u64 = 32 * 1024 * 1024;
const MOST_OPEN: usize = 64 * 1024 * 1024;

/// The first secrets file in this archive, by its name in there.
pub fn secret_inside(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok().filter(|m| m.is_file())?.len();
    let mut head = [0u8; 4];
    f.read_exact(&mut head).ok()?;
    if head.starts_with(b"PK") {
        return zip_names(&mut f, len)?.into_iter().find(|n| secret(n));
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        f.seek(SeekFrom::Start(0)).ok()?;
        let mut packed = vec![];
        f.take(MOST).read_to_end(&mut packed).ok()?;
        let body = packed.get(gzip_header(&packed)?..)?;
        // a file cut off at the limit still shows the names up to there
        let open = miniz_oxide::inflate::decompress_to_vec_with_limit(body, MOST_OPEN).unwrap_or_else(|e| e.output);
        return tar_names(&mut std::io::Cursor::new(open)).into_iter().find(|n| secret(n));
    }
    f.seek(SeekFrom::Start(0)).ok()?;
    tar_names(&mut f).into_iter().find(|n| secret(n))
}

/// Is this the name of a file that holds keys? Examples and the certificates that packages bring are not.
fn secret(name: &str) -> bool {
    let n = name.replace('\\', "/").to_ascii_lowercase();
    let last = n.rsplit('/').next().unwrap_or("");
    if ["/node_modules/", "/site-packages/", "/dist-packages/", "/vendor/", "/testdata/", "/fixtures/"].iter().any(|d| format!("/{n}").contains(d)) {
        return false;
    }
    if last == ".env" || last.starts_with(".env.") {
        return !["example", "sample", "template", "dist", "schema", "test", "defaults"].iter().any(|e| last.contains(e));
    }
    if last == ".npmrc" || last.ends_with(".pub") || last.contains("cacert") {
        return false;
    }
    matches!(last, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "credentials.json" | "secrets.json" | "secrets.yml" | "secrets.yaml" | "secrets.toml" | ".git-credentials" | ".netrc")
        || [".p12", ".pfx", ".kdbx", ".key"].iter().any(|e| last.ends_with(e))
        || n.contains(".aws/credentials")
}

fn le(b: &[u8], at: usize, n: usize) -> Option<u64> {
    Some(b.get(at..at.checked_add(n)?)?.iter().rev().fold(0, |a, x| a << 8 | u64::from(*x)))
}

/// The list at the end of a zip file.
fn zip_names(f: &mut (impl Read + Seek), len: u64) -> Option<Vec<String>> {
    let tail = len.min(66_000);
    f.seek(SeekFrom::Start(len - tail)).ok()?;
    let mut t = vec![];
    f.take(tail).read_to_end(&mut t).ok()?;
    let end = t.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let (size, at) = (le(&t, end + 12, 4)?, le(&t, end + 16, 4)?);
    f.seek(SeekFrom::Start(at.min(len))).ok()?;
    let mut d = vec![];
    f.take(size.min(MOST)).read_to_end(&mut d).ok()?;
    let mut names = vec![];
    let mut i = 0;
    while d.get(i..i + 4) == Some(b"PK\x01\x02") && names.len() < 200_000 {
        let [n, x, c] = [28, 30, 32].map(|o| le(&d, i + o, 2).unwrap_or(0) as usize);
        names.push(String::from_utf8_lossy(d.get(i + 46..i + 46 + n)?).into_owned());
        i += 46 + n + x + c;
    }
    Some(names)
}

/// Where the packed part of a gzip file begins.
fn gzip_header(b: &[u8]) -> Option<usize> {
    let flags = *b.get(3)?;
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + le(b, at, 2)? as usize;
    }
    for f in [8, 16] {
        if flags & f != 0 {
            at += b.get(at..)?.iter().position(|x| *x == 0)? + 1;
        }
    }
    Some(at + if flags & 2 != 0 { 2 } else { 0 })
}

/// The names in a tar file. Stops at the first block that is no header.
fn tar_names(f: &mut (impl Read + Seek)) -> Vec<String> {
    let mut names = vec![];
    let mut h = [0u8; 512];
    while names.len() < 200_000 && f.read_exact(&mut h).is_ok() {
        let sum: u64 = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
        let text = |a: usize, z: usize| String::from_utf8_lossy(&h[a..z]).split('\0').next().unwrap_or("").trim().to_string();
        if u64::from_str_radix(&text(148, 156), 8).ok() != Some(sum) {
            break;
        }
        // (sizes above 8 GB are written in another way; nothing after such a file is read)
        let Ok(size) = u64::from_str_radix(&text(124, 136), 8) else { break };
        let kind = h[156];
        let blocks = size.div_ceil(512) * 512;
        if matches!(kind, b'L' | b'x') && size < 65_536 {
            // a long name stands in a block of its own
            let mut long = vec![0; blocks as usize];
            if f.read_exact(&mut long).is_err() {
                break;
            }
            let t = String::from_utf8_lossy(&long[..size as usize]).into_owned();
            names.push(if kind == b'L' { t.trim_end_matches('\0').to_string() } else { t.lines().find_map(|l| l.split_once(" path=").map(|p| p.1.to_string())).unwrap_or_default() });
            continue;
        }
        names.push(match text(345, 500) {
            p if p.is_empty() || &h[257..262] != b"ustar" => text(0, 100),
            p => format!("{p}/{}", text(0, 100)),
        });
        if f.seek(SeekFrom::Current(blocks as i64)).is_err() {
            break;
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar(files: &[&str]) -> Vec<u8> {
        let mut out = vec![];
        for f in files {
            let mut h = [0u8; 512];
            h[..f.len()].copy_from_slice(f.as_bytes());
            h[124..135].copy_from_slice(b"00000000005");
            h[156] = b'0';
            h[257..262].copy_from_slice(b"ustar");
            let sum: u64 = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            out.extend(h);
            let mut d = [0u8; 512];
            d[..5].copy_from_slice(b"hello");
            out.extend(d);
        }
        out.extend([0u8; 1024]);
        out
    }
    fn gz(b: &[u8]) -> Vec<u8> {
        let mut o = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3];
        o.extend(b"p.tar\0");
        o.extend(miniz_oxide::deflate::compress_to_vec(b, 6));
        o.extend([0u8; 8]);
        o
    }
    fn zip(files: &[&str]) -> Vec<u8> {
        let mut o = b"PK\x03\x04 the files themselves".to_vec();
        let at = o.len() as u32;
        for f in files {
            o.extend(b"PK\x01\x02");
            o.extend([0u8; 24]);
            o.extend((f.len() as u16).to_le_bytes());
            o.extend([0u8; 16]);
            o.extend(f.as_bytes());
        }
        let size = o.len() as u32 - at;
        o.extend(b"PK\x05\x06");
        o.extend([0u8; 8]);
        o.extend(size.to_le_bytes());
        o.extend(at.to_le_bytes());
        o.extend([0u8; 2]);
        o
    }

    #[test]
    fn a_secrets_file_is_seen_in_every_kind_of_archive() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x");
        let look = |b: Vec<u8>| {
            std::fs::write(&p, b).unwrap();
            secret_inside(&p)
        };
        for (files, want) in [
            (&["src/a.txt", "./.env"][..], Some("./.env")),
            (&["p/.env.production"], Some("p/.env.production")),
            (&["home/.ssh/id_ed25519"], Some("home/.ssh/id_ed25519")),
            (&["src/a.txt", ".env.example", "node_modules/x/test.key", "venv/lib/site-packages/certifi/cacert.pem", "id_rsa.pub", "src/environment.ts"], None),
        ] {
            assert_eq!(look(zip(files)).as_deref(), want);
            assert_eq!(look(tar(files)).as_deref(), want);
            assert_eq!(look(gz(&tar(files))).as_deref(), want);
        }
    }

    #[test]
    fn broken_and_strange_files_are_no_trouble() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x");
        let whole = [zip(&["a", ".env"]), tar(&["a", ".env"]), gz(&tar(&["a", ".env"]))];
        for w in &whole {
            for cut in (0..w.len()).step_by(7) {
                std::fs::write(&p, &w[..cut]).unwrap();
                let _ = secret_inside(&p);
                let mut b = w.clone();
                b[cut] ^= 0xff;
                std::fs::write(&p, b).unwrap();
                let _ = secret_inside(&p);
            }
        }
        std::fs::write(&p, "PK is how this text begins").unwrap();
        assert_eq!(secret_inside(&p), None);
        assert_eq!(secret_inside(d.path()), None);
    }
}
