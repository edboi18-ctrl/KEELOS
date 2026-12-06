//! Reader for the tar archives put in the initramfs: the BusyBox test
//! suite fixture (`fixtures/busybox/testsuite.tar`) and the built Wine
//! (`xtask/src/wine.rs`).
//!
//! Format reference: POSIX.1-2024 XCU `pax`, "ustar Interchange Format"
//! (512-byte headers: name at 0 (100 bytes), mode at 100, size at 124
//! (octal), chksum at 148, typeflag at 156, magic at 257, prefix at 345
//! (155 bytes); data in 512-byte blocks; two zero blocks at the end).
//! The checksum is the sum of the header's bytes with the chksum field
//! taken as spaces. The prefix field is POSIX's: it is read only with the
//! POSIX magic `ustar\0` (then version "00"). GNU tar and BusyBox write
//! the old GNU magic `ustar  \0`, in which bytes 345 on hold other fields
//! (GNU tar manual, "Basic Tar Format", `struct oldgnu_header`); there a
//! name over 100 bytes comes instead in a GNU long-name record (typeflag
//! 'L', `GNUTYPE_LONGNAME`: its data is the name of the *next* member, as
//! GNU tar and BusyBox `get_header_tar.c` read it). The Wine prefix
//! archive has 34 of them.
//!
//! Only what those archives need is accepted: regular files (typeflag
//! '0' or NUL), directories ('5') and symbolic links ('2', target in
//! linkname at 157, 100 bytes), with relative names that stay inside the
//! archive, and GNU long names for them. Wine's tree has links
//! (`bin/winecfg -> wine` and others), and its prefix has
//! `dosdevices/c: -> ../drive_c`. A link's target is kept
//! as written, as tar does: the kernel resolves it at lookup time, inside
//! the compartment's root. Anything else (hard links, devices, GNU long
//! link names, pax headers, two long names in a row or one with no member
//! after it, `..` or an absolute member name, a bad checksum) is an error, so an archive that does not match what was reviewed is
//! refused.

use crate::util::Result;

/// One member: its path (no trailing slash), its permission bits, and
/// what it is.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub mode: u32,
    pub kind: Kind,
}

/// What a member is.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file and its contents.
    File(Vec<u8>),
    Directory,
    /// A symbolic link and its target, as written.
    Symlink(String),
}

fn octal(field: &[u8]) -> Result<u64> {
    let text = field
        .iter()
        .take_while(|&&b| b != 0)
        .copied()
        .collect::<Vec<u8>>();
    let text = std::str::from_utf8(&text)?.trim();
    if text.is_empty() {
        return Ok(0);
    }
    Ok(u64::from_str_radix(text, 8).map_err(|e| format!("bad octal field {text:?}: {e}"))?)
}

fn text(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    Ok(String::from_utf8(field[..end].to_vec())?)
}

/// Reads every member of `archive`.
pub fn read(archive: &[u8]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut at = 0;
    // A GNU long name read, waiting for the member it names.
    let mut long_name: Option<String> = None;
    loop {
        let header = archive
            .get(at..at + 512)
            .ok_or("tar: archive ends without its end-of-archive blocks")?;
        if header.iter().all(|&b| b == 0) {
            if long_name.is_some() {
                return Err("tar: a long name with no member after it".into());
            }
            return Ok(entries);
        }
        let recorded = octal(&header[148..156])?;
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(b)
                }
            })
            .sum();
        if sum != recorded {
            return Err(format!("tar: header at {at}: checksum {recorded}, computed {sum}").into());
        }
        let size = usize::try_from(octal(&header[124..136])?)?;
        let start = at + 512;
        if header[156] == b'L' {
            if long_name.is_some() {
                return Err(format!("tar: header at {at}: two long names in a row").into());
            }
            let data = archive
                .get(start..start + size)
                .ok_or("tar: long name past the end")?;
            long_name = Some(text(data)?);
            at = start + size.div_ceil(512) * 512;
            continue;
        }
        let mut path = text(&header[..100])?;
        if let Some(long) = long_name.take() {
            path = long;
        } else if &header[257..263] == b"ustar\0" {
            let prefix = text(&header[345..500])?;
            if !prefix.is_empty() {
                path = format!("{prefix}/{path}");
            }
        }
        let path = path.trim_end_matches('/').to_string();
        if path.is_empty()
            || path.starts_with('/')
            || path.split('/').any(|part| part == ".." || part.is_empty())
        {
            return Err(format!("tar: member name {path:?} is not a plain relative path").into());
        }
        let mode = u32::try_from(octal(&header[100..108])? & 0o7777)?;
        let kind = match header[156] {
            b'0' | 0 => Kind::File(
                archive
                    .get(start..start + size)
                    .ok_or_else(|| format!("tar: {path}: data past the end"))?
                    .to_vec(),
            ),
            b'5' if size == 0 => Kind::Directory,
            b'2' if size == 0 => {
                let target = text(&header[157..257])?;
                if target.is_empty() {
                    return Err(format!("tar: {path}: symbolic link with no target").into());
                }
                Kind::Symlink(target)
            }
            other => {
                return Err(format!(
                    "tar: {path}: member type {:?} is not a regular file, directory or symbolic link",
                    other as char
                )
                .into());
            }
        };
        entries.push(Entry { path, mode, kind });
        at = start + size.div_ceil(512) * 512;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, mode: u32, size: usize, kind: u8) -> Vec<u8> {
        header_link(name, mode, size, kind, "")
    }

    fn header_link(name: &str, mode: u32, size: usize, kind: u8, link: &str) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[157..157 + link.len()].copy_from_slice(link.as_bytes());
        h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        h[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    fn archive(members: &[(&str, u32, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, mode, kind, data) in members {
            out.extend(header(name, *mode, data.len(), *kind));
            out.extend(*data);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend([0u8; 1024]);
        out
    }

    #[test]
    fn reads_files_and_directories_with_their_modes() {
        let tar = archive(&[
            ("d/", 0o755, b'5', b""),
            ("d/run", 0o755, b'0', b"#!/bin/sh\n"),
        ]);
        assert_eq!(
            read(&tar).unwrap(),
            vec![
                Entry {
                    path: "d".into(),
                    mode: 0o755,
                    kind: Kind::Directory
                },
                Entry {
                    path: "d/run".into(),
                    mode: 0o755,
                    kind: Kind::File(b"#!/bin/sh\n".to_vec())
                },
            ]
        );
    }

    #[test]
    fn reads_symbolic_links_with_their_targets() {
        let mut tar = header_link("bin/winecfg", 0o777, 0, b'2', "wine");
        tar.extend(header_link("p/dosdevices/z:", 0o777, 0, b'2', "/"));
        tar.extend([0u8; 1024]);
        let entries = read(&tar).unwrap();
        assert_eq!(entries[0].kind, Kind::Symlink("wine".into()));
        assert_eq!(entries[0].path, "bin/winecfg");
        assert_eq!(entries[1].kind, Kind::Symlink("/".into()));
    }

    /// Old GNU magic, as GNU tar and BusyBox write it.
    fn gnu(mut h: Vec<u8>) -> Vec<u8> {
        h[257..265].copy_from_slice(b"ustar  \0");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    fn long_name_record(name: &str) -> Vec<u8> {
        let mut out = gnu(header("././@LongLink", 0o644, name.len() + 1, b'L'));
        out.extend(name.as_bytes());
        out.push(0);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    /// A GNU long name names the member after it, file or link alike.
    #[test]
    fn reads_gnu_long_names() {
        let long = format!("prefix/drive_c/{}/file.dll", "x".repeat(120));
        let mut tar = long_name_record(&long);
        tar.extend(gnu(header(&long[..100], 0o644, 2, b'0')));
        tar.extend(b"MZ");
        tar.resize(tar.len().div_ceil(512) * 512, 0);
        let link = format!("prefix/{}/l", "y".repeat(110));
        tar.extend(long_name_record(&link));
        tar.extend(gnu(header_link(&link[..100], 0o777, 0, b'2', "../t")));
        tar.extend(gnu(header("short", 0o644, 0, b'0')));
        tar.extend([0u8; 1024]);
        let entries = read(&tar).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].path, long);
        assert_eq!(entries[0].kind, Kind::File(b"MZ".to_vec()));
        assert_eq!(entries[1].path, link);
        assert_eq!(entries[1].kind, Kind::Symlink("../t".into()));
        assert_eq!(entries[2].path, "short", "a long name is used once");
    }

    /// With the old GNU magic, bytes 345 on are not a name prefix.
    #[test]
    fn the_prefix_field_is_posix_only() {
        let mut h = header("name", 0o644, 0, b'0');
        h[345..348].copy_from_slice(b"pre");
        let mut posix = h.clone();
        posix[148..156].copy_from_slice(b"        ");
        let sum: u32 = posix.iter().map(|&b| u32::from(b)).sum();
        posix[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        posix.extend([0u8; 1024]);
        assert_eq!(read(&posix).unwrap()[0].path, "pre/name");
        let mut old = gnu(h);
        old.extend([0u8; 1024]);
        assert_eq!(read(&old).unwrap()[0].path, "name");
    }

    #[test]
    fn refuses_what_was_not_reviewed() {
        // A hard link, a device, an escaping name, an absolute name, and a
        // symbolic link with no target.
        for (name, kind) in [
            ("h", b'1'),
            ("c", b'3'),
            ("../x", b'0'),
            ("/etc/x", b'0'),
            ("l", b'2'),
        ] {
            assert!(
                read(&archive(&[(name, 0o644, kind, b"")])).is_err(),
                "{name}"
            );
        }
        // A hard link, with a target: refused for its type, not for the
        // target.
        let mut tar = header_link("h", 0o644, 0, b'1', "f");
        tar.extend([0u8; 1024]);
        assert!(read(&tar).is_err());
        // Two long names in a row; a long name with no member after it; a
        // long name that escapes.
        let mut tar = long_name_record("a");
        tar.extend(long_name_record("b"));
        tar.extend(gnu(header("x", 0o644, 0, b'0')));
        tar.extend([0u8; 1024]);
        assert!(read(&tar).is_err());
        let mut tar = long_name_record("a");
        tar.extend([0u8; 1024]);
        assert!(read(&tar).is_err());
        let mut tar = long_name_record(&format!("../{}", "z".repeat(100)));
        tar.extend(gnu(header("z", 0o644, 0, b'0')));
        tar.extend([0u8; 1024]);
        assert!(read(&tar).is_err());
        // A damaged header.
        let mut tar = archive(&[("f", 0o644, b'0', b"x")]);
        tar[0] = b'g';
        assert!(read(&tar).is_err());
        // No end-of-archive blocks.
        let tar = archive(&[("f", 0o644, b'0', b"x")]);
        assert!(read(&tar[..1024]).is_err());
    }
}
