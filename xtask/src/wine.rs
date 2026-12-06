//! Fetches the built Wine and its prefix template, and verifies them
//! (P4-T3 inputs; SR-29, P4-S1).
//!
//! Wine is built by `wine/build/Dockerfile` (the `wine-image` workflow),
//! not by `xtask`: the build takes about an hour and needs Docker. The
//! owner's decision (2026-12-02, recorded in docs/STATUS.md) is that what
//! it builds is attached to a release of this repository, uploaded by the
//! owner and pinned here by SHA-256. From then on the build trusts only
//! these hashes, so a changed or substituted asset fails the build, as for
//! Limine.
//!
//! - The tree: `wine-11.0-musl-x86_64.tar.xz` of wine-image run
//!   46794916650 (its `SHA256SUMS` lists the same hash), uploaded on
//!   2026-12-06; GitHub's digest of the asset matches.
//! - The prefix template: `wine-prefix-11.0-musl-x86_64.tar.xz` of
//!   wine-image run 47692232983 (fa20e02; its `SHA256SUMS` lists the same
//!   hash), uploaded on 2026-12-06; GitHub's digest of the asset matches.
//!   It is the prefix `wineboot --init` made there. That run's Wine
//!   differs from the pinned tree only in each PE file's build timestamp
//!   and header checksum (offsets 0x88 and 0xD8; every other byte and
//!   every ELF file the same, compared 2026-12-06), so the prefix is the
//!   pinned Wine's.
//!
//! Downloading is in `fetch.rs` (ADR 0001).

use std::path::PathBuf;

use crate::util::{self, Result};
use crate::{fetch, tar};

/// The release the assets are attached to.
pub const RELEASE: &str = "wine-11.0-keel1";

/// A release asset: its file name and SHA-256.
pub struct Asset {
    pub name: &'static str,
    sha256: &'static str,
}

/// The built Wine: `wine/...`, installed as `/opt/wine`.
pub const TREE: Asset = Asset {
    name: "wine-11.0-musl-x86_64.tar.xz",
    sha256: "1f72b28f89061332d25a24468838fe118be1d1eda6e3f234e0fc2d68879224c2",
};

/// The prefix template: `prefix/...`.
pub const PREFIX: Asset = Asset {
    name: "wine-prefix-11.0-musl-x86_64.tar.xz",
    sha256: "8a56f9e261e19abda31d781ff8f9aad7a4f2354e1900b6ae360229d9ea95e1dc",
};

fn url(asset: &Asset) -> String {
    format!(
        "https://github.com/edboi18-ctrl/KEELOS/releases/download/{RELEASE}/{}",
        asset.name
    )
}

/// Returns the members of the verified archive, downloading it first if
/// needed.
pub fn members(asset: &Asset) -> Result<Vec<tar::Entry>> {
    unpack(&util::read(&ensure(asset)?)?)
}

/// Decodes a `.tar.xz` and reads its members. The stream must carry a
/// CRC64 check, which the decoder verifies for each block. The xz format
/// (The .xz File Format 1.2.1, sections 2.1.1.1 and 2.1.1.2: the magic
/// FD 37 7A 58 5A 00, then two Stream Flags bytes, the first zero, the
/// second's low four bits the Check type, 0x04 for CRC64, its high four
/// reserved and zero) also allows no check at all, and lzma-rs accepts
/// that, so it is refused here. XZ Utils writes CRC64 by default.
fn unpack(xz: &[u8]) -> Result<Vec<tar::Entry>> {
    const MAGIC: &[u8] = &[0xFD, b'7', b'z', b'X', b'Z', 0x00];
    if xz.get(..6) != Some(MAGIC) || xz.get(6..8) != Some(&[0x00, 0x04]) {
        return Err("xz: not an xz stream with a CRC64 check".into());
    }
    let mut archive = Vec::new();
    lzma_rs::xz_decompress(&mut &xz[..], &mut archive).map_err(|e| format!("xz: {e}"))?;
    tar::read(&archive)
}

/// Returns the path of the verified archive, downloading it into
/// `target/keel-cache/` if it is not already there.
pub fn ensure(asset: &Asset) -> Result<PathBuf> {
    let archive = fetch::cache_dir(RELEASE).join(asset.name);
    fetch::download(&url(asset), asset.sha256, &archive)?;
    Ok(archive)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `testdata/wine-mini.tar.xz`, made with the real tools (216 bytes):
    /// `wine/bin/wine` (4 bytes, mode 755) and `wine/bin/winecfg -> wine`,
    /// `tar --format=ustar --owner=0 --group=0 --numeric-owner
    /// --mtime=2026-12-06 --sort=name -cf mini.tar wine`, then
    /// `xz -9 -C crc64` (XZ Utils 5.8).
    const MINI: &[u8] = include_bytes!("../testdata/wine-mini.tar.xz");

    #[test]
    fn unpack_reads_a_tar_xz() {
        let entries = unpack(MINI).unwrap();
        let find = |path: &str| entries.iter().find(|e| e.path == path).unwrap();
        assert_eq!(
            find("wine/bin/wine").kind,
            tar::Kind::File(b"\x7fELF".to_vec())
        );
        assert_eq!(find("wine/bin/wine").mode, 0o755);
        assert_eq!(
            find("wine/bin/winecfg").kind,
            tar::Kind::Symlink("wine".into())
        );
        assert_eq!(find("wine/bin").kind, tar::Kind::Directory);
    }

    /// Changing any one byte of the file never yields different contents:
    /// it is refused (the headers and index carry CRC32s, the data its
    /// block's CRC64) or reads back the same. lzma-rs 0.3.0 does not check
    /// five fields here that XZ Utils would: the first LZMA2 chunk's
    /// compressed size (bytes 27-28), the range coder's first byte, which
    /// must be zero (30), and the block padding, which must be zeros
    /// (179-180). Changing them still decodes the same data, which the
    /// CRC64 confirms; that is what matters for a pinned input.
    #[test]
    fn unpack_never_yields_changed_contents() {
        let good = unpack(MINI).unwrap();
        let mut accepted = Vec::new();
        for at in 0..MINI.len() {
            let mut xz = MINI.to_vec();
            xz[at] ^= 1;
            if let Ok(entries) = unpack(&xz) {
                assert_eq!(entries, good, "byte {at} changed the contents");
                accepted.push(at);
            }
        }
        assert_eq!(accepted, [27, 28, 30, 179, 180]);
    }

    /// A stream with no integrity check (lzma-rs's own encoder writes
    /// these, and its decoder accepts them) is refused.
    #[test]
    fn unpack_requires_a_crc64_check() {
        let plain = vec![0u8; 1024];
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &plain[..], &mut xz).unwrap();
        assert_eq!(xz[7], 0x00, "lzma-rs writes check type None");
        let error = unpack(&xz).unwrap_err().to_string();
        assert!(error.contains("CRC64"), "{error}");
    }

    /// The URLs name the pinned release and files, and the hashes are
    /// lowercase SHA-256 values.
    #[test]
    fn the_urls_name_the_pinned_release_and_files() {
        assert_eq!(
            url(&TREE),
            "https://github.com/edboi18-ctrl/KEELOS/releases/download/wine-11.0-keel1/wine-11.0-musl-x86_64.tar.xz"
        );
        assert_eq!(
            url(&PREFIX),
            "https://github.com/edboi18-ctrl/KEELOS/releases/download/wine-11.0-keel1/wine-prefix-11.0-musl-x86_64.tar.xz"
        );
        for asset in [&TREE, &PREFIX] {
            assert_eq!(asset.sha256.len(), 64);
            assert!(
                asset
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            );
        }
    }
}
