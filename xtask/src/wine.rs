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

/// The environment of every Wine compartment (P4-T4, ADR 0054). Wine
/// 11.0's own code decides each:
/// - `HOME` and `USER`: with both set, `set_home_dir`
///   (dlls/ntdll/unix/loader.c, lines 406-426) never calls getpwuid, so
///   no /etc/passwd is needed. The build's trace read it in every process
///   only because Docker sets no `USER`.
/// - `WINEPREFIX`: an absolute path (`set_config_dir`, same file), where
///   the prefix template is laid.
/// - `WINEDEBUG=-all`: as the build's trace ran; a bring-up run turns
///   channels on.
/// - `TMPDIR=/tmp`, the spec's list. Wine's server directory is
///   `/tmp/.wine-<uid>` whatever it says (dlls/ntdll/unix/server.c line
///   1311, server/request.c line 647), so `/tmp` must be writable: it is
///   a directory of the compartment's private tree.
/// - `PATH=/opt/wine/bin`: Wine's programs, and nothing else in the root.
/// - `WINEDLLOVERRIDES`: Wine's device drivers for the root devices its
///   prefix defines (HID bus, Bluetooth, USB) and the HID class driver are
///   not loaded (`=d`, LO_DISABLED; Wine 11.0 dlls/ntdll/unix/loadorder.c,
///   `parse_load_order`, and `get_load_order` matching a driver's base
///   name). services.exe starts a root device's driver whatever its Start
///   value (programs/services/services.c, `scmdatabase_autostart_services`
///   and `service_start`), and the driver host's ntoskrnl.exe takes every
///   driver allocation from a heap made with HEAP_CREATE_ENABLE_EXECUTE
///   (dlls/ntoskrnl.exe/ntoskrnl.c, lines 2220 and 4698), writable and
///   executable memory, which W^X refuses (SR-12): its heap is null and
///   the first allocation crashed the host. Console programs need none of
///   these drivers (ADR 0056; owner, 2026-12-07).
pub const ENV: [&str; 7] = [
    "HOME=/home/wine",
    "USER=wine",
    "WINEPREFIX=/home/wine/.wine",
    "WINEDEBUG=-all",
    "TMPDIR=/tmp",
    "PATH=/opt/wine/bin",
    "WINEDLLOVERRIDES=winebus.sys,winehid.sys,winebth.sys,wineusb.sys=d",
];

/// A manifest (ADR 0040) running `exec` with `args` in a Wine compartment:
/// `base` and `prefix` laid as read-only images under a `writable` private
/// tree (ADR 0046), with [`ENV`], and the `wine-console` profile (ADR 0063).
pub fn manifest(
    name: &str,
    exec: &str,
    args: &[&str],
    devices: &[&str],
    base: &str,
    prefix: &str,
    writable: &str,
) -> String {
    let list = |items: &[&str]| {
        items
            .iter()
            .map(|item| format!("\"{item}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "name = \"{name}\"\nexec = \"{exec}\"\nargs = [{}]\nenv = [{}]\ndevices = [{}]\nprofile = \"wine-console\"\n[root]\nbase = \"{base}\"\nprefix = \"{prefix}\"\nwritable = \"{writable}\"\n",
        list(args),
        list(&ENV),
        list(devices)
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

    /// The manifest parses (keel-launch's parser), with the environment in
    /// order, and launchprobe's `wineenv` mode expects that environment.
    #[test]
    fn the_manifest_carries_the_environment() {
        let text = manifest(
            "wine-env",
            "/test/launchprobe",
            &["child", "wineenv"],
            &["null"],
            "/apps/wine",
            "/apps/wine-prefix",
            "ephemeral",
        );
        let parsed = keel_manifest::parse(text.as_bytes()).unwrap();
        let env: Vec<&[u8]> = parsed.env().collect();
        let want: Vec<&[u8]> = ENV.iter().map(|e| e.as_bytes()).collect();
        assert_eq!(env, want);
        assert_eq!(parsed.root(), b"/apps/wine");
        assert_eq!(parsed.profile, keel_manifest::Profile::WineConsole);
        // keel-launch passes the profile's number; the kernel's is the same.
        assert_eq!(
            keel_core::profile::by_id(parsed.profile.id()).map(|p| p.name),
            Some("wine-console")
        );
        assert_eq!(
            parsed.devices().collect::<Vec<_>>(),
            [keel_manifest::Device::Null]
        );
        let probe = std::fs::read_to_string(
            crate::util::workspace_root().join("user/tests/src/bin/launchprobe.rs"),
        )
        .unwrap();
        for entry in ENV {
            assert!(probe.contains(&format!("b\"{entry}\",")), "{entry}");
        }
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
