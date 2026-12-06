//! Fetches the built Wine and verifies it (P4-T3 input; SR-29, P4-S1).
//!
//! Wine is built by `wine/build/Dockerfile` (the `wine-image` workflow),
//! not by `xtask`: the build takes about an hour and needs Docker. The
//! owner's decision (2026-12-02, recorded in docs/STATUS.md) is that the
//! built tree is a release asset of this repository, uploaded by the owner
//! and pinned here by SHA-256.
//!
//! The pinned file is the `wine-11.0-musl-x86_64.tar.xz` of wine-image run
//! 46794916650 (its `SHA256SUMS` lists the same hash), uploaded on
//! 2026-12-06 to the release `wine-11.0-keel1`; GitHub's own digest of the
//! asset matches. From then on the build trusts only the SHA-256 below, so
//! a changed or substituted asset fails the build, as for Limine.
//!
//! Downloading is in `fetch.rs` (ADR 0001).

use std::path::PathBuf;

use crate::fetch;
use crate::util::Result;

/// The release the asset is attached to.
pub const RELEASE: &str = "wine-11.0-keel1";
const ASSET: &str = "wine-11.0-musl-x86_64.tar.xz";
const ASSET_URL: &str = "https://github.com/edboi18-ctrl/KEELOS/releases/download/wine-11.0-keel1/wine-11.0-musl-x86_64.tar.xz";
const ASSET_SHA256: &str = "1f72b28f89061332d25a24468838fe118be1d1eda6e3f234e0fc2d68879224c2";

/// Returns the path of the verified Wine archive, downloading it into
/// `target/keel-cache/` if it is not already there.
pub fn ensure() -> Result<PathBuf> {
    let archive = fetch::cache_dir(RELEASE).join(ASSET);
    fetch::download(ASSET_URL, ASSET_SHA256, &archive)?;
    Ok(archive)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The URL names the pinned release and file, so a renewal cannot
    /// change one and leave the other.
    #[test]
    fn the_url_names_the_pinned_release_and_file() {
        assert_eq!(
            ASSET_URL,
            format!("https://github.com/edboi18-ctrl/KEELOS/releases/download/{RELEASE}/{ASSET}")
        );
        assert_eq!(ASSET_SHA256.len(), 64);
        assert!(
            ASSET_SHA256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }
}
