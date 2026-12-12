//! `cargo xtask repro`: reproducible images (P4-S6, SR-30, ADR 0066).
//!
//! SR-30: "Two clean builds from the same commit produce byte-identical
//! kernel and initramfs." A build here is the release boot tree
//! (`BootMode::Normal`, what `cargo xtask dist` ships): the kernel, the
//! initramfs, Limine's `BOOTX64.EFI` with the configuration's checksum
//! enrolled, and `limine.conf`. "Clean" means the build directory is
//! removed first, so nothing is reused from an earlier build; the inputs
//! (the pinned toolchain, the locked crates, the pinned Limine download)
//! are the same each time.
//!
//! - `cargo xtask repro`: two clean builds, one after the other in the
//!   same directory (`target/repro`), compared byte for byte. A
//!   difference keeps both trees (`target/repro-a`, `target/repro-b`) and
//!   names the first byte that differs.
//! - `cargo xtask repro --once FILE`: one clean build; its files' SHA-256
//!   written to FILE in `sha256sum`'s format. Two CI jobs each run it.
//! - `cargo xtask repro --compare A B`: two such files must be the same.
//!
//! The two builds use the same directory: the path of the build
//! directory is in the binaries (in panic locations, remapped to
//! `/keel/target/...`), and two CI jobs build at the same path. Builds
//! at different paths or on different hosts matching is the spec's
//! stretch goal (section 7, "Reproducibility across hosts").

use std::path::Path;

use crate::build::{self, BootMode, BootTree};
use crate::util::{self, Result};

/// The files SR-30 compares, in the boot tree's order: everything on the
/// boot volume.
const COMPARED: [&str; 4] = [
    build::EFI_PATH,
    build::CONFIG_PATH,
    build::KERNEL_PATH,
    build::INITRAMFS_PATH,
];

/// One clean release build in `dir` (removed first).
fn clean_build(dir: &Path) -> Result<BootTree> {
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    build::set_build_dir(dir);
    let tree = build::build_tree(BootMode::Normal)?;
    for path in COMPARED {
        if !tree.files.iter().any(|(p, _)| *p == path) {
            return Err(format!("the release tree has no {path}").into());
        }
    }
    Ok(tree)
}

/// `sha256sum`'s format: digest, two spaces, name; one line per file, in
/// [`COMPARED`]'s order.
pub fn hash_lines(tree: &BootTree) -> String {
    let mut lines = String::new();
    for path in COMPARED {
        if let Some((_, data)) = tree.files.iter().find(|(p, _)| *p == path) {
            lines.push_str(&format!("{}  {path}\n", util::sha256_hex(data)));
        }
    }
    lines
}

/// Where two byte strings first differ, or None if they are equal.
pub fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    if a == b {
        return None;
    }
    Some(
        a.iter()
            .zip(b)
            .position(|(x, y)| x != y)
            .unwrap_or(a.len().min(b.len())),
    )
}

/// The files of `a` and `b` that differ, each with its first differing
/// byte and both lengths.
pub fn differences(a: &BootTree, b: &BootTree) -> Vec<String> {
    let mut found = Vec::new();
    for path in COMPARED {
        let find = |t: &BootTree| {
            t.files
                .iter()
                .find(|(p, _)| *p == path)
                .map(|(_, d)| d.clone())
                .unwrap_or_default()
        };
        let (x, y) = (find(a), find(b));
        if let Some(at) = first_difference(&x, &y) {
            found.push(format!(
                "{path}: first difference at byte {at} ({} and {} bytes)",
                x.len(),
                y.len()
            ));
        }
    }
    found
}

/// `cargo xtask repro`: two clean builds, compared.
pub fn twice() -> Result<()> {
    let root = util::workspace_root();
    let dir = root.join("target").join("repro");
    println!("xtask: repro: first clean build");
    let first = clean_build(&dir)?;
    println!("xtask: repro: second clean build, in the same directory");
    let second = clean_build(&dir)?;
    let found = differences(&first, &second);
    if found.is_empty() {
        println!("xtask: repro: the two builds are byte-identical:");
        print!("{}", hash_lines(&first));
        return Ok(());
    }
    // Both trees, for whoever looks into it.
    for (name, tree) in [("repro-a", &first), ("repro-b", &second)] {
        let out = root.join("target").join(name);
        if out.exists() {
            std::fs::remove_dir_all(&out)?;
        }
        for (path, data) in &tree.files {
            util::write(&out.join(path), data)?;
        }
    }
    Err(format!(
        "repro: the two builds differ (both kept in target/repro-a and target/repro-b):\n  {}",
        found.join("\n  ")
    )
    .into())
}

/// `cargo xtask repro --once FILE`: one clean build's hashes.
pub fn once(file: &Path) -> Result<()> {
    let root = util::workspace_root();
    let tree = clean_build(&root.join("target").join("repro"))?;
    let lines = hash_lines(&tree);
    util::write(file, lines.as_bytes())?;
    println!(
        "xtask: repro: hashes of this clean build, in {}:",
        file.display()
    );
    print!("{lines}");
    Ok(())
}

/// Whether two hash files name the same files with the same digests. Each
/// must hold a line for every file of [`COMPARED`], so an empty or cut
/// file never matches.
pub fn same_hashes(a: &str, b: &str) -> std::result::Result<(), String> {
    let parse = |text: &str| -> std::result::Result<Vec<(String, String)>, String> {
        let lines: Vec<(String, String)> = text
            .lines()
            .map(|line| match line.split_once("  ") {
                Some((digest, name))
                    if digest.len() == 64 && digest.bytes().all(|c| c.is_ascii_hexdigit()) =>
                {
                    Ok((name.to_string(), digest.to_string()))
                }
                _ => Err(format!("not a hash line: {line:?}")),
            })
            .collect::<std::result::Result<_, _>>()?;
        let names: Vec<&str> = lines.iter().map(|(n, _)| n.as_str()).collect();
        if names != COMPARED {
            return Err(format!("expected the files {COMPARED:?}, found {names:?}"));
        }
        Ok(lines)
    };
    let (x, y) = (parse(a)?, parse(b)?);
    let differ: Vec<&str> = x
        .iter()
        .zip(&y)
        .filter(|(p, q)| p.1 != q.1)
        .map(|(p, _)| p.0.as_str())
        .collect();
    if differ.is_empty() {
        Ok(())
    } else {
        Err(format!("these differ between the two builds: {differ:?}"))
    }
}

/// `cargo xtask repro --compare A B`.
pub fn compare(a: &Path, b: &Path) -> Result<()> {
    let (x, y) = (util::read(a)?, util::read(b)?);
    let text = |d: Vec<u8>| String::from_utf8(d).map_err(|_| "a hash file is not text");
    let (x, y) = (text(x)?, text(y)?);
    same_hashes(&x, &y).map_err(|e| format!("repro: {e}"))?;
    println!("xtask: repro: both builds are byte-identical:");
    print!("{x}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(kernel: &[u8]) -> BootTree {
        BootTree {
            files: vec![
                (build::EFI_PATH, b"efi".to_vec()),
                (build::CONFIG_PATH, b"conf".to_vec()),
                (build::KERNEL_PATH, kernel.to_vec()),
                (build::INITRAMFS_PATH, b"cpio".to_vec()),
            ],
        }
    }

    #[test]
    fn first_differences() {
        assert_eq!(first_difference(b"abc", b"abc"), None);
        assert_eq!(first_difference(b"abc", b"abd"), Some(2));
        assert_eq!(first_difference(b"abc", b"abcd"), Some(3));
        assert_eq!(first_difference(b"", b"x"), Some(0));
    }

    #[test]
    fn differing_trees_name_the_file() {
        assert!(differences(&tree(b"kernel"), &tree(b"kernel")).is_empty());
        let found = differences(&tree(b"kernel"), &tree(b"kernal"));
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("boot/keel-kernel: first difference at byte 4"));
    }

    #[test]
    fn hash_files() {
        let a = hash_lines(&tree(b"kernel"));
        assert_eq!(a.lines().count(), 4);
        assert_eq!(same_hashes(&a, &a), Ok(()));
        let b = hash_lines(&tree(b"kernal"));
        let err = same_hashes(&a, &b).unwrap_err();
        assert!(err.contains("boot/keel-kernel"), "{err}");
        assert!(!err.contains("initramfs"), "{err}");
        // An empty, cut or reordered file never matches.
        assert!(same_hashes("", "").is_err());
        let cut: String = a.lines().take(3).map(|l| format!("{l}\n")).collect();
        assert!(same_hashes(&cut, &cut).is_err());
        let reordered: String = a.lines().rev().map(|l| format!("{l}\n")).collect();
        assert!(same_hashes(&reordered, &reordered).is_err());
        assert!(same_hashes("nothing  boot/keel-kernel\n", "x").is_err());
    }
}
