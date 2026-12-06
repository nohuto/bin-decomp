use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bin_decomp::cli::Cli;
use clap::Parser;
use sha2::{Digest, Sha256};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) {
    let cli = Cli::parse_from(["bin-decomp"].iter().chain(args));
    assert_eq!(bin_decomp::run(&cli).unwrap(), ExitCode::SUCCESS);
}

fn manifest(folder: &Path) -> String {
    let mut files: Vec<PathBuf> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files.iter().fold(String::new(), |mut manifest, path| {
        let digest = Sha256::digest(fs::read(path).unwrap());
        let hex = digest.iter().fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        let name = path.file_name().unwrap().to_string_lossy();
        let _ = writeln!(manifest, "{name}\t{hex}");
        manifest
    })
}

fn changed(folder: &Path, expected_name: &str) -> Option<String> {
    let actual = manifest(folder);
    let expected_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(r"tests\data")
        .join(expected_name);
    let expected = fs::read_to_string(&expected_path).unwrap_or_default();
    (actual != expected).then(|| {
        fs::write(expected_path.with_extension("actual.tsv"), &actual).unwrap();
        expected_path.display().to_string()
    })
}

#[test]
#[ignore = "needs IDA, the Windows Kits, the MSVC build tools and network"]
fn hidclass_end_to_end() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("bin-decomp-ida-{}", std::process::id())));
    let root = scratch.0.to_str().unwrap();
    let selection = [
        "--only",
        "hidclass.sys",
        "--releases",
        "11-23H2",
        "--output-root",
        root,
    ];
    run(&["til", "--output-root", root]);
    run(&[&["decompile", "--globals"][..], &selection].concat());
    run(&[&["types"][..], &selection].concat());
    let changed: Vec<String> = [
        ("pseudocode", "hidclass-11-23H2.tsv"),
        ("globals", "hidclass-11-23H2-globals.tsv"),
        ("type-layouts", "hidclass-11-23H2-types.tsv"),
    ]
    .iter()
    .filter_map(|(tree, expected)| {
        changed(
            &scratch.0.join(tree).join(r"11-23H2\hidclass.sys"),
            expected,
        )
    })
    .collect();
    assert!(
        changed.is_empty(),
        "output changed, compare {} with the .actual.tsv next to each",
        changed.join(", ")
    );
}
