pub(crate) mod globals;
mod naming;
pub(crate) mod pseudocode;
pub(crate) mod summary;
pub(crate) mod types;

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

fn fresh(folder: &Path) -> Result<()> {
    if folder.exists() {
        fs::remove_dir_all(folder).with_context(|| format!("clearing {}", folder.display()))?;
    }
    fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))
}

#[cfg(test)]
mod fixture {
    use std::fs;
    use std::path::{Path, PathBuf};

    use crate::ida::records::{self, Function, Global};

    pub(super) struct Scratch(pub(super) PathBuf);

    impl Scratch {
        pub(super) fn new(name: &str) -> Self {
            Self(std::env::temp_dir().join(format!("bin-decomp-{name}-{}", std::process::id())))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(super) fn data() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(r"tests\data")
    }

    pub(super) fn stream() -> (Vec<Function>, Vec<Global>) {
        records::read(&data().join("hidclass.jsonl")).unwrap()
    }

    pub(super) fn assert_tree(actual: &Path, expected: &Path) {
        let names = |folder: &Path| {
            let mut names: Vec<_> = fs::read_dir(folder)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let expected_names = names(expected);
        assert_eq!(names(actual), expected_names);
        for name in expected_names {
            let left = fs::read_to_string(actual.join(&name)).unwrap();
            let right = fs::read_to_string(expected.join(&name)).unwrap();
            assert_eq!(left, right, "{}", name.to_string_lossy());
        }
    }
}
