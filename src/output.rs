pub(crate) mod globals;
mod naming;
pub(crate) mod pseudocode;
pub(crate) mod summary;
pub(crate) mod types;

#[cfg(test)]
mod fixture {
    use std::fs;
    use std::path::{Path, PathBuf};

    use crate::ida::records::{self, Function, Global, Record};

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
        let mut functions = Vec::new();
        let mut globals = Vec::new();
        for record in records::read(&data().join("hidclass.jsonl")).unwrap() {
            match record {
                Record::Function(function) => functions.push(function),
                Record::Global(global) => globals.push(global),
            }
        }
        (functions, globals)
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
