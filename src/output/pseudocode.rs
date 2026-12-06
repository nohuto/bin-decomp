use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::naming;
use crate::ida::records::{Body, Function};

pub(crate) struct Written {
    pub(crate) functions: usize,
    pub(crate) failed: usize,
}

pub(crate) fn write(folder: &Path, functions: &[Function]) -> Result<Written> {
    if folder.exists() {
        fs::remove_dir_all(folder).with_context(|| format!("clearing {}", folder.display()))?;
    }
    fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
    let stems = naming::stems(
        functions
            .iter()
            .map(|function| (function.name.as_str(), function.demangled.as_deref())),
    );
    let mut index = String::from("name\trva\tsection\tfile\n");
    let mut failed = 0;
    let mut rows: Vec<(&Function, &String)> = functions.iter().zip(&stems).collect();
    rows.sort_by_key(|(function, _)| function.rva);
    for (function, stem) in rows {
        let file = format!("{stem}.c");
        failed += usize::from(matches!(function.body, Body::Failure { .. }));
        let path = folder.join(&file);
        fs::write(&path, text(function)).with_context(|| format!("writing {}", path.display()))?;
        let _ = writeln!(
            index,
            "{}\t0x{:X}\t{}\t{file}",
            function.name, function.rva, function.section
        );
    }
    let path = folder.join("_index.tsv");
    fs::write(&path, index).with_context(|| format!("writing {}", path.display()))?;
    Ok(Written {
        functions: functions.len(),
        failed,
    })
}

fn text(function: &Function) -> String {
    let mut text = format!("/*\n * XREFs of {}\n", function.name);
    for (title, names) in [
        ("Callers", &function.callers),
        ("Callees", &function.callees),
    ] {
        let _ = writeln!(text, " * {title}:");
        let mut sorted: Vec<&String> = names.iter().collect();
        sorted.sort_by_key(|name| (name.to_lowercase(), *name));
        if sorted.is_empty() {
            text.push_str(" *     <none>\n");
        }
        for name in sorted {
            let _ = writeln!(text, " *     {name}");
        }
    }
    text.push_str(" */\n\n");
    match &function.body {
        Body::Pseudocode(pseudocode) => text.push_str(pseudocode),
        Body::Failure {
            reason,
            disassembly,
        } => {
            let _ = writeln!(
                text,
                "/*\n * Hex-Rays decompilation failed for {}",
                function.name
            );
            let _ = writeln!(
                text,
                " * Reason: {reason}\n * Fallback: raw IDA disassembly follows.\n *"
            );
            for line in disassembly {
                let _ = writeln!(text, " * {line}");
            }
            text.push_str(" */\n");
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{text, write};
    use crate::ida::records::{self, Body, Function, Record};

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn function(callers: &[&str], body: Body) -> Function {
        Function {
            name: "HidpDriverUnload".to_owned(),
            demangled: None,
            rva: 0x3A670,
            section: ".text".to_owned(),
            callers: callers.iter().map(ToString::to_string).collect(),
            callees: [
                "_guard_dispatch_icall_nop",
                "WPP_RECORDER_SF_",
                "DerefDriverExt",
            ]
            .map(str::to_owned)
            .to_vec(),
            body,
        }
    }

    #[test]
    fn header_lists_names_sorted() {
        let text = text(&function(
            &[],
            Body::Pseudocode("void HidpDriverUnload()\n{\n}\n".to_owned()),
        ));
        assert_eq!(
            text,
            "/*\n * XREFs of HidpDriverUnload\n * Callers:\n *     <none>\n * Callees:\n *     _guard_dispatch_icall_nop\n *     DerefDriverExt\n *     WPP_RECORDER_SF_\n */\n\nvoid HidpDriverUnload()\n{\n}\n"
        );
    }

    #[test]
    fn failure_keeps_reason_and_disassembly() {
        let body = Body::Failure {
            reason: "call analysis failed".to_owned(),
            disassembly: vec!["sub     rsp, 28h".to_owned(), "retn".to_owned()],
        };
        let text = text(&function(&["b", "A"], body));
        assert!(text.contains(" * Callers:\n *     A\n *     b\n"));
        assert!(text.ends_with(
            "/*\n * Hex-Rays decompilation failed for HidpDriverUnload\n * Reason: call analysis failed\n * Fallback: raw IDA disassembly follows.\n *\n * sub     rsp, 28h\n * retn\n */\n"
        ));
    }

    #[test]
    fn real_stream_writes_the_expected_tree() {
        let data = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("data");
        let functions: Vec<Function> = records::read(&data.join("hidclass.jsonl"))
            .unwrap()
            .into_iter()
            .map(|Record::Function(function)| function)
            .collect();
        let scratch =
            Scratch(std::env::temp_dir().join(format!("bin-decomp-test-{}", std::process::id())));
        let written = write(&scratch.0, &functions).unwrap();
        assert_eq!((written.functions, written.failed), (6, 3));
        let expected = data.join("hidclass");
        let mut names: Vec<_> = fs::read_dir(&expected)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        let mut actual: Vec<_> = fs::read_dir(&scratch.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        actual.sort();
        assert_eq!(actual, names);
        for name in names {
            let left = fs::read_to_string(scratch.0.join(&name)).unwrap();
            let right = fs::read_to_string(expected.join(&name)).unwrap();
            assert_eq!(left, right, "{}", name.to_string_lossy());
        }
    }
}
