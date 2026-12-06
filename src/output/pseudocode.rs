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
    let mut index = String::from("name\trva\tsection\tfile\tinstruction_hash\n");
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
            "{}\t0x{:X}\t{}\t{file}\t{}",
            function.name, function.rva, function.section, function.instruction_hash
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
    use super::super::fixture;
    use super::{text, write};
    use crate::ida::records::{Body, Function};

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
            instruction_hash: "0123456789abcdef".to_owned(),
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
        let (functions, _) = fixture::stream();
        let scratch = fixture::Scratch::new("pseudocode");
        let written = write(&scratch.0, &functions).unwrap();
        assert_eq!((written.functions, written.failed), (6, 3));
        fixture::assert_tree(&scratch.0, &fixture::data().join("hidclass"));
    }
}
