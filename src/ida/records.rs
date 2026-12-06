use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Record {
    Function(Function),
    Global(Global),
}

#[derive(Debug, Deserialize)]
pub(crate) struct Function {
    pub(crate) name: String,
    pub(crate) demangled: Option<String>,
    pub(crate) rva: u64,
    pub(crate) section: String,
    pub(crate) callers: Vec<String>,
    pub(crate) callees: Vec<String>,
    pub(crate) instruction_hash: String,
    pub(crate) body: Body,
}

#[derive(Debug, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct Global {
    pub(crate) name: String,
    pub(crate) demangled: Option<String>,
    pub(crate) identifier: String,
    pub(crate) rva: u64,
    pub(crate) section: String,
    pub(crate) declaration: String,
    pub(crate) type_text: String,
    pub(crate) size: u64,
    pub(crate) scalar: bool,
    pub(crate) floating: bool,
    pub(crate) signed: bool,
    pub(crate) pointer: bool,
    pub(crate) file_offset: Option<u64>,
    pub(crate) file_size: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Body {
    Pseudocode(String),
    Failure {
        reason: String,
        disassembly: Vec<String>,
    },
}

pub(crate) fn read(path: &Path) -> Result<(Vec<Function>, Vec<Global>)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let (mut functions, mut globals) = (Vec::new(), Vec::new());
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("reading {}", path.display()))?;
        match serde_json::from_str(&line)
            .with_context(|| format!("{} line {}", path.display(), index + 1))?
        {
            Record::Function(function) => functions.push(function),
            Record::Global(global) => globals.push(global),
        }
    }
    Ok((functions, globals))
}

#[cfg(test)]
mod tests {
    use super::{Body, Record};

    #[test]
    fn records_from_the_script() {
        let lines = [
            r#"{"kind": "function", "name": "?ReadEntries@SC_GPT@@QEAAJXZ", "demangled": "SC_GPT::ReadEntries", "rva": 4096, "section": ".text", "callers": [], "callees": ["memset"], "instruction_hash": "0123456789abcdef", "body": {"pseudocode": "void f()\n{\n}\n"}}"#,
            r#"{"kind": "function", "name": "WPP_RECORDER_SF_", "demangled": null, "rva": 8192, "section": "PAGE", "callers": ["a"], "callees": [], "instruction_hash": "fedcba9876543210", "body": {"failure": {"reason": "call analysis failed", "disassembly": ["ret"]}}}"#,
        ];
        let records: Vec<Record> = lines
            .iter()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let [Record::Function(first), Record::Function(second)] = &records[..] else {
            panic!("two function records expected");
        };
        assert_eq!(first.demangled.as_deref(), Some("SC_GPT::ReadEntries"));
        assert!(matches!(&first.body, Body::Pseudocode(text) if text.starts_with("void f()")));
        assert!(
            matches!(&second.body, Body::Failure { reason, .. } if reason == "call analysis failed")
        );
        assert_eq!(second.rva, 8192);
    }
}
