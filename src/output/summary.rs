use std::fmt;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result};

use crate::fetch::Binary;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ok,
    Unverified,
    Failed,
}

#[derive(Clone, Debug)]
pub(crate) struct Row {
    binary: String,
    release: String,
    status: Status,
    reason: String,
    version: String,
    sha256: String,
    functions: String,
    failed: String,
    globals: String,
    types: String,
    seconds: String,
}

impl Row {
    pub(crate) fn new(binary: &str, release: &dyn fmt::Display) -> Self {
        Self {
            binary: binary.to_owned(),
            release: release.to_string(),
            status: Status::Ok,
            reason: String::new(),
            version: String::new(),
            sha256: String::new(),
            functions: String::new(),
            failed: String::new(),
            globals: String::new(),
            types: String::new(),
            seconds: String::new(),
        }
    }

    pub(crate) fn downloaded(mut self, binary: &Binary) -> Self {
        self.status = if binary.verified {
            Status::Ok
        } else {
            Status::Unverified
        };
        self.version = binary
            .version
            .map(|version| version.to_string())
            .unwrap_or_default();
        self.sha256.clone_from(&binary.sha256);
        self
    }

    pub(crate) fn functions(mut self, functions: usize, failed: usize) -> Self {
        self.functions = functions.to_string();
        self.failed = failed.to_string();
        self
    }

    pub(crate) fn globals(mut self, globals: usize) -> Self {
        self.globals = globals.to_string();
        self
    }

    pub(crate) fn types(mut self, types: usize) -> Self {
        self.types = types.to_string();
        self
    }

    pub(crate) fn seconds(mut self, seconds: u64) -> Self {
        self.seconds = seconds.to_string();
        self
    }

    pub(crate) fn failed(mut self, reason: impl Into<String>) -> Self {
        self.status = Status::Failed;
        self.reason = reason.into();
        self
    }
}

pub(crate) fn write(path: &Path, rows: &[Row]) -> Result<()> {
    let mut csv = String::from(
        "binary,release,status,reason,version,sha256,functions,failed,globals,types,seconds\n",
    );
    for row in rows {
        let status = match row.status {
            Status::Ok => "ok",
            Status::Unverified => "unverified",
            Status::Failed => "failed",
        };
        let fields = [
            &row.binary,
            &row.release,
            status,
            &row.reason,
            &row.version,
            &row.sha256,
            &row.functions,
            &row.failed,
            &row.globals,
            &row.types,
            &row.seconds,
        ];
        csv.push_str(&fields.map(field).join(","));
        csv.push('\n');
    }
    fs::create_dir_all(path.parent().unwrap_or(path))
        .and_then(|()| fs::write(path, csv))
        .with_context(|| format!("writing {}", path.display()))
}

pub(crate) fn print(rows: &[Row], path: &Path) {
    for row in rows.iter().filter(|row| row.status == Status::Failed) {
        eprintln!("{} {}: {}", row.binary, row.release, row.reason);
    }
    let count = |status| rows.iter().filter(|row| row.status == status).count();
    eprintln!(
        "{} ok, {} unverified, {} failed, summary in {}",
        count(Status::Ok),
        count(Status::Unverified),
        count(Status::Failed),
        path.display()
    );
}

pub(crate) fn exit_code(rows: &[Row]) -> ExitCode {
    if rows.iter().any(|row| row.status == Status::Failed) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn field(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::field;

    #[test]
    fn csv_fields() {
        assert_eq!(field("tcpip.sys"), "tcpip.sys");
        assert_eq!(field("index: HTTP 404, gone"), "\"index: HTTP 404, gone\"");
        assert_eq!(field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(field(""), "");
    }
}
