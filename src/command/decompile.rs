use std::cmp::Reverse;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};

use crate::cli::{Decompile, Ida};
use crate::fetch::{self, Downloaded, Mode};
use crate::ida::records::{Function, Global};
use crate::ida::{self, records};
use crate::jobs;
use crate::layout::Layout;
use crate::output;
use crate::output::summary::Row;

#[derive(Clone, Copy)]
pub(crate) enum Parts {
    Functions,
    Globals,
    Both,
}

impl Parts {
    fn functions(self) -> bool {
        !matches!(self, Self::Globals)
    }

    fn globals(self) -> bool {
        !matches!(self, Self::Functions)
    }
}

pub(crate) fn run(decompile: &Decompile) -> Result<ExitCode> {
    let parts = if decompile.globals {
        Parts::Both
    } else {
        Parts::Functions
    };
    export(&decompile.ida, parts)
}

pub(crate) fn export(ida: &Ida, parts: Parts) -> Result<ExitCode> {
    let layout = Layout::new(&ida.fetch.output_root, SystemTime::now())?;
    let export = Export::new(ida, &layout, parts)?;
    let Some(fetched) = fetch::stage(&ida.fetch, &layout)? else {
        return Ok(ExitCode::SUCCESS);
    };

    let (mut rows, mut groups) =
        super::grouped(fetched, |downloaded| downloaded.binary.sha256.clone());
    groups.sort_by_cached_key(|group| {
        Reverse(fs::metadata(&group[0].1.binary.path).map_or(0, |metadata| metadata.len()))
    });

    let exported = jobs::run(&groups, ida.workers, |group| export.group(group));
    rows.extend(exported.into_iter().flatten());
    super::finish(&layout, &rows)
}

struct Export<'a> {
    ida: &'a Ida,
    layout: &'a Layout,
    parts: Parts,
    tils: [PathBuf; 3],
    symbol_path: String,
}

impl<'a> Export<'a> {
    fn new(ida: &'a Ida, layout: &'a Layout, parts: Parts) -> Result<Self> {
        let tils = [ida::PHNT_TIL, ida::KERNEL_TIL, ida::USER_TIL].map(|name| layout.til(name));
        if let Some(missing) = tils.iter().find(|til| !til.is_file()) {
            bail!(
                "{} is missing, run the til subcommand first",
                missing.display()
            );
        }
        ida::check(&ida.idat)?;
        Ok(Self {
            ida,
            layout,
            parts,
            tils,
            symbol_path: format!("srv*{}", layout.symbols().display()),
        })
    }

    fn group(&self, group: &[(Row, Downloaded)]) -> Vec<Row> {
        let first = &group[0].1;
        let started = Instant::now();
        let read = self.records(first).and_then(|records| {
            let image = if self.parts.globals() {
                fs::read(&first.binary.path)
                    .with_context(|| format!("reading {}", first.binary.path.display()))?
            } else {
                Vec::new()
            };
            Ok((records, image))
        });
        let ((functions, globals), image) = match read {
            Ok(read) => read,
            Err(error) => {
                return group
                    .iter()
                    .map(|(row, _)| row.clone().failed(format!("{error:#}")))
                    .collect();
            }
        };
        let seconds = started.elapsed().as_secs();
        group
            .iter()
            .map(|(row, downloaded)| {
                let mut written = row.clone().seconds(seconds);
                let (release, file) = (downloaded.release, &downloaded.file);
                if self.parts.functions() {
                    let folder = self.layout.pseudocode(release, file);
                    match output::pseudocode::write(&folder, &functions) {
                        Ok(failed) => written = written.functions(functions.len(), failed),
                        Err(error) => return row.clone().failed(format!("{error:#}")),
                    }
                }
                if self.parts.globals() {
                    let folder = self.layout.globals(release, file);
                    match output::globals::write(&folder, &globals, &image) {
                        Ok(()) => written = written.globals(globals.len()),
                        Err(error) => return row.clone().failed(format!("{error:#}")),
                    }
                }
                written
            })
            .collect()
    }

    fn records(&self, downloaded: &Downloaded) -> Result<(Vec<Function>, Vec<Global>)> {
        let [phnt, kernel, user] = &self.tils;
        let (mode, til) = match fetch::mode(&downloaded.binary.path)? {
            Mode::Kernel => ("kernel", kernel),
            Mode::User => ("user", user),
        };
        let tils = format!("{};{}", phnt.display(), til.display());
        let parts = match self.parts {
            Parts::Functions => "functions",
            Parts::Globals => "globals",
            Parts::Both => "functions,globals",
        };
        let folder = self.layout.job(&downloaded.file, &downloaded.binary.sha256);
        let log = self.layout.ida_log(&downloaded.file, downloaded.release);
        let job = ida::Job {
            idat: &self.ida.idat,
            input: ida::Input::Binary(&downloaded.binary.path),
            script: ida::EXPORT,
            files: ida::EXPORT_MODULES.to_vec(),
            env: vec![
                ("_NT_SYMBOL_PATH", (&self.symbol_path).into()),
                ("BIN_DECOMP_RECORDS", folder.join("records.jsonl").into()),
                ("BIN_DECOMP_TILS", tils.into()),
                ("BIN_DECOMP_WDK_TIL", kernel.into()),
                ("BIN_DECOMP_MODE", mode.into()),
                ("BIN_DECOMP_EXPORT", parts.into()),
            ],
            folder,
            log: log.clone(),
            timeout: Duration::from_secs(self.ida.timeout_seconds),
        };
        ida::run(&job, |folder| {
            if !ida::pdb_loaded(&ida::log(&log)?) {
                bail!("IDA didnt load the PDB, see {}", log.display());
            }
            records::read(&folder.join("records.jsonl"))
        })
    }
}
