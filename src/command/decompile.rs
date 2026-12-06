use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fs;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, bail};

use crate::cli::Decompile;
use crate::fetch::{self, Downloaded};
use crate::ida::records::Record;
use crate::ida::{self, records};
use crate::jobs;
use crate::layout::Layout;
use crate::output;
use crate::output::summary::Row;

pub(crate) fn run(decompile: &Decompile) -> Result<()> {
    if decompile.globals {
        bail!("decompile --globals is not built yet");
    }
    let ida = &decompile.ida;
    let layout = Layout::new(&ida.fetch.output_root, SystemTime::now());
    let tils = [layout.til("phnt.til")];
    if let Some(missing) = tils.iter().find(|til| !til.is_file()) {
        bail!(
            "{} is missing, run the til subcommand first",
            missing.display()
        );
    }
    if !ida.idat.is_file() {
        bail!("{} does not exist, pass --idat", ida.idat.display());
    }
    let Some(fetched) = fetch::stage(&ida.fetch, &layout)? else {
        return Ok(());
    };

    let mut rows = Vec::new();
    let mut by_hash: BTreeMap<String, Vec<(Row, Downloaded)>> = BTreeMap::new();
    for (row, downloaded) in fetched {
        match downloaded {
            Some(downloaded) => {
                let sha256 = downloaded.binary.sha256.clone();
                by_hash.entry(sha256).or_default().push((row, downloaded));
            }
            None => rows.push(row),
        }
    }
    let mut groups: Vec<Vec<(Row, Downloaded)>> = by_hash.into_values().collect();
    groups.sort_by_cached_key(|group| {
        Reverse(fs::metadata(&group[0].1.binary.path).map_or(0, |metadata| metadata.len()))
    });

    let timeout = Duration::from_secs(ida.timeout_seconds);
    let symbol_path = format!("srv*{}", layout.symbols().display());
    let til_list: Vec<String> = tils.iter().map(|til| til.display().to_string()).collect();
    let til_list = til_list.join(";");
    let decompiled = jobs::run(&groups, ida.workers, |group| {
        let first = &group[0].1;
        let folder = layout.job(&first.file, &first.binary.sha256);
        let log = layout.ida_log(&first.file, first.release);
        let job = ida::Job {
            idat: &ida.idat,
            input: ida::Input::Binary(&first.binary.path),
            script: ida::EXPORT,
            files: Vec::new(),
            env: vec![
                ("_NT_SYMBOL_PATH", symbol_path.clone().into()),
                ("BIN_DECOMP_RECORDS", folder.join("records.jsonl").into()),
                ("BIN_DECOMP_TILS", til_list.clone().into()),
            ],
            folder,
            log: log.clone(),
            timeout,
        };
        let started = Instant::now();
        let records = ida::run(&job, |folder| {
            if !ida::pdb_loaded(&ida::log(&log)?) {
                bail!("IDA did not load the PDB, see {}", log.display());
            }
            records::read(&folder.join("records.jsonl"))
        });
        let records = match records {
            Ok(records) => records,
            Err(error) => {
                return group
                    .iter()
                    .map(|(row, _)| row.clone().failed(format!("{error:#}")))
                    .collect();
            }
        };
        let seconds = started.elapsed().as_secs();
        let functions: Vec<_> = records
            .into_iter()
            .map(|Record::Function(function)| function)
            .collect();
        group
            .iter()
            .map(|(row, downloaded)| {
                let folder = layout.pseudocode(downloaded.release, &downloaded.file);
                match output::pseudocode::write(&folder, &functions) {
                    Ok(written) => {
                        row.clone()
                            .decompiled(written.functions, written.failed, seconds)
                    }
                    Err(error) => row.clone().failed(format!("{error:#}")),
                }
            })
            .collect::<Vec<_>>()
    });
    rows.extend(decompiled.into_iter().flatten());
    super::finish(&layout, &rows)
}
