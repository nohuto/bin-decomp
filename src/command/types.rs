use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};

use crate::cli::Fetch;
use crate::fetch::{self, Downloaded};
use crate::jobs;
use crate::layout::Layout;
use crate::output;
use crate::output::summary::Row;

const PDBRIPPER: &str = "pdbripper-2.03";
const PDBRIPPER_URL: &str =
    "https://github.com/horsicq/PDBRipper/releases/download/2.03/pdbripper_win32_portable_2.03.zip";
const PDBRIPPER_SHA256: &str = "c9fb57c9c762a391c7910fd27d8b9fa6b2e28acab6e85652c167bc25ef4916fb";

pub(crate) fn run(fetch: &Fetch) -> Result<ExitCode> {
    let layout = Layout::new(&fetch.output_root, SystemTime::now())?;
    let ripper = pdbripper(&layout)?;
    let Some(fetched) = fetch::stage(fetch, &layout)? else {
        return Ok(ExitCode::SUCCESS);
    };

    let mut rows = Vec::new();
    let mut by_pdb: BTreeMap<PathBuf, Vec<(Row, Downloaded)>> = BTreeMap::new();
    for (row, downloaded) in fetched {
        match downloaded {
            Some(downloaded) => by_pdb
                .entry(downloaded.pdb.clone())
                .or_default()
                .push((row, downloaded)),
            None => rows.push(row),
        }
    }
    let groups: Vec<Vec<(Row, Downloaded)>> = by_pdb.into_values().collect();
    let written = jobs::run(&groups, fetch.download_workers, |group| {
        let started = Instant::now();
        let export = rip(&ripper, &layout, &group[0].1);
        let seconds = started.elapsed().as_secs();
        group
            .iter()
            .map(|(row, downloaded)| {
                let written = export
                    .as_ref()
                    .map_err(|error| anyhow!("{error:#}"))
                    .and_then(|export| {
                        let folder = layout.types(downloaded.release, &downloaded.file);
                        output::types::write(&folder, export)
                    });
                match written {
                    Ok(types) => row.clone().types(types).seconds(seconds),
                    Err(error) => row.clone().failed(format!("{error:#}")),
                }
            })
            .collect::<Vec<_>>()
    });
    rows.extend(written.into_iter().flatten());
    super::finish(&layout, &rows)
}

fn pdbripper(layout: &Layout) -> Result<PathBuf> {
    let folder = layout.tool(PDBRIPPER);
    let exe = folder.join("pdbripperc.exe");
    if !exe.is_file() {
        fetch::archive(PDBRIPPER_URL, Some(PDBRIPPER_SHA256), &folder)?;
    }
    if !exe.is_file() {
        bail!("{} has no pdbripperc.exe", folder.display());
    }
    Ok(exe)
}

fn rip(ripper: &Path, layout: &Layout, downloaded: &Downloaded) -> Result<String> {
    let folder = layout.job(&downloaded.file, &downloaded.binary.sha256);
    fs::create_dir_all(&folder).with_context(|| format!("creating {}", folder.display()))?;
    let export = folder.join("types.cpp");
    let text = Command::new(ripper)
        .args(["-p", "-c", "-f", "-s", "-n", "-o"])
        .arg(&export)
        .arg(&downloaded.pdb)
        .current_dir(ripper.parent().unwrap_or(ripper))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("starting {}", ripper.display()))
        .and_then(|status| {
            if !status.success() {
                bail!("pdbripper exited with {status}");
            }
            let bytes = fs::read(&export)
                .with_context(|| format!("pdbripper wrote no {}", export.display()))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        });
    let _ = fs::remove_dir_all(&folder);
    text
}
