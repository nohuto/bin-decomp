mod binaries;
mod download;
mod pdb;
mod pe;
mod release;
mod winbindex;

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::Result;

use crate::cli::Fetch;
use crate::jobs;
use crate::layout::Layout;
use crate::output::summary::Row;
use winbindex::{Candidate, Index};

pub(crate) use download::{Binary, archive};
pub(crate) use pe::{Mode, Version, mode};
pub(crate) use release::Release;

pub(crate) type Fetched = (Row, Option<Downloaded>);

pub(crate) struct Downloaded {
    pub(crate) file: String,
    pub(crate) release: Release,
    pub(crate) binary: Binary,
    pub(crate) pdb: PathBuf,
}

pub(crate) fn stage(fetch: &Fetch, layout: &Layout) -> Result<Option<Vec<Fetched>>> {
    let binaries = binaries::selected(fetch)?;
    if fetch.list_binaries {
        for binary in &binaries {
            println!("{binary}");
        }
        return Ok(None);
    }
    let selected: BTreeSet<Release> = fetch
        .releases
        .iter()
        .map(|text| Release::from_selector(text))
        .collect::<Result<_>>()?;
    let agent = download::agent();

    let indexes = jobs::run(&binaries, fetch.download_workers, |file| {
        Index::fetch(&agent, file)
    });
    let mut fetched = Vec::new();
    let mut tasks: Vec<(&str, Release, Vec<Candidate>)> = Vec::new();
    for (file, index) in binaries.iter().zip(indexes) {
        let index = match index {
            Ok(index) => index,
            Err(error) => {
                fetched.push((Row::new(file, &"all").failed(format!("{error:#}")), None));
                continue;
            }
        };
        let releases = if selected.is_empty() {
            index.releases()
        } else {
            selected.iter().copied().collect()
        };
        for release in releases {
            let candidates = index.candidates(release);
            if candidates.is_empty() {
                let row = Row::new(file, &release).failed("no Winbindex entry for this release");
                fetched.push((row, None));
            } else {
                tasks.push((file, release, candidates));
            }
        }
    }

    fetched.extend(jobs::run(
        &tasks,
        fetch.download_workers,
        |(file, release, candidates)| {
            let row = Row::new(file, release);
            match download::binary(&agent, layout, file, candidates, fetch.strict_hash) {
                Err(error) => (row.failed(format!("{error:#}")), None),
                Ok(None) => (row.failed("no download matched the Winbindex hash"), None),
                Ok(Some(binary)) => {
                    let row = row.downloaded(&binary);
                    match pdb::fetch(&agent, layout, &binary.path) {
                        Ok(pdb) => {
                            let file = (*file).to_owned();
                            (
                                row,
                                Some(Downloaded {
                                    file,
                                    release: *release,
                                    binary,
                                    pdb,
                                }),
                            )
                        }
                        Err(error) => (row.failed(format!("pdb: {error:#}")), None),
                    }
                }
            }
        },
    ));
    Ok(Some(fetched))
}
