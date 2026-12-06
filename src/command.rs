pub(crate) mod decompile;
pub(crate) mod download;
pub(crate) mod globals;
pub(crate) mod til;
pub(crate) mod types;

use std::collections::BTreeMap;
use std::process::ExitCode;

use anyhow::Result;

use crate::fetch::{Downloaded, Fetched};
use crate::layout::Layout;
use crate::output;
use crate::output::summary::Row;

type Group = Vec<(Row, Downloaded)>;

fn grouped<K: Ord>(
    fetched: Vec<Fetched>,
    key: impl Fn(&Downloaded) -> K,
) -> (Vec<Row>, Vec<Group>) {
    let mut rows = Vec::new();
    let mut groups: BTreeMap<K, Group> = BTreeMap::new();
    for (row, downloaded) in fetched {
        match downloaded {
            Some(downloaded) => groups
                .entry(key(&downloaded))
                .or_default()
                .push((row, downloaded)),
            None => rows.push(row),
        }
    }
    (rows, groups.into_values().collect())
}

fn finish(layout: &Layout, rows: &[Row]) -> Result<ExitCode> {
    let path = layout.summary();
    output::summary::write(&path, rows)?;
    output::summary::print(rows, &path);
    Ok(output::summary::exit_code(rows))
}
