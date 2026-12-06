pub(crate) mod decompile;
pub(crate) mod download;
pub(crate) mod globals;
pub(crate) mod til;
pub(crate) mod types;

use std::process::ExitCode;

use anyhow::Result;

use crate::layout::Layout;
use crate::output;
use crate::output::summary::Row;

fn finish(layout: &Layout, rows: &[Row]) -> Result<ExitCode> {
    let path = layout.summary();
    output::summary::write(&path, rows)?;
    output::summary::print(rows, &path);
    Ok(output::summary::exit_code(rows))
}
