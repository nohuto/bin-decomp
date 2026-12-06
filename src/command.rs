pub(crate) mod decompile;
pub(crate) mod download;
pub(crate) mod til;

use anyhow::Result;

use crate::layout::Layout;
use crate::output;
use crate::output::summary::Row;

fn finish(layout: &Layout, rows: &[Row]) -> Result<()> {
    let path = layout.summary();
    output::summary::write(&path, rows)?;
    output::summary::print(rows, &path);
    Ok(())
}
