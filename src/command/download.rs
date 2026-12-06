use std::process::ExitCode;
use std::time::SystemTime;

use anyhow::Result;

use crate::cli::Fetch;
use crate::fetch;
use crate::layout::Layout;

pub(crate) fn run(fetch: &Fetch) -> Result<ExitCode> {
    let layout = Layout::new(&fetch.output_root, SystemTime::now())?;
    let Some(fetched) = fetch::stage(fetch, &layout)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let rows: Vec<_> = fetched.into_iter().map(|(row, _)| row).collect();
    super::finish(&layout, &rows)
}
