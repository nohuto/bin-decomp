use std::process::ExitCode;

use anyhow::Result;

use super::decompile::{self, Parts};
use crate::cli::Ida;

pub(crate) fn run(ida: &Ida) -> Result<ExitCode> {
    decompile::export(ida, Parts::Globals)
}
