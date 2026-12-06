pub mod cli;

mod command;
mod fetch;
mod ida;
mod jobs;
mod layout;
mod output;

use std::process::ExitCode;

use anyhow::Result;

use cli::{Cli, Command};

pub fn run(cli: &Cli) -> Result<ExitCode> {
    match &cli.command {
        Command::Download(fetch) => command::download::run(fetch),
        Command::Decompile(decompile) => command::decompile::run(decompile),
        Command::Globals(ida) => command::globals::run(ida),
        Command::Types(fetch) => command::types::run(fetch),
        Command::Til(til) => command::til::run(til).map(|()| ExitCode::SUCCESS),
    }
}
