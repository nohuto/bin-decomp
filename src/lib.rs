pub mod cli;

mod command;
mod fetch;
mod ida;
mod jobs;
mod layout;
mod output;

use anyhow::{Result, bail};

use cli::{Cli, Command};

pub fn run(cli: &Cli) -> Result<()> {
    match &cli.command {
        Command::Download(fetch) => command::download::run(fetch),
        Command::Decompile(decompile) => command::decompile::run(decompile),
        Command::Globals(_) => bail!("globals is not built yet"),
        Command::Types(_) => bail!("types is not built yet"),
        Command::Til(til) => command::til::run(til),
    }
}
