pub mod cli;

use cli::{Cli, Command};

pub fn run(cli: &Cli) -> anyhow::Result<()> {
    let name = match cli.command {
        Command::Download(_) => "download",
        Command::Decompile(_) => "decompile",
        Command::Globals(_) => "globals",
        Command::Types(_) => "types",
        Command::Til(_) => "til",
    };
    anyhow::bail!("{name} is not built yet")
}
