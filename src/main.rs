use std::process::ExitCode;

use clap::Parser;

fn main() -> anyhow::Result<ExitCode> {
    bin_decomp::run(&bin_decomp::cli::Cli::parse())
}
