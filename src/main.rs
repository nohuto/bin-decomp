use clap::Parser;

fn main() -> anyhow::Result<()> {
    bin_decomp::run(&bin_decomp::cli::Cli::parse())
}
