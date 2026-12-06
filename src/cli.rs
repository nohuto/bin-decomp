use std::path::PathBuf;
use std::thread;

use clap::{Args, Parser, Subcommand};

const IDAT: &str = r"C:\Program Files\IDA Professional 9.0\idat.exe";
const KITS: &str = r"C:\Program Files (x86)\Windows Kits\10";

#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Download(Fetch),
    Decompile(Decompile),
    Globals(Ida),
    Types(Types),
    Til(Til),
}

#[derive(Debug, Args)]
pub struct Fetch {
    #[arg(long, value_delimiter = ',')]
    pub releases: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    pub exclude: Vec<String>,
    #[arg(long)]
    pub list_binaries: bool,
    #[arg(long)]
    pub output_root: Option<PathBuf>,
    #[arg(long, default_value_t = cpus().saturating_mul(2).clamp(4, 24))]
    pub download_workers: usize,
    #[arg(long)]
    pub strict_hash: bool,
}

#[derive(Debug, Args)]
pub struct Ida {
    #[command(flatten)]
    pub fetch: Fetch,
    #[arg(long, default_value = IDAT)]
    pub idat: PathBuf,
    #[arg(long, default_value_t = cpus().min(8))]
    pub workers: usize,
    #[arg(long, default_value_t = 5400)]
    pub timeout_seconds: u64,
    #[arg(long, num_args = 0.., default_values_os_t = [documents().join(r"IDA_PHNT_TYPES\IDA_TIL\phnt64_win11.til")])]
    pub tils: Vec<PathBuf>,
}

#[derive(Debug, Args)]
pub struct Decompile {
    #[command(flatten)]
    pub ida: Ida,
    #[arg(long)]
    pub globals: bool,
}

#[derive(Debug, Args)]
pub struct Types {
    #[command(flatten)]
    pub fetch: Fetch,
    #[arg(long, default_value_os_t = documents().join(r"pdbripper\pdbripperc.exe"))]
    pub pdbripper: PathBuf,
}

#[derive(Debug, Args)]
pub struct Til {
    #[arg(long)]
    pub output_root: Option<PathBuf>,
    #[arg(long, default_value = IDAT)]
    pub idat: PathBuf,
    #[arg(long, default_value = KITS)]
    pub kits: PathBuf,
}

fn cpus() -> usize {
    thread::available_parallelism().map_or(4, usize::from)
}

fn documents() -> PathBuf {
    PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join("Documents")
}
