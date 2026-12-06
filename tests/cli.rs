use std::path::PathBuf;

use bin_decomp::cli::{Cli, Command};
use clap::{CommandFactory, Parser};

fn parse(args: &str) -> Result<Command, clap::Error> {
    Cli::try_parse_from(["bin-decomp"].into_iter().chain(args.split_whitespace()))
        .map(|cli| cli.command)
}

#[track_caller]
fn rejects(args: &str) {
    assert!(parse(args).is_err(), "accepted: {args}");
}

#[test]
fn definition_is_valid() {
    Cli::command().debug_assert();
}

#[test]
fn options_belong_to_their_subcommand() {
    rejects("download --idat x");
    rejects("download --globals");
    rejects("globals --globals");
    rejects("types --tils");
    rejects("til --only ntoskrnl.exe");
    rejects("til --releases 25H2");
    rejects("decompile --pdbripper x");
    rejects("decompile ntoskrnl.exe");
}

#[test]
fn lists_split_at_commas() {
    let Ok(Command::Download(fetch)) =
        parse("download --only tcpip.sys,ntoskrnl.exe --releases 24H2,25H2")
    else {
        panic!("download did not parse");
    };
    assert_eq!(fetch.only, ["tcpip.sys", "ntoskrnl.exe"]);
    assert_eq!(fetch.releases, ["24H2", "25H2"]);
    assert_eq!(fetch.exclude, Vec::<String>::new());
}

#[test]
fn tils_default_to_phnt_and_can_be_emptied() {
    let Ok(Command::Globals(ida)) = parse("globals") else {
        panic!("globals did not parse");
    };
    assert_eq!(ida.tils.len(), 1);
    assert!(ida.tils[0].ends_with("phnt64_win11.til"));

    let Ok(Command::Globals(ida)) = parse("globals --tils") else {
        panic!("globals --tils did not parse");
    };
    assert_eq!(ida.tils, Vec::<PathBuf>::new());

    let Ok(Command::Decompile(decompile)) = parse("decompile --globals --tils a.til b.til") else {
        panic!("decompile did not parse");
    };
    assert!(decompile.globals);
    assert_eq!(
        decompile.ida.tils,
        [PathBuf::from("a.til"), PathBuf::from("b.til")]
    );
}
