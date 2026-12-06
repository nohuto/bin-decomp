use std::{env, fs};

use anyhow::{Context, Result, bail};

use crate::cli::Fetch;

pub(super) fn selected(fetch: &Fetch) -> Result<Vec<String>> {
    let names = if fetch.only.is_empty() {
        let path = env::current_exe()?.with_file_name("binaries.txt");
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        listed(&text)
    } else {
        unique(fetch.only.iter().map(String::as_str))
    };
    let names = without(names, &fetch.exclude);
    if names.is_empty() {
        bail!("no binaries selected, see binaries.txt, --only and --exclude");
    }
    Ok(names)
}

fn listed(text: &str) -> Vec<String> {
    unique(
        text.lines()
            .map(|line| line.split_once('#').map_or(line, |(name, _)| name)),
    )
}

fn unique<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut unique: Vec<String> = Vec::new();
    for name in names.map(str::trim).filter(|name| !name.is_empty()) {
        if !unique.iter().any(|kept| kept.eq_ignore_ascii_case(name)) {
            unique.push(name.to_owned());
        }
    }
    unique
}

fn without(names: Vec<String>, excluded: &[String]) -> Vec<String> {
    names
        .into_iter()
        .filter(|name| {
            !excluded
                .iter()
                .any(|excluded| excluded.trim().eq_ignore_ascii_case(name))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{listed, without};

    #[test]
    fn list_skips_comments_blanks_and_repeats() {
        let text = "# kernel\ntcpip.sys\n# ntfs.sys\n\n  #pci.sys\nTcpip.sys\n ntoskrnl.exe   # kernel, HAL\nhidclass.sys#hid\n";
        assert_eq!(listed(text), ["tcpip.sys", "ntoskrnl.exe", "hidclass.sys"]);
    }

    #[test]
    fn exclusion_ignores_case() {
        let names = vec!["tcpip.sys".to_owned(), "ntoskrnl.exe".to_owned()];
        assert_eq!(without(names, &["NTOSKRNL.EXE".to_owned()]), ["tcpip.sys"]);
    }
}
