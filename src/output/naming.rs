use std::collections::HashMap;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

const STEM_BYTES: usize = 96;
const HASH_DIGITS: usize = 16;

pub(super) fn stems<'a>(symbols: impl Iterator<Item = (&'a str, Option<&'a str>)>) -> Vec<String> {
    let symbols: Vec<(&str, String)> = symbols
        .map(|(name, demangled)| (name, readable(demangled.unwrap_or(name))))
        .collect();
    let mut groups: HashMap<String, usize> = HashMap::new();
    for (_, stem) in &symbols {
        *groups.entry(stem.to_lowercase()).or_default() += 1;
    }
    symbols
        .into_iter()
        .map(|(name, stem)| {
            if groups[&stem.to_lowercase()] > 1 || stem.len() > STEM_BYTES {
                hashed(&stem, name)
            } else {
                stem
            }
        })
        .collect()
}

fn readable(principal: &str) -> String {
    let stem: String = principal
        .replace("::", ".")
        .chars()
        .map(|c| {
            if c.is_control() || r#"<>:"/\|?*"#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let stem = stem.trim_end_matches(['.', ' ']);
    if stem.is_empty() {
        "_".to_owned()
    } else {
        stem.to_owned()
    }
}

fn hashed(stem: &str, name: &str) -> String {
    let keep = STEM_BYTES - HASH_DIGITS - 1;
    let end = (0..=keep.min(stem.len()))
        .rev()
        .find(|&end| stem.is_char_boundary(end))
        .unwrap_or(0);
    let digest = Sha256::digest(name.as_bytes());
    let mut hashed = format!("{}_", &stem[..end]);
    for byte in &digest[..HASH_DIGITS / 2] {
        let _ = write!(hashed, "{byte:02x}");
    }
    hashed
}

#[cfg(test)]
mod tests {
    use super::stems;

    fn check(symbols: &[(&str, Option<&str>)], expected: &[&str]) {
        let stems = stems(symbols.iter().copied());
        assert_eq!(stems, expected);
    }

    #[test]
    fn plain_and_demangled_names() {
        check(
            &[
                ("HidpDriverUnload", None),
                (
                    "?s_GetProductBuildString@CDesktopWatermark@@SAJPEAG@Z",
                    Some("CDesktopWatermark::s_GetProductBuildString"),
                ),
                ("operator<", None),
                ("trailing. ", None),
            ],
            &[
                "HidpDriverUnload",
                "CDesktopWatermark.s_GetProductBuildString",
                "operator_",
                "trailing",
            ],
        );
    }

    #[test]
    fn every_member_of_a_case_collision_is_hashed() {
        let stems = stems(
            [
                ("WPP_SF__guid_d", None),
                ("WPP_SF__guid_D", None),
                ("?ReadEntries@SC_GPT@@QEAAJXZ", Some("SC_GPT::ReadEntries")),
                ("?ReadEntries@SC_GPT@@QEAAJK@Z", Some("SC_GPT::ReadEntries")),
                ("Unique", None),
            ]
            .into_iter(),
        );
        assert!(stems[0].starts_with("WPP_SF__guid_d_") && stems[1].starts_with("WPP_SF__guid_D_"));
        assert!(
            stems[2].starts_with("SC_GPT.ReadEntries_")
                && stems[3].starts_with("SC_GPT.ReadEntries_")
        );
        assert_ne!(stems[2], stems[3]);
        assert_eq!(stems[2].len(), "SC_GPT.ReadEntries_".len() + 16);
        assert_eq!(stems[4], "Unique");
    }

    #[test]
    fn long_names_are_cut_and_hashed() {
        let long = "x".repeat(200);
        let stems = stems([(long.as_str(), None)].into_iter());
        assert_eq!(stems[0].len(), 96);
        assert!(stems[0].starts_with(&"x".repeat(79)));
    }
}
