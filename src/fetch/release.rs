use std::fmt;

use anyhow::{Result, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Release {
    windows: u8,
    year: u8,
    month: u8,
    half: bool,
}

impl Release {
    pub(crate) fn from_winbindex(key: &str) -> Option<Self> {
        match key.split_once('-') {
            Some(("11", version)) => Self::parse(11, version),
            Some(_) => None,
            None => Self::parse(10, key),
        }
    }

    pub(crate) fn from_selector(text: &str) -> Result<Self> {
        let text = text.trim();
        let release = match text.split_once('-') {
            Some(("10", version)) => Self::parse(10, version),
            Some(("11", version)) => Self::parse(11, version),
            Some(_) => None,
            None => match Self::parse(10, text) {
                // last W10 release is 22H2, first W11 release is 21H2
                Some(release) if (release.year, release.month) < (21, 12) => Some(release),
                Some(release) if (release.year, release.month) <= (22, 12) => {
                    bail!("{text} exists for W10 and W11, use 10-{text} or 11-{text}")
                }
                Some(release) => Some(Self {
                    windows: 11,
                    ..release
                }),
                None => None,
            },
        };
        match release {
            Some(release) => Ok(release),
            None => bail!("{text} is not a release such as 24H2, 10-1809 or 11-22H2"),
        }
    }

    fn parse(windows: u8, version: &str) -> Option<Self> {
        let year = two_digits(version.get(..2)?)?;
        let (month, half) = match version.get(2..)? {
            period if period.eq_ignore_ascii_case("h1") => (6, true),
            period if period.eq_ignore_ascii_case("h2") => (12, true),
            period => (
                two_digits(period).filter(|month| (1..=12).contains(month))?,
                false,
            ),
        };
        Some(Self {
            windows,
            year,
            month,
            half,
        })
    }
}

impl fmt::Display for Release {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.half {
            write!(f, "{}-{:02}H{}", self.windows, self.year, self.month / 6)
        } else {
            write!(f, "{}-{:02}{:02}", self.windows, self.year, self.month)
        }
    }
}

fn two_digits(text: &str) -> Option<u8> {
    if text.len() == 2 && text.bytes().all(|byte| byte.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::Release;

    #[track_caller]
    fn check_key(key: &str, expected: Option<&str>) {
        let release = Release::from_winbindex(key).map(|release| release.to_string());
        assert_eq!(release.as_deref(), expected);
    }

    #[track_caller]
    fn check_selector(text: &str, expected: Result<&str, &str>) {
        let release = Release::from_selector(text)
            .map(|release| release.to_string())
            .map_err(|error| error.to_string());
        assert_eq!(
            release.as_deref(),
            expected.map_err(str::to_owned).as_deref()
        );
    }

    #[test]
    fn winbindex_keys() {
        check_key("1507", Some("10-1507"));
        check_key("20H2", Some("10-20H2"));
        check_key("22H2", Some("10-22H2"));
        check_key("11-21H2", Some("11-21H2"));
        check_key("11-26h1", Some("11-26H1"));
        check_key("builds", None);
        check_key("1513", None);
        check_key("12-24H2", None);
        check_key("11-24H3", None);
    }

    #[test]
    fn selectors() {
        check_selector("10-22H2", Ok("10-22H2"));
        check_selector("11-22h2", Ok("11-22H2"));
        check_selector(" 1809", Ok("10-1809"));
        check_selector("21H1", Ok("10-21H1"));
        check_selector("23H2", Ok("11-23H2"));
        check_selector("26H1", Ok("11-26H1"));
        check_selector(
            "21H2",
            Err("21H2 exists for W10 and W11, use 10-21H2 or 11-21H2"),
        );
        check_selector(
            "22H2",
            Err("22H2 exists for W10 and W11, use 10-22H2 or 11-22H2"),
        );
        check_selector(
            "all",
            Err("all is not a release such as 24H2, 10-1809 or 11-22H2"),
        );
    }

    #[test]
    fn folders_sort_like_releases() {
        let keys = [
            "11-26H1", "22H2", "2004", "11-21H2", "1909", "20H2", "21H1", "1507", "11-24H2",
            "21H2", "1511",
        ];
        let mut releases: Vec<Release> = keys
            .iter()
            .filter_map(|key| Release::from_winbindex(key))
            .collect();
        releases.sort();
        let names: Vec<String> = releases.iter().map(ToString::to_string).collect();
        let mut by_name = names.clone();
        by_name.sort();
        assert_eq!(
            names,
            [
                "10-1507", "10-1511", "10-1909", "10-2004", "10-20H2", "10-21H1", "10-21H2",
                "10-22H2", "11-21H2", "11-24H2", "11-26H1"
            ]
        );
        assert_eq!(names, by_name);
    }
}
