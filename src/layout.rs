use std::path::{self, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::fetch::{Release, Version};

pub(crate) struct Layout {
    root: PathBuf,
    run: PathBuf,
}

impl Layout {
    pub(crate) fn new(root: &Path, started: SystemTime) -> Result<Self> {
        let root = path::absolute(root).with_context(|| format!("resolving {}", root.display()))?;
        Ok(Self {
            run: root.join("runs").join(stamp(started)),
            root,
        })
    }

    pub(crate) fn binary(
        &self,
        file: &str,
        version: Option<Version>,
        sha256: &str,
        verified: bool,
    ) -> PathBuf {
        let version = version.map_or_else(|| "unknown".to_owned(), |version| version.to_string());
        let short = sha256.get(..12).unwrap_or(sha256);
        let suffix = if verified { "" } else { "_unverified" };
        self.root
            .join("cache")
            .join("binaries")
            .join(file)
            .join(format!("{version}_{short}{suffix}"))
            .join(file)
    }

    pub(crate) fn symbols(&self) -> PathBuf {
        self.root.join("cache").join("symbols")
    }

    pub(crate) fn pdb(&self, name: &str, guid_age: &str) -> PathBuf {
        self.symbols().join(name).join(guid_age).join(name)
    }

    pub(crate) fn tils(&self) -> PathBuf {
        self.root.join("cache").join("til")
    }

    pub(crate) fn til(&self, name: &str) -> PathBuf {
        self.tils().join(format!("{name}.til"))
    }

    pub(crate) fn phnt(&self, commit: &str) -> PathBuf {
        self.root
            .join("cache")
            .join("phnt")
            .join(commit.get(..12).unwrap_or(commit))
    }

    pub(crate) fn til_job(&self) -> PathBuf {
        self.run.join("jobs").join("til")
    }

    pub(crate) fn til_log(&self) -> PathBuf {
        self.run.join("ida").join("til.log")
    }

    pub(crate) fn pseudocode(&self, release: Release, file: &str) -> PathBuf {
        self.root
            .join("pseudocode")
            .join(release.to_string())
            .join(file)
    }

    pub(crate) fn globals(&self, release: Release, file: &str) -> PathBuf {
        self.root
            .join("globals")
            .join(release.to_string())
            .join(file)
    }

    pub(crate) fn types(&self, release: Release, file: &str) -> PathBuf {
        self.root
            .join("type-layouts")
            .join(release.to_string())
            .join(file)
    }

    pub(crate) fn tool(&self, name: &str) -> PathBuf {
        self.root.join("cache").join("tools").join(name)
    }

    pub(crate) fn summary(&self) -> PathBuf {
        self.run.join("summary.csv")
    }

    pub(crate) fn ida_log(&self, file: &str, release: Release) -> PathBuf {
        self.run.join("ida").join(format!("{file}_{release}.log"))
    }

    pub(crate) fn job(&self, file: &str, sha256: &str) -> PathBuf {
        let short = sha256.get(..12).unwrap_or(sha256);
        self.run.join("jobs").join(format!("{file}_{short}"))
    }
}

fn stamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (days, clock) = (seconds / 86_400 + 719_468, seconds % 86_400);
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        clock / 3600,
        clock / 60 % 60,
        clock % 60
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    use super::{Layout, stamp};
    use crate::fetch::{Release, Version};

    #[track_caller]
    fn check_stamp(seconds: u64, expected: &str) {
        assert_eq!(stamp(UNIX_EPOCH + Duration::from_secs(seconds)), expected);
    }

    #[test]
    fn run_stamps() {
        check_stamp(0, "19700101-000000");
        check_stamp(951_868_800, "20000301-000000");
        check_stamp(1_796_471_130, "20261205-114530");
        check_stamp(4_107_542_399, "21000228-235959");
    }

    #[test]
    fn cache_paths() {
        let layout = Layout::new(
            Path::new(r"C:\out"),
            UNIX_EPOCH + Duration::from_secs(1_796_471_130),
        )
        .unwrap();
        let sha = "10e05ee4726dab03bd5b05bd7973af37a0bcd9050d731881a633b98c6d2aa36c";
        assert_eq!(
            layout.binary("hidclass.sys", Version::parse("10.0.10586.0"), sha, true),
            Path::new(r"C:\out\cache\binaries\hidclass.sys\10.0.10586.0_10e05ee4726d\hidclass.sys")
        );
        assert_eq!(
            layout.binary("hidclass.sys", None, sha, false),
            Path::new(
                r"C:\out\cache\binaries\hidclass.sys\unknown_10e05ee4726d_unverified\hidclass.sys"
            )
        );
        assert_eq!(
            layout.pdb("hidclass.pdb", "1A2B3C4D5E6F708192A3B4C5D6E7F8091"),
            Path::new(
                r"C:\out\cache\symbols\hidclass.pdb\1A2B3C4D5E6F708192A3B4C5D6E7F8091\hidclass.pdb"
            )
        );
        let release = Release::from_selector("23H2").unwrap();
        assert_eq!(
            layout.pseudocode(release, "hidclass.sys"),
            Path::new(r"C:\out\pseudocode\11-23H2\hidclass.sys")
        );
        assert_eq!(
            layout.globals(release, "hidclass.sys"),
            Path::new(r"C:\out\globals\11-23H2\hidclass.sys")
        );
        assert_eq!(
            layout.types(release, "hidclass.sys"),
            Path::new(r"C:\out\type-layouts\11-23H2\hidclass.sys")
        );
        assert_eq!(
            layout.tool("pdbripper-2.03"),
            Path::new(r"C:\out\cache\tools\pdbripper-2.03")
        );
        assert_eq!(
            layout.summary(),
            Path::new(r"C:\out\runs\20261205-114530\summary.csv")
        );
        assert_eq!(
            layout.ida_log("hidclass.sys", release),
            Path::new(r"C:\out\runs\20261205-114530\ida\hidclass.sys_11-23H2.log")
        );
        assert_eq!(
            layout.job("hidclass.sys", sha),
            Path::new(r"C:\out\runs\20261205-114530\jobs\hidclass.sys_10e05ee4726d")
        );
        assert_eq!(layout.til("phnt"), Path::new(r"C:\out\cache\til\phnt.til"));
    }

    #[test]
    fn relative_root_becomes_absolute() {
        let layout = Layout::new(Path::new("out"), UNIX_EPOCH).unwrap();
        assert!(layout.summary().is_absolute());
    }
}
