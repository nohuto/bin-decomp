use std::collections::{BTreeSet, HashMap};
use std::io::{BufReader, Read};

use anyhow::{Result, bail};
use flate2::read::GzDecoder;
use serde::Deserialize;

use super::download;
use super::pe::Version;
use super::release::Release;

const INDEX: &str = "https://winbindex.m417z.com/data/by_filename_compressed";
const PAGE: u64 = 0x1000;
const AMD64: u16 = 0x8664;

#[derive(Deserialize)]
pub(super) struct Index(HashMap<String, Entry>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    file_info: Option<FileInfo>,
    #[serde(default)]
    windows_versions: HashMap<String, HashMap<String, Update>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileInfo {
    timestamp: Option<u32>,
    virtual_size: Option<u64>,
    size: Option<u64>,
    last_section_pointer_to_raw_data: Option<u64>,
    last_section_virtual_address: Option<u64>,
    machine_type: Option<u16>,
    version: Option<String>,
    signing_status: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    windows_version_info: Option<Dated>,
    update_info: Option<Dated>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dated {
    release_date: Option<String>,
}

pub(super) struct Candidate {
    pub(super) sha256: String,
    pub(super) version: Option<Version>,
    pub(super) timestamp: u32,
    pub(super) image_sizes: Vec<u64>,
}

impl Index {
    pub(crate) fn fetch(agent: &ureq::Agent, file: &str) -> Result<Self> {
        let url = format!("{INDEX}/{}.json.gz", file.to_lowercase());
        match download::read(agent, &url, |body| Self::parse(body))? {
            Some(index) => Ok(index),
            None => bail!("Winbindex has no index for {file}"),
        }
    }

    fn parse(compressed: impl Read) -> Result<Self> {
        Ok(serde_json::from_reader(BufReader::new(GzDecoder::new(
            compressed,
        )))?)
    }

    pub(crate) fn releases(&self) -> Vec<Release> {
        let releases: BTreeSet<Release> = self
            .0
            .values()
            .flat_map(|entry| entry.windows_versions.keys())
            .filter_map(|key| Release::from_winbindex(key))
            .collect();
        releases.into_iter().collect()
    }

    pub(crate) fn candidates(&self, release: Release) -> Vec<Candidate> {
        let mut ranked: Vec<_> = self
            .0
            .iter()
            .filter_map(|(sha256, entry)| {
                let updates: Vec<&Update> = entry
                    .windows_versions
                    .iter()
                    .filter(|(key, _)| Release::from_winbindex(key) == Some(release))
                    .flat_map(|(_, updates)| updates.values())
                    .collect();
                if updates.is_empty() {
                    return None;
                }
                let info = entry.file_info.as_ref()?;
                let released = updates.iter().filter_map(|update| update.released()).max();
                let arch = match info.machine_type {
                    Some(AMD64) => 1,
                    None => 0,
                    Some(_) => return None,
                };
                let version = info.version.as_deref().and_then(Version::parse);
                let signed = info
                    .signing_status
                    .as_deref()
                    .is_some_and(|status| status.eq_ignore_ascii_case("signed"));
                let candidate = Candidate {
                    sha256: sha256.to_lowercase(),
                    version,
                    timestamp: info.timestamp?,
                    image_sizes: info.image_sizes(),
                };
                Some((
                    (arch, version, released, signed, sha256.as_str()),
                    candidate,
                ))
            })
            .collect();
        ranked.sort_by(|(left, _), (right, _)| right.cmp(left));
        ranked.into_iter().map(|(_, candidate)| candidate).collect()
    }
}

impl FileInfo {
    fn image_sizes(&self) -> Vec<u64> {
        if let Some(size) = self.virtual_size {
            return vec![size];
        }
        let (Some(size), Some(raw), Some(address)) = (
            self.size,
            self.last_section_pointer_to_raw_data,
            self.last_section_virtual_address,
        ) else {
            return Vec::new();
        };
        let Some(largest) = size
            .checked_sub(raw)
            .and_then(|tail| tail.checked_add(address))
            .map(|end| end.next_multiple_of(PAGE))
        else {
            return Vec::new();
        };
        std::iter::successors(Some(largest), |size| size.checked_sub(PAGE))
            .take_while(|size| *size > address)
            .collect()
    }
}

impl Update {
    fn released(&self) -> Option<&str> {
        let dated = self
            .update_info
            .as_ref()
            .or(self.windows_version_info.as_ref())?;
        dated
            .release_date
            .as_deref()
            .map(|date| date.get(..10).unwrap_or(date))
    }
}

#[cfg(test)]
mod tests {
    use super::Index;
    use crate::fetch::release::Release;

    const INDEX: &str = r#"{
        "aa11": {
            "fileInfo": {"machineType": 34404, "timestamp": 1, "virtualSize": 8192, "version": "10.0.22621.1 (ni_release)", "signingStatus": "Signed"},
            "windowsVersions": {"11-23H2": {"BASE": {"windowsVersionInfo": {"releaseDate": "2023-10-31"}}}, "22H2": {"KB1": {"updateInfo": {"releaseDate": "2023-01-10"}}}}
        },
        "bb22": {
            "fileInfo": {"machineType": 34404, "timestamp": 2, "virtualSize": 8192, "version": "10.0.22621.900"},
            "windowsVersions": {"11-23H2": {"KB2": {"updateInfo": {"releaseDate": "2024-02-13"}}}}
        },
        "cc33": {
            "fileInfo": {"machineType": 332, "timestamp": 3, "virtualSize": 8192, "version": "10.0.22621.999"},
            "windowsVersions": {"11-23H2": {"KB3": {"updateInfo": {"releaseDate": "2024-03-12"}}}}
        },
        "dd44": {
            "fileInfo": {"machineType": 34404, "timestamp": 4, "size": 10000, "lastSectionPointerToRawData": 9000, "lastSectionVirtualAddress": 12288},
            "windowsVersions": {"11-24H2": {"KB4": {"updateInfo": {"releaseDate": "2024-10-01"}}}, "builds": {}}
        },
        "ee55": {
            "fileInfo": {"timestamp": 5, "virtualSize": 8192, "version": "10.0.22621.2000"},
            "windowsVersions": {"11-23H2": {"KB5": {"updateInfo": {"releaseDate": "2024-04-09"}}}}
        }
    }"#;

    fn index() -> Index {
        serde_json::from_str(INDEX).unwrap()
    }

    #[track_caller]
    fn check_candidates(release: &str, expected: &[&str]) {
        let release = Release::from_selector(release).unwrap();
        let candidates = index().candidates(release);
        let hashes: Vec<&str> = candidates
            .iter()
            .map(|candidate| candidate.sha256.as_str())
            .collect();
        assert_eq!(hashes, expected);
    }

    #[test]
    fn releases_in_order() {
        let releases: Vec<String> = index().releases().iter().map(ToString::to_string).collect();
        assert_eq!(releases, ["10-22H2", "11-23H2", "11-24H2"]);
    }

    #[test]
    fn x64_first_then_newest_version() {
        check_candidates("23H2", &["bb22", "aa11", "ee55"]);
        check_candidates("10-22H2", &["aa11"]);
        check_candidates("25H2", &[]);
    }

    #[test]
    fn image_size_guesses() {
        let index = index();
        let release = Release::from_selector("24H2").unwrap();
        let candidates = index.candidates(release);
        assert_eq!(candidates[0].image_sizes, [16384]);
        assert_eq!(
            index.candidates(Release::from_selector("23H2").unwrap())[0].image_sizes,
            [8192]
        );
    }
}
