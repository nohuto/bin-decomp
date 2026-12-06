use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use ureq::Agent;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use super::pe::{self, Version};
use super::winbindex::Candidate;
use crate::layout::Layout;

const SYMBOLS: &str = "https://msdl.microsoft.com/download/symbols";
const ATTEMPTS: u32 = 3;

pub(crate) struct Binary {
    pub(crate) path: PathBuf,
    pub(crate) sha256: String,
    pub(crate) version: Option<Version>,
    pub(crate) verified: bool,
}

pub(super) struct Part {
    path: PathBuf,
    sha256: String,
}

pub(super) fn agent() -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_recv_body(Some(Duration::from_secs(600)))
        .build()
        .into()
}

pub(super) fn pdb_url(name: &str, guid_age: &str) -> String {
    format!("{SYMBOLS}/{name}/{guid_age}/{name}")
}

fn binary_urls(file: &str, candidate: &Candidate) -> impl Iterator<Item = String> {
    candidate.image_sizes.iter().map(move |size| {
        format!(
            "{SYMBOLS}/{file}/{:08X}{size:x}/{file}",
            candidate.timestamp
        )
    })
}

pub(super) fn read<T>(
    agent: &Agent,
    url: &str,
    mut consume: impl FnMut(&mut dyn Read) -> Result<T>,
) -> Result<Option<T>> {
    let mut attempt = 1;
    loop {
        let result = match agent.get(url).call() {
            Ok(response) => consume(&mut response.into_body().into_reader()).map(Some),
            Err(ureq::Error::StatusCode(404)) => return Ok(None),
            Err(error) => Err(error.into()),
        };
        match result {
            Ok(value) => return Ok(value),
            Err(error) if attempt == ATTEMPTS => {
                return Err(error.context(format!("fetching {url}")));
            }
            Err(_) => {
                thread::sleep(Duration::from_secs(1 << (attempt - 1)));
                attempt += 1;
            }
        }
    }
}

pub(super) fn fetch(agent: &Agent, url: &str, destination: &Path) -> Result<Option<Part>> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let folder = destination.parent().unwrap_or(destination);
    fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
    let name = destination
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let mut part = Part {
        path: folder.join(format!(
            "{name}.{}-{}.part",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )),
        sha256: String::new(),
    };
    let sha256 = read(agent, url, |body| {
        let mut file = File::create(&part.path)
            .with_context(|| format!("creating {}", part.path.display()))?;
        let sha256 = hash_copy(body, &mut file)?;
        file.flush()?;
        Ok(sha256)
    })?;
    Ok(sha256.map(|sha256| {
        part.sha256 = sha256;
        part
    }))
}

impl Part {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn keep(mut self, destination: &Path) -> Result<()> {
        match fs::rename(&self.path, destination) {
            Ok(()) => {
                self.path = PathBuf::new();
                Ok(())
            }
            Err(_) if destination.exists() => Ok(()),
            Err(error) => Err(error).with_context(|| format!("storing {}", destination.display())),
        }
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) fn binary(
    agent: &Agent,
    layout: &Layout,
    file: &str,
    candidates: &[Candidate],
    strict_hash: bool,
) -> Result<Option<Binary>> {
    let builds: Vec<[u16; 3]> = candidates
        .iter()
        .filter_map(|candidate| candidate.version.map(Version::build))
        .collect();
    let same_build = |path: &Path| -> Result<bool> {
        Ok(pe::version(path)?.is_some_and(|version| builds.contains(&version.build())))
    };
    let mut fallback: Option<(PathBuf, Option<Part>)> = None;
    for candidate in candidates {
        let destination = layout.binary(file, candidate.version, &candidate.sha256, true);
        let verified = |path| Binary {
            path,
            sha256: candidate.sha256.clone(),
            version: candidate.version,
            verified: true,
        };
        if destination.exists() {
            return Ok(Some(verified(destination)));
        }
        let unverified = layout.binary(file, candidate.version, &candidate.sha256, false);
        if !strict_hash && unverified.exists() {
            if fallback.is_none() && same_build(&unverified)? {
                fallback = Some((unverified, None));
            }
            continue;
        }
        for url in binary_urls(file, candidate) {
            let Some(part) = fetch(agent, &url, &destination)? else {
                continue;
            };
            if part.sha256 == candidate.sha256 {
                part.keep(&destination)?;
                return Ok(Some(verified(destination)));
            }
            if !strict_hash && fallback.is_none() && same_build(part.path())? {
                fallback = Some((unverified.clone(), Some(part)));
            }
        }
    }
    let Some((path, part)) = fallback else {
        return Ok(None);
    };
    let sha256 = match part {
        Some(part) => {
            let sha256 = part.sha256.clone();
            let folder = path.parent().unwrap_or(&path);
            fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
            part.keep(&path)?;
            sha256
        }
        None => hash_copy(&mut File::open(&path)?, &mut io::sink())?,
    };
    Ok(Some(Binary {
        version: pe::version(&path)?,
        path,
        sha256,
        verified: false,
    }))
}

pub(crate) fn archive(url: &str, sha256: Option<&str>, folder: &Path) -> Result<()> {
    let archive = folder.with_extension("zip");
    let Some(part) = fetch(&agent(), url, &archive)? else {
        bail!("{url} is gone");
    };
    if let Some(expected) = sha256
        && part.sha256 != expected
    {
        bail!("{url} has sha256 {}, expected {expected}", part.sha256);
    }
    part.keep(&archive)?;
    unpack(&archive, folder)?;
    fs::remove_file(&archive).with_context(|| format!("removing {}", archive.display()))
}

fn unpack(archive: &Path, folder: &Path) -> Result<()> {
    let tar =
        PathBuf::from(env::var_os("SystemRoot").unwrap_or_default()).join(r"System32\tar.exe");
    fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
    let status = Command::new(&tar)
        .arg("-xf")
        .arg(archive)
        .arg("-C")
        .arg(folder)
        .status()
        .with_context(|| format!("starting {}", tar.display()))?;
    if !status.success() {
        bail!("unpacking {} failed with {status}", archive.display());
    }
    Ok(())
}

fn hash_copy(reader: &mut dyn Read, writer: &mut dyn Write) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        writer.write_all(&buffer[..read])?;
    }
    Ok(hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        }))
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{binary_urls, hash_copy, pdb_url};
    use crate::fetch::winbindex::Candidate;

    #[test]
    fn symbol_server_urls() {
        let candidate = Candidate {
            sha256: String::new(),
            version: None,
            timestamp: 0x5631_E3A9,
            image_sizes: vec![0x2E000, 0x2D000],
        };
        let urls: Vec<String> = binary_urls("hidclass.sys", &candidate).collect();
        assert_eq!(
            urls,
            [
                "https://msdl.microsoft.com/download/symbols/hidclass.sys/5631E3A92e000/hidclass.sys",
                "https://msdl.microsoft.com/download/symbols/hidclass.sys/5631E3A92d000/hidclass.sys",
            ]
        );
        assert_eq!(
            pdb_url("hidclass.pdb", "AB12CD1"),
            "https://msdl.microsoft.com/download/symbols/hidclass.pdb/AB12CD1/hidclass.pdb"
        );
    }

    #[test]
    fn sha256_of_copied_bytes() {
        let mut copy = Vec::new();
        let sha256 = hash_copy(&mut &b"abc"[..], &mut copy).unwrap();
        assert_eq!(
            sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(copy, b"abc");
        assert_eq!(
            hash_copy(&mut io::empty(), &mut io::sink()).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
