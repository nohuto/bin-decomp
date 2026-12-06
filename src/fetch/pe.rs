use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use object::Object;
use object::pe::IMAGE_SUBSYSTEM_NATIVE;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile64};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version([u16; 4]);

impl Version {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace().next()?.split('.');
        let mut version = [0; 4];
        for part in &mut version {
            *part = parts.next()?.parse().ok()?;
        }
        parts.next().is_none().then_some(Self(version))
    }

    pub(crate) fn build(self) -> [u16; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, build, revision] = self.0;
        write!(f, "{major}.{minor}.{build}.{revision}")
    }
}

pub(super) struct PdbId {
    pub(super) name: String,
    pub(super) guid_age: String,
}

pub(super) fn pdb_id(path: &Path) -> Result<Option<PdbId>> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let file =
        object::File::parse(&*data).with_context(|| format!("parsing {}", path.display()))?;
    let Some(view) = file.pdb_info()? else {
        return Ok(None);
    };
    let pdb_path = String::from_utf8_lossy(view.path());
    let name = pdb_path.rsplit(['\\', '/']).next().unwrap_or_default();
    if name.is_empty() {
        return Ok(None);
    }
    let guid = view.guid();
    let tail = guid[8..].iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02X}");
        hex
    });
    let guid_age = format!(
        "{:08X}{:04X}{:04X}{tail}{:X}",
        u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]),
        u16::from_le_bytes([guid[4], guid[5]]),
        u16::from_le_bytes([guid[6], guid[7]]),
        view.age(),
    );
    Ok(Some(PdbId {
        name: name.to_owned(),
        guid_age,
    }))
}

pub(super) fn version(path: &Path) -> Result<Option<Version>> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(fixed_file_version(&data))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Kernel,
    User,
}

pub(crate) fn mode(path: &Path) -> Result<Mode> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let file = PeFile64::parse(&*data).with_context(|| format!("parsing {}", path.display()))?;
    let native = file.nt_headers().optional_header().subsystem() == IMAGE_SUBSYSTEM_NATIVE;
    // smss and csrss are native but user mode, they import ntdll
    let libraries = file
        .import_libraries()?
        .collect::<object::Result<Vec<_>>>()?;
    let ntdll = libraries
        .iter()
        .any(|library| library.name().eq_ignore_ascii_case(b"ntdll.dll"));
    Ok(if native && !ntdll {
        Mode::Kernel
    } else {
        Mode::User
    })
}

fn fixed_file_version(data: &[u8]) -> Option<Version> {
    let key: Vec<u8> = "VS_VERSION_INFO\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    // key can also be in plain data before the resource, shell32 e.g. has it
    data.windows(key.len())
        .enumerate()
        .filter(|(_, window)| *window == key)
        .find_map(|(position, _)| {
            let header = position.checked_sub(6)?;
            // fixed file info follows the key, padded to 4 bytes from the header start
            let info = header + (6 + key.len()).next_multiple_of(4);
            let word = |offset: usize| {
                let bytes = data.get(info + offset..info + offset + 4)?;
                Some(u32::from_le_bytes(bytes.try_into().ok()?))
            };
            if word(0)? != 0xFEEF_04BD {
                return None;
            }
            let (high, low) = (word(8)?, word(12)?);
            let half = |value: u32, shift: u32| u16::try_from(value >> shift & 0xFFFF).ok();
            Some(Version([
                half(high, 16)?,
                half(high, 0)?,
                half(low, 16)?,
                half(low, 0)?,
            ]))
        })
}

#[cfg(test)]
mod tests {
    use super::{Mode, Version, fixed_file_version, mode, pdb_id};

    #[track_caller]
    fn check_version(text: &str, expected: Option<&str>) {
        let version = Version::parse(text).map(|version| version.to_string());
        assert_eq!(version.as_deref(), expected);
    }

    #[test]
    fn versions() {
        check_version(
            "10.0.10586.0 (th2_release.151029-1700)",
            Some("10.0.10586.0"),
        );
        check_version("10.0.26100.7019", Some("10.0.26100.7019"));
        check_version("10.0.26100", None);
        check_version("10.0.26100.1.2", None);
        check_version("10.0.x.1", None);
        check_version("", None);
    }

    #[test]
    fn fixed_file_info_after_the_version_key() {
        let mut data = vec![0xCC; 3];
        data.extend([0x34, 0x03, 0x34, 0x00, 0x00, 0x00]);
        data.extend(
            "VS_VERSION_INFO\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        data.extend([0, 0]);
        data.extend(0xFEEF_04BD_u32.to_le_bytes());
        data.extend(0x0001_0000_u32.to_le_bytes());
        data.extend(0x000A_0000_u32.to_le_bytes());
        data.extend(0x65F4_1B5B_u32.to_le_bytes());
        let version = fixed_file_version(&data).map(|version| version.to_string());
        assert_eq!(version.as_deref(), Some("10.0.26100.7003"));
        assert!(fixed_file_version(&data[..40]).is_none());
        let mut stray = vec![0xCC; 8];
        stray.extend(
            "VS_VERSION_INFO\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        stray.extend([0xCC; 64]);
        stray.extend(&data);
        let version = fixed_file_version(&stray).map(|version| version.to_string());
        assert_eq!(version.as_deref(), Some("10.0.26100.7003"));
    }

    #[test]
    fn pdb_of_this_test_binary() {
        let exe = std::env::current_exe().unwrap();
        let id = pdb_id(&exe)
            .unwrap()
            .expect("test binary has a CodeView entry");
        let extension = std::path::Path::new(&id.name).extension();
        assert!(
            extension.is_some_and(|extension| extension.eq_ignore_ascii_case("pdb")),
            "{}",
            id.name
        );
        assert!(id.guid_age.len() >= 33, "{}", id.guid_age);
        assert!(id.guid_age.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn modes_of_system_binaries() {
        let system =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        for (file, expected) in [
            ("ntoskrnl.exe", Mode::Kernel),
            ("drivers\\ntfs.sys", Mode::Kernel),
            ("smss.exe", Mode::User),
            ("ntdll.dll", Mode::User),
            ("kernel32.dll", Mode::User),
        ] {
            assert_eq!(mode(&system.join(file)).unwrap(), expected, "{file}");
        }
    }
}
