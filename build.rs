use std::{env, error::Error, fs, path::PathBuf};

const COMPANY: &str = "Noverse";
const COPYRIGHT: &str = "Copyright (C) 2026 Noverse (nohuto)";
const RT_VERSION: u16 = 16;
const LANGUAGE_EN_US: u16 = 0x0409;
const CODEPAGE_UNICODE: u16 = 0x04B0;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    let name = env!("CARGO_PKG_NAME");
    let file = format!("{name}.exe");
    let version = env!("CARGO_PKG_VERSION");
    let high = (u32::from(env!("CARGO_PKG_VERSION_MAJOR").parse::<u16>()?) << 16)
        | u32::from(env!("CARGO_PKG_VERSION_MINOR").parse::<u16>()?);
    let low = u32::from(env!("CARGO_PKG_VERSION_PATCH").parse::<u16>()?) << 16;
    let fixed: Vec<u8> = [
        0xFEEF_04BD,
        0x0001_0000,
        high,
        low,
        high,
        low,
        0x3F,
        0,
        0x0004_0004,
        1,
        0,
        0,
        0,
    ]
    .iter()
    .flat_map(|word: &u32| word.to_le_bytes())
    .collect();
    let strings = [
        ("CompanyName", COMPANY),
        ("FileDescription", name),
        ("FileVersion", version),
        ("InternalName", &file),
        ("LegalCopyright", COPYRIGHT),
        ("OriginalFilename", &file),
        ("ProductName", name),
        ("ProductVersion", version),
    ]
    .iter()
    .map(|(key, value)| {
        let text = wide(value);
        node(key, &text, text.len() / 2, true, &[])
    })
    .collect::<Result<Vec<_>, _>>()?;
    let language = format!("{LANGUAGE_EN_US:04X}{CODEPAGE_UNICODE:04X}");
    let string_info = node(
        "StringFileInfo",
        &[],
        0,
        true,
        &[node(&language, &[], 0, true, &strings)?],
    )?;
    let translation: Vec<u8> = [LANGUAGE_EN_US, CODEPAGE_UNICODE]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let var_info = node(
        "VarFileInfo",
        &[],
        0,
        true,
        &[node(
            "Translation",
            &translation,
            translation.len(),
            false,
            &[],
        )?],
    )?;
    let data = node(
        "VS_VERSION_INFO",
        &fixed,
        fixed.len(),
        false,
        &[string_info, var_info],
    )?;
    let mut res = entry(0, 0, 0, &[])?;
    res.extend(entry(RT_VERSION, 1, 0x0030, &data)?);
    let path =
        PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?).join("version.res");
    fs::write(&path, res)?;
    println!("cargo:rustc-link-arg-bins={}", path.display());
    Ok(())
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn align(bytes: &mut Vec<u8>) {
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}

fn node(
    key: &str,
    value: &[u8],
    value_length: usize,
    text: bool,
    children: &[Vec<u8>],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = vec![0; 4];
    bytes.extend(u16::from(text).to_le_bytes());
    bytes.extend(wide(key));
    align(&mut bytes);
    bytes.extend(value);
    for child in children {
        align(&mut bytes);
        bytes.extend(child);
    }
    let length = u16::try_from(bytes.len())?.to_le_bytes();
    bytes[..2].copy_from_slice(&length);
    bytes[2..4].copy_from_slice(&u16::try_from(value_length)?.to_le_bytes());
    Ok(bytes)
}

fn entry(kind: u16, name: u16, flags: u16, data: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::with_capacity(32 + data.len());
    bytes.extend(u32::try_from(data.len())?.to_le_bytes());
    bytes.extend(32_u32.to_le_bytes());
    for word in [0xFFFF, kind, 0xFFFF, name] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.extend(0_u32.to_le_bytes());
    bytes.extend(flags.to_le_bytes());
    bytes.extend(LANGUAGE_EN_US.to_le_bytes());
    bytes.extend(0_u64.to_le_bytes());
    bytes.extend(data);
    align(&mut bytes);
    Ok(bytes)
}
