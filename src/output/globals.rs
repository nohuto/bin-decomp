use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::naming;
use crate::ida::records::Global;

const BYTES_PER_LINE: usize = 12;

pub(crate) fn write(folder: &Path, globals: &[Global], image: &[u8]) -> Result<()> {
    if folder.exists() {
        fs::remove_dir_all(folder).with_context(|| format!("clearing {}", folder.display()))?;
    }
    fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
    let stems = naming::stems(
        globals
            .iter()
            .map(|global| (global.name.as_str(), global.demangled.as_deref())),
    );
    let mut index = String::from("name\trva\tsection\tfile\n");
    let mut rows: Vec<(&Global, &String)> = globals.iter().zip(&stems).collect();
    rows.sort_by_key(|(global, _)| global.rva);
    for (global, stem) in rows {
        let file = format!("{stem}.cpp");
        let path = folder.join(&file);
        fs::write(&path, text(global, image))
            .with_context(|| format!("writing {}", path.display()))?;
        let _ = writeln!(
            index,
            "{}\t0x{:X}\t{}\t{file}",
            global.name, global.rva, global.section
        );
    }
    let path = folder.join("_index.tsv");
    fs::write(&path, index).with_context(|| format!("writing {}", path.display()))
}

fn text(global: &Global, image: &[u8]) -> String {
    let mut text = String::new();
    if global.identifier != global.name {
        let _ = writeln!(text, "// Symbol: {}", global.name);
    }
    let size = usize::try_from(global.size).unwrap_or(usize::MAX);
    let data = initial_bytes(global, image, size);
    let id = &global.identifier;
    let (declaration, scalar) = if global.declaration.is_empty() {
        match size {
            1 => (format!("unsigned char {id}"), true),
            2 => (format!("unsigned short {id}"), true),
            4 => (format!("unsigned int {id}"), true),
            8 => (format!("unsigned long long {id}"), true),
            _ => (format!("unsigned char {id}[0x{size:X}]"), false),
        }
    } else {
        (global.declaration.clone(), global.scalar)
    };
    if scalar
        && size <= 8
        && let Some(line) = scalar_line(global, &declaration, &data)
    {
        text.push_str(&line);
        return text;
    }
    if !global.type_text.is_empty() {
        let _ = writeln!(text, "// Type: {}", global.type_text);
    }
    let significant = data.len() - data.iter().rev().take_while(|&&byte| byte == 0).count();
    if significant == 0 {
        let _ = writeln!(text, "unsigned char {id}[0x{size:X}] = {{}};");
        return text;
    }
    let _ = writeln!(text, "unsigned char {id}[0x{size:X}] = {{");
    let chunks: Vec<&[u8]> = data[..significant].chunks(BYTES_PER_LINE).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let bytes: Vec<String> = chunk.iter().map(|byte| format!("0x{byte:02X}")).collect();
        let comma = if index + 1 < chunks.len() { "," } else { "" };
        let _ = writeln!(text, "    {}{comma}", bytes.join(", "));
    }
    text.push_str("};\n");
    text
}

fn initial_bytes(global: &Global, image: &[u8], size: usize) -> Vec<u8> {
    let mut data: Vec<u8> = global
        .file_offset
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| {
            let backed = usize::try_from(global.file_size).ok()?;
            image.get(offset..offset.saturating_add(backed).min(image.len()))
        })
        .unwrap_or_default()
        .to_vec();
    data.resize(size, 0);
    data
}

fn scalar_line(global: &Global, declaration: &str, data: &[u8]) -> Option<String> {
    if global.floating && matches!(data.len(), 4 | 8) {
        // a value that is not finite keeps its bytes
        let (value, suffix) = match *data {
            [a, b, c, d] => (f64::from(f32::from_le_bytes([a, b, c, d])), "f"),
            _ => (f64::from_le_bytes(data.try_into().ok()?), ""),
        };
        let shown = python_repr(value);
        return value
            .is_finite()
            .then(|| format!("{declaration} = {shown}{suffix}; // {shown}\n"));
    }
    let mut padded = [0u8; 8];
    padded[..data.len()].copy_from_slice(data);
    let unsigned = u64::from_le_bytes(padded);
    let bits = data.len() * 8;
    let decimal = if global.signed && bits > 0 && (unsigned >> (bits - 1)) & 1 == 1 {
        let shift = 64 - bits;
        #[allow(clippy::cast_possible_wrap)]
        let signed = (unsigned << shift) as i64 >> shift;
        signed.to_string()
    } else {
        unsigned.to_string()
    };
    let hex = format!("0x{unsigned:0width$X}", width = data.len() * 2);
    let initializer = if global.pointer {
        format!("reinterpret_cast<decltype({})>({hex})", global.identifier)
    } else {
        hex
    };
    Some(format!("{declaration} = {initializer}; // {decimal}\n"))
}

// the published files printed floats with python repr, scientific below 1e-4 and from 1e16
fn python_repr(value: f64) -> String {
    let sign = if value.is_sign_negative() { "-" } else { "" };
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = if digits.trim_matches('0').is_empty() {
        "0".to_owned()
    } else {
        digits
    };
    let point = exponent.parse::<i32>().unwrap_or(0) + 1;
    let count = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    if digits == "0" {
        return format!("{sign}0.0");
    }
    if !(-4 < point && point <= 16) {
        let (first, rest) = digits.split_at(1);
        let mantissa = if rest.is_empty() {
            first.to_owned()
        } else {
            format!("{first}.{rest}")
        };
        let exponent = point - 1;
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        return format!("{sign}{mantissa}e{exponent_sign}{:02}", exponent.abs());
    }
    if point <= 0 {
        let zeros = "0".repeat(usize::try_from(-point).unwrap_or(0));
        format!("{sign}0.{zeros}{digits}")
    } else if point >= count {
        let zeros = "0".repeat(usize::try_from(point - count).unwrap_or(0));
        format!("{sign}{digits}{zeros}.0")
    } else {
        let (whole, fraction) = digits.split_at(usize::try_from(point).unwrap_or(0));
        format!("{sign}{whole}.{fraction}")
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixture;
    use super::{Global, python_repr, text, write};

    #[test]
    fn real_stream_writes_the_expected_tree() {
        let (_, globals) = fixture::stream();
        let scratch = fixture::Scratch::new("globals");
        // the binary stays out of the repo, so every initializer is zero
        write(&scratch.0, &globals, &[]).unwrap();
        fixture::assert_tree(&scratch.0, &fixture::data().join("hidclass-globals"));
    }

    fn global(declaration: &str, size: u64, offset: Option<u64>) -> Global {
        Global {
            name: "g_Value".to_owned(),
            demangled: None,
            identifier: "g_Value".to_owned(),
            rva: 0x3000,
            section: ".data".to_owned(),
            declaration: declaration.to_owned(),
            type_text: String::new(),
            size,
            scalar: false,
            floating: false,
            signed: false,
            pointer: false,
            file_offset: offset,
            file_size: size,
        }
    }

    #[test]
    fn floats_print_like_python_repr() {
        for (value, expected) in [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (0.1, "0.1"),
            (f64::from(0.1f32), "0.10000000149011612"),
            (123.456, "123.456"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e300, "1.5e+300"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (-2.5e-7, "-2.5e-07"),
        ] {
            assert_eq!(python_repr(value), expected, "{value}");
        }
    }

    #[test]
    fn signed_scalar_shows_hex_and_decimal() {
        let mut value = global("int g_Value", 4, Some(0));
        value.scalar = true;
        value.signed = true;
        assert_eq!(
            text(&value, &[0xFE, 0xFF, 0xFF, 0xFF]),
            "int g_Value = 0xFFFFFFFE; // -2\n"
        );
    }

    #[test]
    fn pointer_casts_through_decltype() {
        let mut value = global("void *g_Value", 8, Some(0));
        value.scalar = true;
        value.pointer = true;
        assert_eq!(
            text(&value, &[0x10, 0x20, 0, 0, 1, 0, 0, 0]),
            "void *g_Value = reinterpret_cast<decltype(g_Value)>(0x0000000100002010); // 4294975504\n"
        );
    }

    #[test]
    fn float_and_infinity() {
        let mut value = global("float g_Value", 4, Some(0));
        value.scalar = true;
        value.floating = true;
        value.type_text = "float".to_owned();
        assert_eq!(
            text(&value, &1.5f32.to_le_bytes()),
            "float g_Value = 1.5f; // 1.5\n"
        );
        assert_eq!(
            text(&value, &f32::INFINITY.to_le_bytes()),
            "// Type: float\nunsigned char g_Value[0x4] = {\n    0x00, 0x00, 0x80, 0x7F\n};\n"
        );
    }

    #[test]
    fn untyped_bytes_wrap_and_drop_trailing_zeros() {
        let mut value = global("", 16, Some(2));
        value.name = "?g@@3PAEA".to_owned();
        let image: Vec<u8> = (0..20).collect();
        assert_eq!(
            text(&value, &image),
            "// Symbol: ?g@@3PAEA\nunsigned char g_Value[0x10] = {\n    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,\n    0x0E, 0x0F, 0x10, 0x11\n};\n"
        );
    }

    #[test]
    fn memory_only_global_is_zero() {
        let value = global("", 3, None);
        assert_eq!(text(&value, &[]), "unsigned char g_Value[0x3] = {};\n");
        let small = global("", 4, None);
        assert_eq!(
            text(&small, &[]),
            "unsigned int g_Value = 0x00000000; // 0\n"
        );
    }
}
