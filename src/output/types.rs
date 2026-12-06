use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use super::naming;

const KEYWORDS: [&str; 3] = ["struct", "union", "enum"];

struct Block {
    name: String,
    text: String,
}

pub(crate) fn write(folder: &Path, export: &str) -> Result<usize> {
    super::fresh(folder)?;
    let files = split(export);
    let stems = naming::stems(files.iter().map(|(name, _)| (name.as_str(), None)));
    for ((_, text), stem) in files.iter().zip(stems) {
        let path = folder.join(format!("{stem}.cpp"));
        fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(files.len())
}

fn split(export: &str) -> Vec<(String, String)> {
    // type stream indexes shift between builds without a layout change
    let export = without_ids(export);
    let blocks = blocks(&export);
    let mut first: HashMap<&str, &Block> = HashMap::new();
    for block in &blocks {
        first.entry(block.name.as_str()).or_insert(block);
    }
    let mut variants: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut files = Vec::new();
    for block in &blocks {
        let seen = variants.entry(block.name.as_str()).or_default();
        if seen.contains(&block.text.as_str()) {
            continue;
        }
        seen.push(&block.text);
        let name = match seen.len() {
            1 => block.name.clone(),
            number => format!("{}_{number}", block.name),
        };
        let mut emitted = HashSet::new();
        let mut parts = Vec::new();
        dependencies(
            block,
            &first,
            &block.name,
            &mut emitted,
            &mut HashSet::new(),
            &mut parts,
        );
        parts.push(block.text.trim_end());
        files.push((name, format!("{}\n", parts.join("\n\n"))));
    }
    files
}

fn dependencies<'a>(
    block: &'a Block,
    first: &HashMap<&str, &'a Block>,
    root: &str,
    emitted: &mut HashSet<&'a str>,
    visiting: &mut HashSet<&'a str>,
    parts: &mut Vec<&'a str>,
) {
    if !visiting.insert(&block.name) {
        return;
    }
    for name in block.text.lines().filter_map(by_value) {
        if name == root || name == block.name || emitted.contains(name) {
            continue;
        }
        let Some(&dependency) = first.get(name) else {
            continue;
        };
        dependencies(dependency, first, root, emitted, visiting, parts);
        if emitted.insert(&dependency.name) {
            parts.push(dependency.text.trim_end());
        }
    }
    visiting.remove(block.name.as_str());
}

fn blocks(export: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut lines = export.lines();
    while let Some(line) = lines.next() {
        let Some(name) = header(line) else {
            continue;
        };
        let mut text = vec![line];
        let (mut depth, mut opened) = (0_i64, false);
        for current in lines.by_ref() {
            text.push(current);
            let opens = current.matches('{').count();
            depth += i64::try_from(opens).unwrap_or(0);
            depth -= i64::try_from(current.matches('}').count()).unwrap_or(0);
            opened |= opens > 0;
            if opened && depth <= 0 && current.trim_end().ends_with(';') {
                break;
            }
        }
        if opened {
            blocks.push(Block {
                name: name.to_owned(),
                text: text.join("\n"),
            });
        }
    }
    blocks
}

fn keyword_rest(line: &str) -> Option<&str> {
    let rest = KEYWORDS
        .iter()
        .find_map(|keyword| line.strip_prefix(keyword))?;
    rest.starts_with(char::is_whitespace)
        .then(|| rest.trim_start())
}

// a top-level type line: keyword, name, at most a trailing comment
fn header(line: &str) -> Option<&str> {
    let rest = keyword_rest(line.trim_start())?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '{' | ';'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    let tail = tail.trim_start();
    (!name.is_empty() && (tail.is_empty() || tail.starts_with("//"))).then_some(name)
}

// a member that embeds another type by value, so its layout belongs in the same file
fn by_value(line: &str) -> Option<&str> {
    let rest = keyword_rest(line.trim())?;
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    let mut chars = name.chars();
    if chars.next() != Some('_') || !chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    if !tail.starts_with(char::is_whitespace) {
        return None;
    }
    let (declarator, _) = tail.trim_start().split_once(';')?;
    (!declarator.is_empty() && !declarator.contains('*')).then_some(name)
}

fn without_ids(export: &str) -> String {
    let mut text = String::with_capacity(export.len());
    let mut rest = export;
    while let Some(start) = rest.find("(Id=") {
        let tail = &rest[start + 4..];
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && tail[digits..].starts_with(')') {
            text.push_str(rest[..start].trim_end_matches([' ', '\t']));
            rest = &tail[digits + 1..];
        } else {
            text.push_str(&rest[..start + 4]);
            rest = tail;
        }
    }
    text.push_str(rest);
    text
}

#[cfg(test)]
mod tests {
    use super::{by_value, header, split, without_ids};

    const EXPORT: &str = "\
struct _LIST_ENTRY// Size=0x10 (Id=4)
{
    struct _LIST_ENTRY * Flink;// Offset=0x0 Size=0x8
    struct _LIST_ENTRY * Blink;// Offset=0x8 Size=0x8
};

struct _QUEUE// Size=0x18 (Id=7)
{
    struct _LIST_ENTRY Head;// Offset=0x0 Size=0x10
    union // Size=0x8 (Id=0)
    {
        unsigned long Count;// Offset=0x10 Size=0x4
    };
};

struct _LIST_ENTRY// Size=0x10 (Id=90)
{
    struct _LIST_ENTRY * Flink;// Offset=0x0 Size=0x8
    struct _LIST_ENTRY * Blink;// Offset=0x8 Size=0x8
};

struct _QUEUE// Size=0x8 (Id=91)
{
    unsigned long Count;// Offset=0x0 Size=0x4
};
";

    #[test]
    fn ids_leave_the_comments() {
        assert_eq!(
            without_ids("struct _A// Size=0x10 (Id=61)\nunion // Size=0x8 (Id=0)\n(Id=x)"),
            "struct _A// Size=0x10\nunion // Size=0x8\n(Id=x)"
        );
    }

    #[test]
    fn headers_and_value_members() {
        assert_eq!(header("struct _GUID// Size=0x10"), Some("_GUID"));
        assert_eq!(header("    union _U"), Some("_U"));
        assert_eq!(header("struct // Size=0x4"), None);
        assert_eq!(header("struct _A * p;// Offset=0x0"), None);
        assert_eq!(
            by_value("    struct _LIST_ENTRY Head;// Offset=0x0"),
            Some("_LIST_ENTRY")
        );
        assert_eq!(
            by_value("    struct _LIST_ENTRY * Flink;// Offset=0x0"),
            None
        );
        assert_eq!(by_value("    enum _MODE Mode;// Offset=0x0"), Some("_MODE"));
        assert_eq!(by_value("    struct MODE Mode;// Offset=0x0"), None);
        assert_eq!(
            by_value("    enum _HIDSM_STATE HidsmState;"),
            Some("_HIDSM_STATE")
        );
        assert_eq!(
            by_value("    struct _SCATTER_GATHER_ELEMENT Elements[0];"),
            Some("_SCATTER_GATHER_ELEMENT")
        );
        assert_eq!(by_value("struct _A;"), None);
        assert_eq!(by_value("struct _A// Size=0x8"), None);
    }

    #[test]
    fn repeats_drop_and_variants_number() {
        let files = split(EXPORT);
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["_LIST_ENTRY", "_QUEUE", "_QUEUE_2"]);
        assert_eq!(
            files[1].1,
            "struct _LIST_ENTRY// Size=0x10\n{\n    struct _LIST_ENTRY * Flink;// Offset=0x0 Size=0x8\n    struct _LIST_ENTRY * Blink;// Offset=0x8 Size=0x8\n};\n\nstruct _QUEUE// Size=0x18\n{\n    struct _LIST_ENTRY Head;// Offset=0x0 Size=0x10\n    union // Size=0x8\n    {\n        unsigned long Count;// Offset=0x10 Size=0x4\n    };\n};\n"
        );
        assert_eq!(
            files[2].1,
            "struct _QUEUE// Size=0x8\n{\n    unsigned long Count;// Offset=0x0 Size=0x4\n};\n"
        );
    }
}
