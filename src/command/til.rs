use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{self, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::cli::Til;
use crate::fetch::{self, Version};
use crate::ida;
use crate::layout::Layout;

const PHNT: &str = "53fbbdc5b5d2b08761db1c7b26bfa8c820924356";
const KM: &str = include_str!("../ida/km.h");
const UM: &str = include_str!("../ida/um.h");
const PHNT_HEADER: &str = include_str!("../ida/phnt.h");

#[derive(Serialize)]
struct Build {
    name: &'static str,
    source: &'static str,
    argv: String,
    headers: Vec<PathBuf>,
    base: Option<&'static str>,
}

pub(crate) fn run(til: &Til) -> Result<()> {
    ida::check(&til.idat)?;
    let layout = Layout::new(&til.output_root, SystemTime::now())?;
    let kits =
        path::absolute(&til.kits).with_context(|| format!("resolving {}", til.kits.display()))?;
    let (include, kit) = newest_kit(&kits)?;
    let templates = kits.join("bin").join(&kit).join(r"WppConfig\Rev1");
    let template = |name: &str| -> Result<String> {
        let path = templates.join(name);
        fs::read_to_string(&path)
            .with_context(|| format!("reading the WDK trace template {}", path.display()))
    };
    let kernel_trace = template("km-header.tpl")? + &template("km-init.tpl")?;
    let user_trace = template("um-header.tpl")?;
    let (msvc, compatibility) = msvc()?;
    let phnt = phnt(&layout)?;

    let common = format!(
        "-target x86_64-pc-windows-msvc -x c -fms-extensions -fms-compatibility \
         -fms-compatibility-version={compatibility} -D_AMD64_ -DAMD64 -D_WIN64"
    );
    let system = |folders: &[&Path]| -> String {
        folders.iter().fold(String::new(), |mut argv, folder| {
            let _ = write!(argv, " -isystem \"{}\"", folder.display());
            argv
        })
    };
    let user = format!("{common} -DWIN32_LEAN_AND_MEAN=0");
    let (ucrt, um, shared) = (
        include.join("ucrt"),
        include.join("um"),
        include.join("shared"),
    );
    let sdk: [&Path; 4] = [&msvc, &ucrt, &um, &shared];
    let ntstatus = shared.join("ntstatus.h");
    let builds = [
        Build {
            name: ida::PHNT_TIL,
            source: "phnt.h",
            // phnt headers first, the SDK has its own ntgdi.h whose private types stop idaclang
            argv: format!("{user}{}{}", system(&[&phnt]), system(&sdk)),
            headers: vec![ntstatus.clone()],
            base: None,
        },
        Build {
            name: ida::KERNEL_TIL,
            source: "km.h",
            argv: format!(
                "{common} -D_KERNEL_MODE=1 -DPOOL_NX_OPTIN=1{}",
                system(&[&include.join(r"km\crt"), &include.join("km"), &shared])
            ),
            headers: vec![ntstatus, include.join(r"km\wdm.h")],
            base: None,
        },
        Build {
            name: ida::USER_TIL,
            source: "um.h",
            argv: format!("{user}{}", system(&sdk)),
            headers: Vec::new(),
            base: Some(ida::PHNT_TIL),
        },
    ];

    let folder = layout.til_job();
    let log = layout.til_log();
    let output = layout.tils();
    fs::create_dir_all(&output).with_context(|| format!("creating {}", output.display()))?;
    let km = format!("{KM}{}", wpp_declarations(&kernel_trace)?);
    let um = format!("{UM}{}", wpp_user_declarations(&user_trace)?);
    let builds = serde_json::to_string(&builds)?;
    let job = ida::Job {
        idat: &til.idat,
        input: ida::Input::Empty,
        script: ida::TIL,
        files: vec![
            ("user/cfg/idaclang.cfg", "CLANG_LOG_AST = YES\n"),
            ("phnt.h", PHNT_HEADER),
            ("km.h", &km),
            ("um.h", &um),
            ("builds.json", &builds),
        ],
        env: vec![
            ("BIN_DECOMP_BUILDS", folder.join("builds.json").into()),
            ("BIN_DECOMP_OUTPUT", output.clone().into()),
            ("BIN_DECOMP_LOG", log.clone().into()),
        ],
        folder,
        log: log.clone(),
        timeout: Duration::from_secs(3600),
    };
    ida::run(&job, |_| Ok(()))?;
    for line in ida::log(&log)?
        .lines()
        .filter(|line| line.starts_with("bin-decomp til "))
    {
        eprintln!("{line}");
    }
    eprintln!("type libraries in {}", output.display());
    Ok(())
}

fn newest_kit(kits: &Path) -> Result<(PathBuf, String)> {
    let root = kits.join("Include");
    let entries =
        fs::read_dir(&root).with_context(|| format!("reading {}, pass --kits", root.display()))?;
    let newest = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let version = Version::parse(&name)?;
            let path = entry.path();
            (path.join("km").is_dir() && path.join("um").is_dir()).then_some((version, path, name))
        })
        .max_by_key(|(version, _, _)| *version);
    match newest {
        Some((_, path, name)) => Ok((path, name)),
        None => bail!(
            "no Windows Kit in {} has both WDK and SDK headers",
            root.display()
        ),
    }
}

fn msvc() -> Result<(PathBuf, String)> {
    let vswhere = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap_or_default())
        .join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    let output = Command::new(&vswhere)
        .args(["-latest", "-products", "*", "-requires"])
        .arg("Microsoft.VisualStudio.Component.VC.Tools.x86.x64")
        .args(["-property", "installationPath"])
        .output()
        .with_context(|| {
            format!(
                "starting {}, the SDK headers need the MSVC build tools",
                vswhere.display()
            )
        })?;
    let installation = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if installation.is_empty() {
        bail!("vswhere found no MSVC build tools, the SDK headers need them");
    }
    let tools = Path::new(&installation).join(r"VC\Tools\MSVC");
    let newest = fs::read_dir(&tools)
        .with_context(|| format!("reading {}", tools.display()))?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let parts: Vec<u32> = name
                .split('.')
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            Some((parts, entry.path()))
        })
        .max();
    let Some((parts, path)) = newest else {
        bail!("no MSVC toolset in {}", tools.display());
    };
    Ok((
        path.join("include"),
        format!("19.{}", parts.get(1).copied().unwrap_or(0)),
    ))
}

fn phnt(layout: &Layout) -> Result<PathBuf> {
    let folder = layout.phnt(PHNT);
    let headers = folder.join(format!("phnt-{PHNT}"));
    if !headers.join("phnt.h").is_file() {
        let url = format!("https://codeload.github.com/winsiderss/phnt/zip/{PHNT}");
        fetch::archive(&url, None, &folder)?;
    }
    if !headers.join("phnt.h").is_file() {
        bail!("{} has no phnt.h", headers.display());
    }
    Ok(headers)
}

fn template_block(template: &str, start: &str, end: &str) -> Result<String> {
    let from = template
        .find(start)
        .with_context(|| format!("the WDK trace template lacks {start}"))?;
    let to = template[from..]
        .find(end)
        .map(|offset| from + offset + end.len())
        .with_context(|| format!("the WDK trace template lacks {end}"))?;
    Ok(template[from..to].to_owned())
}

fn wpp_user_declarations(template: &str) -> Result<String> {
    let template = template.replace("\r\n", "\n");
    let block = |start: &str, end: &str| template_block(&template, start, end);
    Ok(format!(
        "\n{}\n{}\n",
        block(
            "typedef struct _WPP_WIN2K_CONTROL_BLOCK",
            "} WPP_WIN2K_CONTROL_BLOCK, *PWPP_WIN2K_CONTROL_BLOCK;"
        )?,
        block(
            "typedef struct _WPP_TRACE_CONTROL_BLOCK",
            "} WPP_TRACE_CONTROL_BLOCK, *PWPP_TRACE_CONTROL_BLOCK;"
        )?,
    ))
}

fn wpp_declarations(template: &str) -> Result<String> {
    let template = template.replace("\r\n", "\n");
    let block = |start: &str, end: &str| template_block(&template, start, end);
    Ok(format!(
        "\n#define ENABLE_WPP_RECORDER 1\n#define WPP_CB_TYPE void\n{}\n{}\n{}\n{}\n{}\n{}\n",
        block("NTSTATUS\nWppAutoLogTrace(", ");")?,
        block("VOID\nWppAutoLogStart(", ");")?,
        block("VOID\nWppAutoLogStop(", ");")?,
        block("VOID\nimp_WppRecorderReplay(", ");")?,
        block("typedef LONG (*WMIENTRY_NEW)(", ");")?,
        block(
            "typedef struct _WPP_TRACE_CONTROL_BLOCK",
            "} WPP_TRACE_CONTROL_BLOCK, *PWPP_TRACE_CONTROL_BLOCK;"
        )?,
    ))
}

#[cfg(test)]
mod tests {
    use super::{wpp_declarations, wpp_user_declarations};

    #[test]
    fn user_trace_declarations_come_from_the_template() {
        let template = "x\r\ntypedef struct _WPP_WIN2K_CONTROL_BLOCK {\r\n    ULONG Flags;\r\n\
                        } WPP_WIN2K_CONTROL_BLOCK, *PWPP_WIN2K_CONTROL_BLOCK;\r\ny\r\n\
                        typedef struct _WPP_TRACE_CONTROL_BLOCK\r\n{\r\n    UCHAR Level;\r\n\
                        } WPP_TRACE_CONTROL_BLOCK, *PWPP_TRACE_CONTROL_BLOCK;\r\nz";
        assert_eq!(
            wpp_user_declarations(template).unwrap(),
            "\ntypedef struct _WPP_WIN2K_CONTROL_BLOCK {\n    ULONG Flags;\n\
             } WPP_WIN2K_CONTROL_BLOCK, *PWPP_WIN2K_CONTROL_BLOCK;\n\
             typedef struct _WPP_TRACE_CONTROL_BLOCK\n{\n    UCHAR Level;\n\
             } WPP_TRACE_CONTROL_BLOCK, *PWPP_TRACE_CONTROL_BLOCK;\n"
        );
        assert!(wpp_user_declarations("nothing").is_err());
    }

    #[test]
    fn trace_declarations_come_from_the_template() {
        let template = "x\r\nNTSTATUS\r\nWppAutoLogTrace(\r\n    PVOID Context\r\n    );\r\ny\r\n\
                        typedef LONG (*WMIENTRY_NEW)(\r\n    UCHAR Minor\r\n    );\r\n\
                        typedef struct _WPP_TRACE_CONTROL_BLOCK\r\n{\r\n    UCHAR Level;\r\n\
                        } WPP_TRACE_CONTROL_BLOCK, *PWPP_TRACE_CONTROL_BLOCK;\r\n\
                        VOID\r\nWppAutoLogStart(\r\n    WPP_CB_TYPE * WppCb\r\n    );\r\n\
                        VOID\r\nWppAutoLogStop(\r\n    WPP_CB_TYPE * WppCb\r\n    );\r\n\
                        VOID\r\nimp_WppRecorderReplay(\r\n    PVOID WppCb\r\n    );\r\nz";
        assert_eq!(
            wpp_declarations(template).unwrap(),
            "\n#define ENABLE_WPP_RECORDER 1\n#define WPP_CB_TYPE void\nNTSTATUS\nWppAutoLogTrace(\n    PVOID Context\n    );\n\
             VOID\nWppAutoLogStart(\n    WPP_CB_TYPE * WppCb\n    );\n\
             VOID\nWppAutoLogStop(\n    WPP_CB_TYPE * WppCb\n    );\n\
             VOID\nimp_WppRecorderReplay(\n    PVOID WppCb\n    );\n\
             typedef LONG (*WMIENTRY_NEW)(\n    UCHAR Minor\n    );\n\
             typedef struct _WPP_TRACE_CONTROL_BLOCK\n{\n    UCHAR Level;\n\
             } WPP_TRACE_CONTROL_BLOCK, *PWPP_TRACE_CONTROL_BLOCK;\n"
        );
        assert!(wpp_declarations("nothing").is_err());
    }
}
