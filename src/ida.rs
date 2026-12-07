pub(crate) mod records;

use std::ffi::OsString;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

pub(crate) const EXPORT: &str = include_str!("ida/export.py");
pub(crate) const EXPORT_MODULES: [(&str, &str); 4] = [
    ("arguments.py", include_str!("ida/arguments.py")),
    ("constants.py", include_str!("ida/constants.py")),
    ("functions.py", include_str!("ida/functions.py")),
    ("type_setup.py", include_str!("ida/type_setup.py")),
];
pub(crate) const TIL: &str = include_str!("ida/til.py");
pub(crate) const PHNT_TIL: &str = "phnt";
pub(crate) const KERNEL_TIL: &str = "wdk_km";
pub(crate) const USER_TIL: &str = "sdk_um";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub(crate) enum Input<'a> {
    Binary(&'a Path),
    Empty,
}

pub(crate) struct Job<'a> {
    pub(crate) idat: &'a Path,
    pub(crate) input: Input<'a>,
    pub(crate) script: &'static str,
    pub(crate) files: Vec<(&'static str, &'a str)>,
    pub(crate) env: Vec<(&'static str, OsString)>,
    pub(crate) folder: PathBuf,
    pub(crate) log: PathBuf,
    pub(crate) timeout: Duration,
}

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn check(idat: &Path) -> Result<()> {
    if !idat.is_file() {
        bail!("{} does not exist, pass --idat", idat.display());
    }
    Ok(())
}

pub(crate) fn run<T>(job: &Job, collect: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    let folder = Folder(job.folder.clone());
    for path in [
        folder.0.join("user"),
        folder.0.join("temp"),
        job.log.parent().unwrap_or(&job.log).to_owned(),
    ] {
        fs::create_dir_all(&path).with_context(|| format!("creating {}", path.display()))?;
    }
    for (name, text) in [("script.py", job.script)]
        .into_iter()
        .chain(job.files.iter().copied())
    {
        let path = folder.0.join(name);
        fs::create_dir_all(path.parent().unwrap_or(&folder.0))
            .and_then(|()| fs::write(&path, text))
            .with_context(|| format!("writing {}", path.display()))?;
    }
    let input: Vec<OsString> = match job.input {
        Input::Binary(binary) => vec!["-Opdb:pdbida".into(), binary.into()],
        Input::Empty => vec!["-t".into(), "-pmetapc".into()],
    };

    let started = Instant::now();
    // idat splits -S value at spaces into script and arguments, so the script path stays relative
    let mut child = Command::new(job.idat)
        .args(["-A", "-c", "-ojob.i64", "-Sscript.py"])
        .arg(format!("-L{}", job.log.display()))
        .args(input)
        .current_dir(&folder.0)
        .env("TVHEADLESS", "1")
        .env("IDAUSR", folder.0.join("user"))
        .env("TEMP", folder.0.join("temp"))
        .env("TMP", folder.0.join("temp"))
        .envs(job.env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .with_context(|| format!("starting {}", job.idat.display()))?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > job.timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("idat timed out after {} s", job.timeout.as_secs());
        }
        thread::sleep(Duration::from_millis(500));
    };
    if !status.success() {
        bail!("idat exited with {status}, see {}", job.log.display());
    }
    collect(&folder.0)
}

pub(crate) fn log(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn pdb_loaded(log: &str) -> bool {
    log.lines()
        .any(|line| line.contains("PDB: total") && line.contains("symbols loaded"))
}
