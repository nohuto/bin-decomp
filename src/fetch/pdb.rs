use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use ureq::Agent;

use super::{download, pe};
use crate::layout::Layout;

pub(super) fn fetch(agent: &Agent, layout: &Layout, binary: &Path) -> Result<PathBuf> {
    let Some(id) = pe::pdb_id(binary)? else {
        bail!("no PDB reference in the binary");
    };
    let destination = layout.pdb(&id.name, &id.guid_age);
    if destination.exists() {
        return Ok(destination);
    }
    match download::fetch(
        agent,
        &download::pdb_url(&id.name, &id.guid_age),
        &destination,
    )? {
        Some(part) => {
            part.keep(&destination)?;
            Ok(destination)
        }
        None => bail!("{} {} is not on the symbol server", id.name, id.guid_age),
    }
}
