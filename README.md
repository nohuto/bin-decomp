# bin-decomp

I currently use it to mass download Windows binaries and export their pseudocode, globals, type layouts (e.g. for [diffing](https://noverse.dev/diff/), or for references in my [docs](https://noverse.dev/docs/win-config/)).

- Downloads binaries listed `binaries.txt` for the chosen releases from the MS symbol server (found through [Winbindex](https://winbindex.m417z.com/)), with its PDB
- Decompiles functions with IDA into its own C file, with callers/callees
- Exports named globals with their init values and type layouts from the PDBs ([PDBRipper](https://github.com/horsicq/PDBRipper))
- Builds the PHNT, WDK and SDK type libraries it decompiles with (`til`)

## Build

```powershell
cargo build --release
```

## CL

```powershell
$ .\bin-decomp --help
Usage: bin-decomp.exe <COMMAND>

Commands:
  download
  decompile
  globals
  types
  til
  help       Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

`til` needs IDA, Windows Kits with SDK & WDK headers & MSVC build tools.

## Output Repos

- [pseudocode](https://github.com/nohuto/pseudocode) - one C file per function, decompiled with the PDB symbols + PHNT + WDK (KM)/SDK (UM) type library, the binary folders `_index.tsv` has its RVA, section etc.
- [type-layouts](https://github.com/nohuto/type-layouts) - PDBRipper output of each PDB, type the PDB repeats with the same layout is written once, a different layout with the same name gets a numbered file (e.g. `_KPRCB_2.cpp`)
- [globals](https://github.com/nohuto/globals) - one file per data symbol from the PDB, with the type IDA has for that address (from the PDB, otherwise IDAs guess) and the init value read from the binarys bytes, RVA & section in `_index.tsv`
