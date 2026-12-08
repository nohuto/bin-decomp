# bin-decomp

I currently use it to mass download Windows binaries and export their pseudocode, globals, type layouts (e.g. for [diffing](https://noverse.dev/diff/), or for references in my [docs](https://noverse.dev/docs/win-config/)).

## Features

- Downloads binaries listed `binaries.txt` for the chosen releases from the MS symbol server (found through [Winbindex](https://winbindex.m417z.com/)), with its PDB
- Decompiles functions with IDA into its own C file, with callers/callees, with some additional changes for improved readability
- Exports named globals with their init values and type layouts from the PDBs ([PDBRipper](https://github.com/horsicq/PDBRipper))
- Builds the PHNT, WDK and SDK type libraries it decompiles with (`til`), with their types, prototypes and variables

## Build

```powershell
cargo build --release
```

### Verify Binaries

All releases have a detached GPG sig, import the [public key](https://pgp.noverse.dev) and verify the file next to its sig:

```powershell
curl.exe -fsSL https://pgp.noverse.dev -o public.asc
gpg --import public.asc

gpg --verify bin-decomp.exe.sig bin-decomp.exe
```

It must show `Good signature from "nohuto <contact@noverse.dev>"`, made by the signing subkey `FF65 399D 1B28 95F6 CC34  BE79 1853 081F E103 04A2`.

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
