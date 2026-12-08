import json
import os
import re
import sys
import traceback
from collections.abc import Iterator

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_loader
import ida_nalt
import ida_name
import ida_pro
import ida_segment
import ida_typeinf
import idautils
import idc

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import functions
import type_setup

RECORDS = os.environ["BIN_DECOMP_RECORDS"]
EXPORT = set(os.environ["BIN_DECOMP_EXPORT"].split(","))
PRINTER = (
    "DEFAULT_RADIX = 0",
    "COLLAPSE_LVARS = NO",
    "GENERATE_EA_LABELS = NO",
    "MAX_NCOMMAS = 8",
    "RIGHT_MARGIN = 120",
    "BLOCK_INDENT = 2",
    "MAX_STRLIT_LENGTH = 4096",
    "GENERATE_EMPTY_LINES = NO",
    "HEXOPTIONS = 0x833FF",
)

type Record = dict[str, object]


def main() -> None:
    ida_kernwin.msg(f"bin-decomp: {type_setup.run()}\n")
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays is not available")
    for directive in PRINTER:
        if not ida_hexrays.change_hexrays_config(directive):
            raise RuntimeError(f"Hex-Rays rejected {directive}")
    eas = sorted(idautils.Functions())
    names = {ea: idc.get_func_name(ea) or f"sub_{ea:X}" for ea in eas}
    callers, callees = functions.relations(eas)
    base = ida_nalt.get_imagebase()
    failed = retried = exported = 0
    with open(RECORDS, "w", encoding="utf-8", newline="\n") as records:
        for ea, body, retry in functions.bodies(callees, callers):
            failed += "failure" in body
            retried += retry
            if "functions" not in EXPORT:
                continue
            name = names[ea]
            record = {
                "kind": "function",
                "name": name,
                "demangled": ida_name.demangle_name(name, ida_name.MNG_NODEFINIT),
                "rva": ea - base,
                "section": ida_segment.get_segm_name(ida_segment.getseg(ea)),
                "callers": [names[caller] for caller in callers[ea] if caller in names],
                "callees": [names[callee] for callee in callees[ea] if callee in names],
                "instruction_hash": functions.instruction_hash(ea),
                "body": body,
            }
            records.write(json.dumps(record) + "\n")
        if "globals" in EXPORT:
            for record in global_records(base):
                exported += 1
                records.write(json.dumps(record) + "\n")
    ida_kernwin.msg(
        f"bin-decomp: {len(eas)} functions, {failed} failed, "
        f"{retried - failed} recovered by the retry, {exported} globals\n"
    )


def global_records(base: int) -> Iterator[Record]:
    for ea, name in idautils.Names():
        segment = ida_segment.getseg(ea)
        flags = ida_bytes.get_full_flags(ea)
        if (
            name.startswith("__imp_")
            or segment is None
            or segment.type == ida_segment.SEG_XTRN
            or segment.start_ea == type_setup.SHARED_USER_DATA
            or ida_bytes.is_code(flags)
            or ida_funcs.get_func(ea) is not None
            or ida_bytes.has_dummy_name(flags)
            or ida_bytes.has_auto_name(flags)
        ):
            continue
        yield global_record(ea, name, base, segment)


def global_record(
    ea: int, name: str, base: int, segment: ida_segment.segment_t
) -> Record:
    size = max(1, ida_bytes.get_item_size(ea))
    tif = ida_typeinf.tinfo_t()
    typed = ida_nalt.get_tinfo(tif, ea)
    if not typed:
        guessed = ida_typeinf.tinfo_t()
        guess = ida_typeinf.guess_tinfo(guessed, ea)
        if guess != ida_typeinf.GUESS_FUNC_FAILED and guessed.get_size() == size:
            tif, typed = guessed, True
    cpp = identifier(name)
    if typed and 0 < tif.get_size() < ida_idaapi.BADADDR:
        size = tif.get_size()
    declaration = ""
    if typed:
        printed = ida_typeinf.print_tinfo(
            "", 0, 0, ida_typeinf.PRTYPE_1LINE, tif, cpp, ""
        )
        declaration = (printed or "").strip()
    offset, backed = file_backed(ea, size)
    return {
        "kind": "global",
        "name": name,
        "demangled": ida_name.demangle_name(name, ida_name.MNG_NODEFINIT),
        "identifier": cpp,
        "rva": ea - base,
        "section": ida_segment.get_segm_name(segment) or "<unnamed>",
        "declaration": declaration,
        "type_text": tif.dstr().strip() if declaration else "",
        "size": size,
        "scalar": bool(declaration) and tif.is_scalar(),
        "floating": bool(declaration) and tif.is_floating(),
        "signed": bool(declaration) and tif.is_signed(),
        "pointer": bool(declaration) and tif.is_ptr(),
        "file_offset": offset,
        "file_size": backed,
    }


def identifier(name: str) -> str:
    text = re.sub(r"\W", "_", name, flags=re.ASCII)
    return f"_{text}" if text[:1].isdigit() else text


def file_backed(ea: int, size: int) -> tuple[int | None, int]:
    # bytes past the raw section data, like .bss, exist only in memory
    offset = ida_loader.get_fileregion_offset(ea)
    if offset < 0:
        return None, 0

    def mapped(length: int) -> bool:
        return ida_loader.get_fileregion_offset(ea + length - 1) == offset + length - 1

    low, high = 1, size
    while low < high:
        middle = (low + high + 1) // 2
        if mapped(middle):
            low = middle
        else:
            high = middle - 1
    return offset, low


if __name__ == "__main__":
    code = 0
    try:
        main()
    except Exception:
        ida_kernwin.msg(traceback.format_exc())
        code = 1
    ida_idp.process_config_directive("ABANDON_DATABASE=YES")
    ida_pro.qexit(code)
