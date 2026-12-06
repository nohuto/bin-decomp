import json
import os
import traceback

import ida_auto
import ida_funcs
import ida_hexrays
import ida_idp
import ida_kernwin
import ida_lines
import ida_nalt
import ida_name
import ida_pro
import ida_segment
import ida_typeinf
import idautils
import idc

RECORDS = os.environ["BIN_DECOMP_RECORDS"]
TILS = [path for path in os.environ["BIN_DECOMP_TILS"].split(";") if path]


def load_tils() -> None:
    for path in TILS:
        result = ida_typeinf.add_til(
            path, ida_typeinf.ADDTIL_DEFAULT | ida_typeinf.ADDTIL_SILENT
        )
        if result not in (ida_typeinf.ADDTIL_OK, ida_typeinf.ADDTIL_COMP):
            raise RuntimeError(f"cannot load {path}, add_til returned {result}")


def relations(functions: list[int]) -> tuple[dict[int, set[int]], dict[int, set[int]]]:
    callers: dict[int, set[int]] = {ea: set() for ea in functions}
    callees: dict[int, set[int]] = {ea: set() for ea in functions}
    for ea in functions:
        for item in idautils.FuncItems(ea):
            if not ida_idp.is_call_insn(item):
                continue
            for target in idautils.CodeRefsFrom(item, 0):
                callee = ida_funcs.get_func(target)
                if callee:
                    callees[ea].add(callee.start_ea)
        for source in idautils.CodeRefsTo(ea, 0):
            caller = ida_funcs.get_func(source)
            if caller:
                callers[ea].add(caller.start_ea)
    return callers, callees


def disassembly(ea: int) -> list[str]:
    return [
        ida_lines.tag_remove(idc.generate_disasm_line(item, 0) or "")
        for item in idautils.FuncItems(ea)
    ]


def body(ea: int) -> dict[str, object]:
    failure = ida_hexrays.hexrays_failure_t()
    try:
        cfunc = ida_hexrays.decompile(ea, failure)
    except ida_hexrays.DecompilationFailure:
        cfunc = None
    if cfunc is None:
        return {"failure": {"reason": failure.desc(), "disassembly": disassembly(ea)}}
    text = str(cfunc)
    return {"pseudocode": text if text.endswith("\n") else text + "\n"}


def main() -> None:
    load_tils()
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays is not available")
    functions = sorted(idautils.Functions())
    names = {ea: idc.get_func_name(ea) or f"sub_{ea:X}" for ea in functions}
    callers, callees = relations(functions)
    base = ida_nalt.get_imagebase()
    failed = 0
    with open(RECORDS, "w", encoding="utf-8", newline="\n") as records:
        for ea in functions:
            name = names[ea]
            record = {
                "kind": "function",
                "name": name,
                "demangled": ida_name.demangle_name(name, ida_name.MNG_NODEFINIT),
                "rva": ea - base,
                "section": ida_segment.get_segm_name(ida_segment.getseg(ea)),
                "callers": [names[caller] for caller in callers[ea] if caller in names],
                "callees": [names[callee] for callee in callees[ea] if callee in names],
                "body": body(ea),
            }
            failed += "failure" in record["body"]
            records.write(json.dumps(record) + "\n")
    ida_kernwin.msg(f"bin-decomp: {len(functions)} functions, {failed} failed\n")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        ida_kernwin.msg(traceback.format_exc())
        ida_pro.qexit(1)
    ida_pro.qexit(0)
