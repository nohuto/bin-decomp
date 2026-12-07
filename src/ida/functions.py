import hashlib
import re
from collections.abc import Iterator

import arguments
import constants
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_lines
import ida_nalt
import ida_typeinf
import idautils
import idc

type Body = dict[str, object]
AUTO_NAME = re.compile(
    r"\b(sub|loc|locret|unk|byte|word|dword|qword|xmmword|ymmword|off|stru|asc|algn"
    r"|jpt|def|nullsub|j_sub|LABEL)_[0-9A-Fa-f]+\b"
)


def relations(eas: list[int]) -> tuple[dict[int, set[int]], dict[int, set[int]]]:
    callers: dict[int, set[int]] = {ea: set() for ea in eas}
    callees: dict[int, set[int]] = {ea: set() for ea in eas}
    for ea in eas:
        for item in idautils.FuncItems(ea):
            call = ida_idp.is_call_insn(item)
            for target in idautils.CodeRefsFrom(item, 0):
                callee = ida_funcs.get_func(target)
                if callee and (call or target == callee.start_ea != ea):
                    callees[ea].add(callee.start_ea)
    for ea, targets in callees.items():
        for target in targets & callers.keys():
            callers[target].add(ea)
    return callers, callees


def bodies(callees: dict[int, set[int]]) -> Iterator[tuple[int, Body, bool]]:
    widening = arguments.Widening()
    widening.imports()
    failures = []
    for ea in postorder(callees):
        typed = ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea)
        result = body(ea)
        if "failure" in result and ea in widening.callers:
            result = widening.without(ea, body)
        if not typed:
            widening.function(ea)
        if "failure" in result:
            failures.append(ea)
        else:
            yield ea, result, False
    ida_hexrays.clear_cached_cfuncs()
    for ea in failures:
        yield ea, body(ea), True


def postorder(callees: dict[int, set[int]]) -> list[int]:
    seen: set[int] = set()
    order: list[int] = []
    for root in sorted(callees):
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, iter(sorted(callees[root])))]
        while stack:
            ea, pending = stack[-1]
            callee = next(pending, None)
            if callee is None:
                stack.pop()
                order.append(ea)
            elif callee not in seen:
                seen.add(callee)
                stack.append((callee, iter(sorted(callees[callee]))))
    return order


def body(ea: int) -> Body:
    failure = ida_hexrays.hexrays_failure_t()
    try:
        cfunc = ida_hexrays.decompile(ea, failure, ida_hexrays.DECOMP_NO_CACHE)
    except ida_hexrays.DecompilationFailure:
        cfunc = None
    if cfunc is None:
        return {"failure": {"reason": failure.desc(), "disassembly": disassembly(ea)}}
    constants.apply(cfunc)
    text = str(cfunc)
    return {"pseudocode": text if text.endswith("\n") else text + "\n"}


def instruction_hash(ea: int) -> str:
    lines = []
    for item in idautils.FuncItems(ea):
        operands = (
            ida_lines.tag_remove(idc.print_operand(item, index) or "")
            for index in range(ida_ida.UA_MAXOP)
        )
        text = ",".join(operand for operand in operands if operand)
        lines.append(f"{idc.print_insn_mnem(item)} {AUTO_NAME.sub(r'\1_', text)}")
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]


def disassembly(ea: int) -> list[str]:
    return [
        ida_lines.tag_remove(idc.generate_disasm_line(item, 0) or "")
        for item in idautils.FuncItems(ea)
    ]
