import hashlib
import re
from collections.abc import Iterator

import arguments
import constants
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_kernwin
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
INDEXED = re.compile(r"(?<![>.\w])[A-Za-z_]\w*\[\d+\]\.[A-Za-z_]")
MEMBER = re.compile(r"->[A-Za-z_]")
RAW = re.compile(
    r"\*\(\(?(?:unsigned |signed |const |volatile )*"
    r"(?:_BYTE|_WORD|_DWORD|_QWORD|_OWORD|__int\d+|int|char) \*+\)"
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


class Votes(ida_hexrays.ctree_visitor_t):
    def __init__(self, internal: set[int]) -> None:
        super().__init__(ida_hexrays.CV_FAST)
        self.internal = internal
        self.votes: dict[tuple[int, int], dict[str, ida_typeinf.tinfo_t]] = {}

    def visit_expr(self, expr: ida_hexrays.cexpr_t) -> int:
        if (
            expr.op == ida_hexrays.cot_call
            and expr.x.op == ida_hexrays.cot_obj
            and expr.x.obj_ea in self.internal
        ):
            for index in range(expr.a.size()):
                argument = expr.a[index]
                source = argument.x if argument.op == ida_hexrays.cot_cast else argument
                kind = source.type
                target = kind.get_pointed_object() if kind.is_ptr() else None
                name = target.get_final_type_name() if target is not None else None
                if name and target.is_struct():
                    self.votes.setdefault((expr.x.obj_ea, index), {})[name] = (
                        ida_typeinf.tinfo_t(kind)
                    )
        return 0


def bodies(
    callees: dict[int, set[int]], callers: dict[int, set[int]]
) -> Iterator[tuple[int, Body, bool]]:
    widening = arguments.Widening()
    widening.imports()
    order = postorder(callees)
    votes = Votes(set(callees))
    eligible = set()
    results: dict[int, Body] = {}
    for ea in order:
        typed = ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), ea)
        result = body(ea, votes)
        if "failure" in result and ea in widening.callers:
            result = widening.without(ea, body)
        if not typed:
            widening.function(ea)
            eligible.add(ea)
        results[ea] = result
    changed = refine(votes.votes, eligible)
    redo = set(changed) | {caller for ea in changed for caller in callers[ea]}
    kept = sum(recheck(ea, changed.get(ea), results) for ea in order if ea in redo)
    ida_kernwin.msg(
        f"bin-decomp: caller pass retyped {len(changed)} functions, kept {kept} of "
        f"{sum(len(indexes) for _, indexes in changed.values())} parameters, "
        f"decompiled {len(redo)} again\n"
    )
    failures = []
    for ea in order:
        if "failure" in results[ea]:
            failures.append(ea)
        else:
            yield ea, results[ea], False
    ida_hexrays.clear_cached_cfuncs()
    for ea in failures:
        yield ea, body(ea), True


def refine(
    votes: dict[tuple[int, int], dict[str, ida_typeinf.tinfo_t]], eligible: set[int]
) -> dict[int, tuple[ida_typeinf.tinfo_t, list[int]]]:
    agreed: dict[int, dict[int, ida_typeinf.tinfo_t]] = {}
    for (callee, index), kinds in votes.items():
        if callee in eligible and len(kinds) == 1:
            agreed.setdefault(callee, {})[index] = next(iter(kinds.values()))
    changed = {}
    for callee, kinds in agreed.items():
        old = ida_typeinf.tinfo_t()
        details = ida_typeinf.func_type_data_t()
        if not ida_nalt.get_tinfo(old, callee) or not old.get_func_details(details):
            continue
        indexes = [
            index
            for index in kinds
            if index < details.size() and replaceable(details[index].type)
        ]
        for index in indexes:
            details[index].type = kinds[index]
        new = ida_typeinf.tinfo_t()
        if (
            indexes
            and new.create_func(details)
            and ida_typeinf.apply_tinfo(callee, new, ida_typeinf.TINFO_DEFINITE)
        ):
            changed[callee] = (old, indexes)
    return changed


def replaceable(kind: ida_typeinf.tinfo_t) -> bool:
    if kind.is_ptr():
        target = kind.get_pointed_object()
        return target.is_void() or target.is_arithmetic()
    return kind.is_integral() and kind.get_size() == 8


def recheck(
    ea: int,
    change: tuple[ida_typeinf.tinfo_t, list[int]] | None,
    results: dict[int, Body],
) -> int:
    current = ida_typeinf.tinfo_t()
    typed = ida_nalt.get_tinfo(current, ea)
    if change is None:
        if typed:
            ida_typeinf.apply_tinfo(ea, current, ida_typeinf.TINFO_DEFINITE)
        result = body(ea)
        if better(result, results[ea]):
            results[ea] = result
        return 0
    old, indexes = change
    result = body(ea)
    details = ida_typeinf.func_type_data_t()
    current.get_func_details(details)
    text = str(result.get("pseudocode", "")) if better(result, results[ea]) else ""
    good = [
        index for index in indexes if used(text, details[index].name or f"a{index + 1}")
    ]
    if len(good) < len(indexes):
        if good:
            partial = ida_typeinf.func_type_data_t()
            old.get_func_details(partial)
            for index in good:
                partial[index].type = details[index].type
            kind = ida_typeinf.tinfo_t()
            kind.create_func(partial)
            ida_typeinf.apply_tinfo(ea, kind, ida_typeinf.TINFO_DEFINITE)
            result = body(ea)
        if not good or not better(result, results[ea]):
            ida_typeinf.apply_tinfo(ea, old, ida_typeinf.TINFO_DEFINITE)
            return 0
    results[ea] = result
    return len(good)


def better(result: Body, before: Body) -> bool:
    if "failure" in result or "failure" in before:
        return "failure" in before
    new, old = str(result["pseudocode"]), str(before["pseudocode"])
    loss = sum(
        max(0, len(pattern.findall(new)) - len(pattern.findall(old)))
        for pattern in (INDEXED, RAW)
    )
    return loss == 0 or len(MEMBER.findall(new)) - len(MEMBER.findall(old)) > loss


def used(text: str, name: str) -> bool:
    cast = len(re.findall(rf"\(\w[\w ]*\*+\)&{name}->", text))
    partial = len(re.findall(rf"\b(?:LO|HI|S)?(?:BYTE|WORD|DWORD)\d*\({name}->", text))
    raw = partial + len(re.findall(rf"\(\w[\w ]*\*\){name}\b|\b{name} - \d", text))
    members = len(re.findall(rf"\b{name}->", text)) - cast - partial
    return members > 0 and members >= raw and not re.search(rf"\b{name}\[-?\d+\]", text)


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


def body(ea: int, votes: Votes | None = None) -> Body:
    failure = ida_hexrays.hexrays_failure_t()
    try:
        cfunc = ida_hexrays.decompile(ea, failure, ida_hexrays.DECOMP_NO_CACHE)
    except ida_hexrays.DecompilationFailure:
        cfunc = None
    if cfunc is None:
        return {"failure": {"reason": failure.desc(), "disassembly": disassembly(ea)}}
    if votes is not None:
        votes.apply_to(cfunc.body, None)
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
