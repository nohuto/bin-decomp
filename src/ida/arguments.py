import re
from collections.abc import Callable, Iterator

import ida_bytes
import ida_funcs
import ida_gdl
import ida_ida
import ida_idp
import ida_nalt
import ida_typeinf
import ida_ua
import idautils
import idc

REGISTER = re.compile(r"\b(?:[re]?(cx|dx)|([cd])l|(r8|r9)[dwb]?|(xmm[0-3]))\b")
POSITION = {"cx": 1, "dx": 2, "r8": 3, "r9": 4}
POSITION |= {f"xmm{index}": index + 1 for index in range(4)}
STACK = 0x20
REACH = 32
REGISTERS = frozenset(range(1, 5))
ZEROING = {"xor", "sub", "pxor", "xorps", "xorpd", "vpxor", "vxorps", "vxorpd"}

type Prototypes = dict[int, tuple[ida_typeinf.tinfo_t | None, ida_typeinf.tinfo_t]]


def positions(text: str) -> set[int]:
    found = set()
    for match in REGISTER.finditer(text):
        wide, low, numbered, vector = match.groups()
        found.add(POSITION[wide or (low and f"{low}x") or numbered or vector])
    return found


def decoded(ea: int) -> ida_ua.insn_t | None:
    insn = ida_ua.insn_t()
    return insn if ea != idc.BADADDR and ida_ua.decode_insn(insn, ea) else None


def joined(ea: int) -> bool:
    return next(iter(idautils.CodeRefsTo(ea, 0)), None) is not None


def ends_flow(insn: ida_ua.insn_t) -> bool:
    return ida_idp.is_call_insn(insn) or bool(
        insn.get_canon_feature() & ida_idp.CF_STOP
    )


def operands(ea: int, insn: ida_ua.insn_t) -> Iterator[tuple[int, ida_ua.op_t, str]]:
    for index, op in enumerate(insn.ops):
        if op.type == ida_ua.o_void:
            return
        yield index, op, idc.print_operand(ea, index) or ""


def written(insn: ida_ua.insn_t, op: ida_ua.op_t, index: int) -> bool:
    return index == 0 and ida_idp.has_cf_chg(insn.get_canon_feature(), 0)


def read(insn: ida_ua.insn_t, op: ida_ua.op_t, index: int) -> bool:
    return not (
        written(insn, op, index)
        and op.type == ida_ua.o_reg
        and not ida_idp.has_cf_use(insn.get_canon_feature(), 0)
    )


def live_after(call: int) -> set[int]:
    live: set[int] = set()
    overwritten: set[int] = set()
    ea = call
    for _ in range(REACH // 2):
        ea = idc.next_head(ea, idc.BADADDR)
        insn = decoded(ea)
        if insn is None or joined(ea):
            break
        targets: set[int] = set()
        for index, op, text in operands(ea, insn):
            if read(insn, op, index):
                live |= positions(text) - overwritten
            if written(insn, op, index) and op.type == ida_ua.o_reg:
                targets = positions(text)
        overwritten |= targets
        if ends_flow(insn):
            break
    return live


def target(op: ida_ua.op_t, text: str) -> int | None:
    if op.type == ida_ua.o_reg and REGISTER.fullmatch(text):
        return next(iter(positions(text)))
    if op.type == ida_ua.o_displ and "rsp" in text and op.addr >= STACK:
        return 5 + (op.addr - STACK) // 8 if op.addr % 8 == 0 else None
    return None


def site_arguments(call: int) -> int:
    function = ida_funcs.get_func(call)
    start = function.start_ea if function else 0
    excluded = live_after(call)
    registers: set[int] = set()
    stack: set[int] = set()
    ea = call
    for _ in range(REACH):
        if ea != call and joined(ea):
            break
        ea = idc.prev_head(ea, start)
        insn = decoded(ea)
        if insn is None or ends_flow(insn):
            break
        reads: set[int] = set()
        sets_argument = False
        for index, op, text in operands(ea, insn):
            position = target(op, text) if written(insn, op, index) else None
            if position and position not in excluded:
                (registers if position <= 4 else stack).add(position)
            if position:
                excluded.add(position)
                sets_argument = True
            if read(insn, op, index):
                reads |= positions(text)
        if not sets_argument:
            excluded |= reads
    count = max(registers, default=0)
    while count >= 4 and count + 1 in stack:
        count += 1
    return count


def call_sites(refs: Iterator[int]) -> list[int]:
    return [
        ref
        for ref in refs
        if ref
        and ida_bytes.is_code(ida_bytes.get_flags(ref))
        and ida_idp.is_call_insn(ref)
    ]


def argument(details: ida_typeinf.func_type_data_t) -> None:
    extra = ida_typeinf.funcarg_t()
    extra.type = ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)
    details.push_back(extra)


def accepted(target: int) -> int:
    tif = ida_typeinf.tinfo_t()
    details = ida_typeinf.func_type_data_t()
    if not ida_nalt.get_tinfo(tif, target):
        return len(REGISTERS)
    if tif.is_ptr():
        tif = tif.get_pointed_object()
    if not tif.get_func_details(details) or details.is_vararg_cc():
        return len(REGISTERS)
    return min(len(REGISTERS), len(details))


class Widening:
    def __init__(self) -> None:
        self.prototypes: Prototypes = {}
        self.callers: dict[int, set[int]] = {}
        self.slots: set[int] = set()
        self.x64 = (
            ida_idp.ph_get_id() == ida_idp.PLFM_386
            and ida_ida.inf_is_64bit()
            and ida_ida.inf_get_filetype() == ida_ida.f_PE
        )
        for index in range(ida_nalt.get_import_module_qty()):
            ida_nalt.enum_import_names(index, lambda ea, *_: self.slots.add(ea) or True)

    def imports(self) -> int:
        return sum(
            self.widen(slot, call_sites(idautils.DataRefsTo(slot)), True)
            for slot in sorted(self.slots)
            if not ida_nalt.get_tinfo(ida_typeinf.tinfo_t(), slot)
        )

    def passed(self, ea: int, insn: ida_ua.insn_t, mnemonic: str) -> int:
        call = ida_idp.is_call_insn(insn)
        if mnemonic == "syscall":
            return len(REGISTERS)
        if not call and not mnemonic.startswith("jmp"):
            return 0
        op = insn.ops[0]
        if op.type == ida_ua.o_near:
            inside = ida_funcs.func_contains(ida_funcs.get_func(ea), op.addr)
            return 0 if inside and not call else accepted(op.addr)
        if op.type == ida_ua.o_mem and op.addr in self.slots:
            return accepted(op.addr)
        if call or ida_nalt.get_switch_info(ea):
            return 0
        return len(REGISTERS)

    def scan(self, block: ida_gdl.BasicBlock, done: set[int]) -> set[int]:
        found: set[int] = set()
        ea = block.start_ea
        while ea < block.end_ea and (insn := decoded(ea)):
            mnemonic = insn.get_canon_mnem()
            items = list(operands(ea, insn))
            zeroing = mnemonic in ZEROING and len({text for *_, text in items}) == 1
            targets: set[int] = set()
            for index, op, text in items:
                if not zeroing and read(insn, op, index):
                    found |= positions(text) - done
                if written(insn, op, index) and op.type == ida_ua.o_reg:
                    targets |= positions(text)
            found |= set(range(1, self.passed(ea, insn, mnemonic) + 1)) - done
            done |= REGISTERS if ida_idp.is_call_insn(insn) else targets
            ea = idc.next_head(ea, block.end_ea)
        return found

    def consumed(self, ea: int) -> int:
        function = ida_funcs.get_func(ea)
        if function is None or len(list(idautils.FuncItems(ea))) <= 2:
            return len(REGISTERS)
        blocks = list(ida_gdl.FlowChart(function, flags=ida_gdl.FC_PREDS))
        exits = {block.id: set(REGISTERS) for block in blocks}
        found: set[int] = set()
        changed = True
        while changed:
            changed, found = False, set()
            for block in blocks:
                done = (
                    set()
                    if block.start_ea == function.start_ea
                    else set.intersection(
                        set(REGISTERS), *(exits[pred.id] for pred in block.preds())
                    )
                )
                found |= self.scan(block, done)
                if done != exits[block.id]:
                    exits[block.id], changed = done, True
        return max(found, default=0)

    def function(self, ea: int) -> bool:
        return self.widen(ea, call_sites(idautils.CodeRefsTo(ea, 0)), False)

    def widen(self, ea: int, sites: list[int], pointer: bool) -> bool:
        if not self.x64 or not sites:
            return False
        tif = ida_typeinf.tinfo_t()
        details = ida_typeinf.func_type_data_t()
        derived = 0
        if not pointer and ida_nalt.get_tinfo(tif, ea):
            if not tif.get_func_details(details) or details.is_vararg_cc():
                return False
            derived = len(details)
        else:
            details.rettype = ida_typeinf.tinfo_t(ida_typeinf.BT_INT64)
            details.cc = ida_typeinf.CM_CC_FASTCALL
        counts = sorted(site_arguments(site) for site in sites)
        if not pointer and counts[-1] > derived:
            limit = self.consumed(ea)
            if limit < len(REGISTERS):
                counts = [min(count, limit) for count in counts]
        fixed = max(derived, counts[len(counts) // 2])
        variadic = sum(count > fixed for count in counts) >= max(2, len(counts) // 10)
        if fixed == derived and not variadic:
            return False
        for _ in range(derived, fixed):
            argument(details)
        if variadic:
            details.cc = (
                details.cc & ~ida_typeinf.CM_CC_MASK
            ) | ida_typeinf.CM_CC_ELLIPSIS
        widened = ida_typeinf.tinfo_t()
        if not widened.create_func(details) or (
            pointer and not widened.create_ptr(ida_typeinf.tinfo_t(widened))
        ):
            return False
        previous = ida_typeinf.tinfo_t()
        before = previous if ida_nalt.get_tinfo(previous, ea) else None
        if not ida_typeinf.apply_tinfo(ea, widened, ida_typeinf.TINFO_DEFINITE):
            return False
        self.prototypes[ea] = (before, widened)
        for site in sites:
            caller = ida_funcs.get_func(site)
            if caller:
                self.callers.setdefault(caller.start_ea, set()).add(ea)
        return True

    def without[T](self, caller: int, decompile: Callable[[int], T]) -> T:
        callees = self.callers.get(caller, set())
        for callee in callees:
            before = self.prototypes[callee][0]
            if before is None:
                ida_nalt.del_tinfo(callee)
            else:
                ida_typeinf.apply_tinfo(callee, before, ida_typeinf.TINFO_DEFINITE)
        try:
            return decompile(caller)
        finally:
            for callee in callees:
                ida_typeinf.apply_tinfo(
                    callee, self.prototypes[callee][1], ida_typeinf.TINFO_DEFINITE
                )
