import re
from functools import cache

import ida_bytes
import ida_hexrays
import ida_name
import ida_typeinf

STATUS = "NTSTATUS_VALUES"
TAG_PARAMETERS = {"Tag", "PoolTag"}
FILE_PARAMETERS = {
    "DesiredAccess": "ACC_FILE",
    "ShareAccess": "FILE_SHARE",
    "CreateDisposition": "FILE_DISPOSITION",
    "Disposition": "FILE_DISPOSITION",
    "CreateOptions": "FILE_OPTIONS",
    "OpenOptions": "FILE_OPTIONS",
    "Options": "FILE_OPTIONS",
}
CALLS = [
    (re.compile(r"^(Zw|Nt)(Open|Create)Key"), {"DesiredAccess": "ACC_KEY"}),
    (re.compile(r"^(Zw|Nt)OpenProcess$"), {"DesiredAccess": "ACC_PROCESS"}),
    (re.compile(r"^(Zw|Nt)OpenThread$"), {"DesiredAccess": "ACC_THREAD"}),
    (re.compile(r"^(Zw|Nt|Io)(Create|Open)File"), FILE_PARAMETERS),
    (
        re.compile(r"^IoCreateDevice"),
        {"DeviceType": "DEVICE_TYPE", "DeviceCharacteristics": "DEVICE_CHARS"},
    ),
]
MEMBERS = {("OBJECT_ATTRIBUTES", "Attributes"): "OBJ_ATTR"}


def apply(cfunc: ida_hexrays.cfunc_t) -> None:
    Formats(cfunc).apply_to(cfunc.body, None)


@cache
def enum(name: str) -> tuple[bool, frozenset[int]]:
    tif = ida_typeinf.tinfo_t()
    details = ida_typeinf.enum_type_data_t()
    if not tif.get_named_type(None, name) or not tif.get_enum_details(details):
        return False, frozenset()
    return details.is_bf(), frozenset(member.value & 0xFFFFFFFF for member in details)


def fits(name: str, value: int) -> bool:
    bitmask, values = enum(name)
    if not value or not values:
        return False
    if not bitmask:
        return value in values
    for bit in values:
        value &= ~bit
    return value == 0


def is_status(tif: ida_typeinf.tinfo_t) -> bool:
    return tif.get_type_name() == "NTSTATUS"


def strip_casts(expr: ida_hexrays.cexpr_t) -> ida_hexrays.cexpr_t:
    while expr.op == ida_hexrays.cot_cast:
        expr = expr.x
    return expr


def fix(number: ida_hexrays.cnumber_t, flags: int, type_name: str = "") -> None:
    number.nf.flags = flags
    if type_name:
        number.nf.type_name = type_name
    number.nf.props = chr(ord(number.nf.props or "\0") | ida_hexrays.NF_FIXED)


def printable(value: int) -> bool:
    return all(0x20 <= (value >> shift) & 0xFF < 0x7F for shift in (0, 8, 16, 24))


class Formats(ida_hexrays.ctree_visitor_t):
    def __init__(self, cfunc: ida_hexrays.cfunc_t) -> None:
        super().__init__(ida_hexrays.CV_FAST)
        self.status_return = is_status(cfunc.type.get_rettype())

    def visit_insn(self, insn: ida_hexrays.cinsn_t) -> int:
        if self.status_return and insn.op == ida_hexrays.cit_return:
            self.mark(insn.creturn.expr, STATUS)
        return 0

    def visit_expr(self, expr: ida_hexrays.cexpr_t) -> int:
        if expr.op == ida_hexrays.cot_call:
            self.call(expr)
        elif expr.op in (ida_hexrays.cot_asg, ida_hexrays.cot_eq, ida_hexrays.cot_ne):
            if is_status(strip_casts(expr.x).type):
                self.mark(expr.y, STATUS)
            elif expr.op == ida_hexrays.cot_asg and expr.x.op in (
                ida_hexrays.cot_memref,
                ida_hexrays.cot_memptr,
            ):
                self.member(expr)
        return 0

    def mark(self, expr: ida_hexrays.cexpr_t, name: str) -> None:
        expr = strip_casts(expr)
        if expr.op == ida_hexrays.cot_num and fits(name, expr.n._value & 0xFFFFFFFF):
            fix(expr.n, ida_bytes.enum_flag(), name)

    def call(self, expr: ida_hexrays.cexpr_t) -> None:
        callee = expr.x.type
        if callee.is_funcptr():
            callee = callee.get_pointed_object()
        details = ida_typeinf.func_type_data_t()
        if not callee.get_func_details(details):
            return
        rules = {}
        if expr.x.op == ida_hexrays.cot_obj:
            name = ida_name.get_name(expr.x.obj_ea) or ""
            name = name.removeprefix("__imp_")
            for pattern, parameters in CALLS:
                if pattern.match(name):
                    rules.update(parameters)
        for index in range(min(expr.a.size(), details.size())):
            parameter, argument = details[index], expr.a[index]
            if is_status(parameter.type):
                self.mark(argument, STATUS)
            elif parameter.name in rules:
                self.mark(argument, rules[parameter.name])
            elif (
                parameter.name in TAG_PARAMETERS
                and argument.op == ida_hexrays.cot_num
                and parameter.type.get_size() == 4
                and printable(argument.n._value & 0xFFFFFFFF)
            ):
                fix(argument.n, ida_bytes.char_flag())

    def member(self, expr: ida_hexrays.cexpr_t) -> None:
        target = expr.x
        owner = target.x.type
        if target.op == ida_hexrays.cot_memptr:
            owner = owner.get_pointed_object()
        udm = ida_typeinf.udm_t()
        udm.offset = target.m * 8
        if owner.find_udm(udm, ida_typeinf.STRMEM_OFFSET) >= 0:
            key = ((owner.get_type_name() or "").lstrip("_"), udm.name)
            if key in MEMBERS:
                self.mark(expr.y, MEMBERS[key])
