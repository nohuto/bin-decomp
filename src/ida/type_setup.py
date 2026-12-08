import bisect
import os

import ida_auto
import ida_bytes
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import idautils
import idc

TILS = [path for path in os.environ["BIN_DECOMP_TILS"].split(";") if path]
WDK_TIL = os.environ["BIN_DECOMP_WDK_TIL"]
SHARED_USER_DATA = {"kernel": 0xFFFFF78000000000, "user": 0x7FFE0000}[
    os.environ["BIN_DECOMP_MODE"]
]


def run() -> str:
    pdb_names = dict(idautils.Names())
    load_tils()
    pdb_types = stored_types(pdb_names)
    ida_auto.auto_wait()
    restored = restore_names(pdb_names, pdb_types)
    size = shared_user_data()
    wpp = type_wpp_control()
    ida_auto.auto_wait()
    return (
        f"{restored} names restored, SharedUserData {size} bytes, "
        f"WPP_GLOBAL_Control typed {wpp}"
    )


def load_tils() -> None:
    for path in TILS:
        result = ida_typeinf.add_til(
            path, ida_typeinf.ADDTIL_DEFAULT | ida_typeinf.ADDTIL_SILENT
        )
        if result not in (ida_typeinf.ADDTIL_OK, ida_typeinf.ADDTIL_COMP):
            raise RuntimeError(f"cannot load {path}, add_til returned {result}")


def stored_types(names: dict[int, str]) -> dict[int, ida_typeinf.tinfo_t]:
    types = {}
    for ea in names:
        tif = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tif, ea):
            types[ea] = tif
    return types


def restore_names(names: dict[int, str], types: dict[int, ida_typeinf.tinfo_t]) -> int:
    covered: dict[int, list[tuple[int, str]]] = {}
    for ea, name in names.items():
        head = ida_bytes.get_item_head(ea)
        if (
            head != ea
            and ida_name.get_name(ea) != name
            and ida_bytes.is_data(ida_bytes.get_flags(head))
        ):
            covered.setdefault(head, []).append((ea, name))
    starts = sorted(names)
    restored = 0
    for head, lost in covered.items():
        ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE, ida_bytes.get_item_size(head))
        for ea, name in lost:
            restored += ida_name.set_name(
                ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK
            )
        for ea in [head, *(ea for ea, _ in lost)]:
            if ea not in types:
                continue
            index = bisect.bisect_right(starts, ea)
            room = starts[index] - ea if index < len(starts) else idc.BADADDR
            if types[ea].get_size() <= room:
                ida_typeinf.apply_tinfo(ea, types[ea], ida_typeinf.TINFO_DEFINITE)
            else:
                ida_nalt.del_tinfo(ea)
    return restored


def shared_user_data() -> int:
    segment = ida_segment.segment_t()
    segment.start_ea = SHARED_USER_DATA
    segment.end_ea = SHARED_USER_DATA + 0x1000
    segment.bitness = 2
    segment.type = ida_segment.SEG_DATA
    segment.perm = ida_segment.SEGPERM_READ
    if not ida_segment.add_segm_ex(
        segment, "KUSER_SHARED_DATA", "DATA", ida_segment.ADDSEG_NOSREG
    ):
        raise RuntimeError("cannot add the SharedUserData segment")
    ida_name.set_name(SHARED_USER_DATA, "SharedUserData", ida_name.SN_NOWARN)
    name = "_KUSER_SHARED_DATA"
    local = ida_typeinf.NTF_TYPE | ida_typeinf.NTF_NOBASE
    if ida_typeinf.get_named_type(None, name, local) is None and not (
        ida_typeinf.copy_named_type(
            ida_typeinf.get_idati(), ida_typeinf.load_til(WDK_TIL), name
        )
    ):
        raise RuntimeError(f"cannot import {name} from {WDK_TIL}")
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, name) or not (
        ida_typeinf.apply_tinfo(SHARED_USER_DATA, tif, ida_typeinf.TINFO_DEFINITE)
    ):
        raise RuntimeError(f"cannot type SharedUserData as {name}")
    return tif.get_size()


def type_wpp_control() -> bool:
    ea = ida_name.get_name_ea(idc.BADADDR, "WPP_GLOBAL_Control")
    tif = ida_typeinf.tinfo_t()
    return (
        ea != idc.BADADDR
        and ida_typeinf.parse_decl(
            tif, None, "WPP_TRACE_CONTROL_BLOCK *x;", ida_typeinf.PT_SIL
        )
        is not None
        and ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)
    )
