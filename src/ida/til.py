import functools
import json
import os
import re
import traceback
from typing import NamedTuple

import ida_kernwin
import ida_pro
import ida_srclang
import ida_typeinf

BUILDS = os.environ["BIN_DECOMP_BUILDS"]
OUTPUT = os.environ["BIN_DECOMP_OUTPUT"]
LOG = os.environ["BIN_DECOMP_LOG"]
AST = re.compile(r"kind=(\w+)\(\d+\) name=(\S*) type=(.*?)\(\d+\) sizeof=")
TYPEDEF = re.compile(
    r"IDACLANG: typedef\s+(.+?):(\d+) kind=TypedefDecl\(\d+\) name=(\S+) "
    r".*? actual=(?:(\w+) \*)?.*?\(\d+\)\s*$"
)
COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
ANNOTATION = re.compile(r"\b_\w*\s*\(")
FUNCTION_POINTER = re.compile(r"\(\s*(?:\w+\s+)*\*+\s*(\w+)\s*\)\s*\(")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
QUALIFIER = re.compile(
    r"IN|OUT|OPTIONAL|CONST|UNALIGNED|POINTER_64|FAR|NEAR|const|volatile|struct|union"
    r"|enum|_[A-Z]\w*_|__(?!int\d)\w+"
)
KEYWORD = re.compile(
    r"signed|unsigned|void|char|short|int|long|float|double|wchar_t|_Bool|__int\d+"
)
DEFINE = re.compile(r"^\s*#\s*define\s+([A-Z_][A-Z0-9_]*)\s", re.MULTILINE)
VALUES = "bin_decomp_values"


class Enum(NamedTuple):
    bitmask: bool
    size: int
    names: str | tuple[str, ...]
    below: int = 1 << 64


CONSTANTS = {
    "NTSTATUS_VALUES": Enum(False, 4, "STATUS_"),
    "POOL_FLAGS_VALUES": Enum(True, 8, "POOL_FLAG_"),
    "DEVICE_TYPE": Enum(False, 4, "FILE_DEVICE_", below=0x100),
    "ACC_KEY": Enum(
        False,
        4,
        (
            "KEY_READ",
            "KEY_WRITE",
            "KEY_ALL_ACCESS",
            "KEY_QUERY_VALUE",
            "KEY_SET_VALUE",
            "KEY_CREATE_SUB_KEY",
            "KEY_ENUMERATE_SUB_KEYS",
            "KEY_NOTIFY",
            "KEY_CREATE_LINK",
        ),
    ),
    "ACC_PROCESS": Enum(
        False,
        4,
        (
            "PROCESS_ALL_ACCESS",
            "PROCESS_TERMINATE",
            "PROCESS_CREATE_THREAD",
            "PROCESS_VM_OPERATION",
            "PROCESS_VM_READ",
            "PROCESS_VM_WRITE",
            "PROCESS_DUP_HANDLE",
            "PROCESS_CREATE_PROCESS",
            "PROCESS_SET_QUOTA",
            "PROCESS_SET_INFORMATION",
            "PROCESS_QUERY_INFORMATION",
            "PROCESS_SUSPEND_RESUME",
            "PROCESS_QUERY_LIMITED_INFORMATION",
        ),
    ),
    "ACC_THREAD": Enum(
        False,
        4,
        (
            "THREAD_ALL_ACCESS",
            "THREAD_TERMINATE",
            "THREAD_SUSPEND_RESUME",
            "THREAD_GET_CONTEXT",
            "THREAD_SET_CONTEXT",
            "THREAD_QUERY_INFORMATION",
            "THREAD_SET_INFORMATION",
            "THREAD_SET_THREAD_TOKEN",
            "THREAD_IMPERSONATE",
            "THREAD_DIRECT_IMPERSONATION",
            "THREAD_QUERY_LIMITED_INFORMATION",
            "THREAD_SET_LIMITED_INFORMATION",
            "THREAD_RESUME",
        ),
    ),
    "ACC_FILE": Enum(
        False,
        4,
        (
            "FILE_GENERIC_READ",
            "FILE_GENERIC_WRITE",
            "FILE_GENERIC_EXECUTE",
            "FILE_ALL_ACCESS",
            "FILE_READ_DATA",
            "FILE_WRITE_DATA",
            "FILE_APPEND_DATA",
            "FILE_READ_EA",
            "FILE_WRITE_EA",
            "FILE_EXECUTE",
            "FILE_READ_ATTRIBUTES",
            "FILE_WRITE_ATTRIBUTES",
            "DELETE",
            "READ_CONTROL",
            "WRITE_DAC",
            "WRITE_OWNER",
            "SYNCHRONIZE",
            "MAXIMUM_ALLOWED",
            "GENERIC_READ",
            "GENERIC_WRITE",
            "GENERIC_EXECUTE",
            "GENERIC_ALL",
        ),
    ),
    "FILE_SHARE": Enum(
        True, 4, ("FILE_SHARE_READ", "FILE_SHARE_WRITE", "FILE_SHARE_DELETE")
    ),
    "FILE_DISPOSITION": Enum(
        False,
        4,
        (
            "FILE_SUPERSEDE",
            "FILE_OPEN",
            "FILE_CREATE",
            "FILE_OPEN_IF",
            "FILE_OVERWRITE",
            "FILE_OVERWRITE_IF",
        ),
    ),
    "FILE_OPTIONS": Enum(
        True,
        4,
        (
            "FILE_DIRECTORY_FILE",
            "FILE_WRITE_THROUGH",
            "FILE_SEQUENTIAL_ONLY",
            "FILE_NO_INTERMEDIATE_BUFFERING",
            "FILE_SYNCHRONOUS_IO_ALERT",
            "FILE_SYNCHRONOUS_IO_NONALERT",
            "FILE_NON_DIRECTORY_FILE",
            "FILE_CREATE_TREE_CONNECTION",
            "FILE_COMPLETE_IF_OPLOCKED",
            "FILE_NO_EA_KNOWLEDGE",
            "FILE_OPEN_REMOTE_INSTANCE",
            "FILE_RANDOM_ACCESS",
            "FILE_DELETE_ON_CLOSE",
            "FILE_OPEN_BY_FILE_ID",
            "FILE_OPEN_FOR_BACKUP_INTENT",
            "FILE_NO_COMPRESSION",
            "FILE_OPEN_REQUIRING_OPLOCK",
            "FILE_DISALLOW_EXCLUSIVE",
            "FILE_SESSION_AWARE",
            "FILE_RESERVE_OPFILTER",
            "FILE_OPEN_REPARSE_POINT",
            "FILE_OPEN_NO_RECALL",
            "FILE_OPEN_FOR_FREE_SPACE_QUERY",
        ),
    ),
    "OBJ_ATTR": Enum(
        True,
        4,
        (
            "OBJ_INHERIT",
            "OBJ_PERMANENT",
            "OBJ_EXCLUSIVE",
            "OBJ_CASE_INSENSITIVE",
            "OBJ_OPENIF",
            "OBJ_OPENLINK",
            "OBJ_KERNEL_HANDLE",
            "OBJ_FORCE_ACCESS_CHECK",
            "OBJ_IGNORE_IMPERSONATED_DEVICEMAP",
            "OBJ_DONT_REPARSE",
        ),
    ),
    "DEVICE_CHARS": Enum(
        True,
        4,
        (
            "FILE_REMOVABLE_MEDIA",
            "FILE_READ_ONLY_DEVICE",
            "FILE_FLOPPY_DISKETTE",
            "FILE_WRITE_ONCE_MEDIA",
            "FILE_REMOTE_DEVICE",
            "FILE_DEVICE_IS_MOUNTED",
            "FILE_VIRTUAL_VOLUME",
            "FILE_AUTOGENERATED_DEVICE_NAME",
            "FILE_DEVICE_SECURE_OPEN",
            "FILE_CHARACTERISTIC_PNP_DEVICE",
        ),
    ),
}
SKIPPED = {
    "STATUS_WAIT_0",
    "STATUS_ABANDONED_WAIT_0",
    "STATUS_SEVERITY_SUCCESS",
    "STATUS_SEVERITY_INFORMATIONAL",
    "STATUS_SEVERITY_WARNING",
    "STATUS_SEVERITY_ERROR",
    "POOL_FLAG_REQUIRED_START",
    "POOL_FLAG_REQUIRED_END",
    "POOL_FLAG_OPTIONAL_START",
    "POOL_FLAG_OPTIONAL_END",
    "POOL_FLAG_REQUIRED_MASK",
}
TYPEDEFS = {"POOL_FLAGS_VALUES": "POOL_FLAGS"}


def declarator(kind: str, name: str) -> str:
    if "(*)" in kind:
        return kind.replace("(*)", f"(*{name})", 1)
    if kind.endswith("]"):
        bracket = kind.index("[")
        return f"{kind[:bracket].rstrip()} {name}{kind[bracket:]}"
    return f"{kind} {name}"


def split_return(kind: str) -> tuple[str, str] | None:
    kind = re.sub(r"\s*__attribute__\(\(.*?\)\)", "", kind).strip()
    if not kind.endswith(")"):
        return None
    depth = 0
    for index in range(len(kind) - 1, -1, -1):
        depth += kind[index] == ")"
        depth -= kind[index] == "("
        if depth == 0:
            return kind[:index].strip(), kind[index + 1 : -1]
    return None


def logged_functions(start: int) -> dict[str, tuple[str, list[tuple[str, str]]]]:
    functions: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    current = None
    with open(LOG, encoding="utf-8", errors="replace") as log:
        log.seek(start)
        for line in log:
            match = AST.search(line)
            if not match:
                continue
            kind, name, declared = match.groups()
            if kind == "FunctionDecl":
                current = None if name in functions else name
                if current:
                    functions[current] = (declared, [])
            elif kind == "ParmDecl" and current:
                functions[current][1].append((declared, name))
            else:
                current = None
    return functions


def store_variables(til: ida_typeinf.til_t, start: int) -> int:
    variables: dict[str, str] = {}
    with open(LOG, encoding="utf-8", errors="replace") as log:
        log.seek(start)
        for line in log:
            match = AST.search(line)
            if match and match.group(1) == "VarDecl":
                variables.setdefault(match.group(2), match.group(3))
    stored = 0
    for variable, kind in variables.items():
        tif = ida_typeinf.tinfo_t()
        declaration = f"{declarator(kind, variable)};"
        if (
            ida_typeinf.parse_decl(tif, til, declaration, ida_typeinf.PT_SIL)
            is not None
            and not tif.is_func()
            and tif.set_symbol_type(til, variable, ida_typeinf.NTF_SYMM)
            == ida_typeinf.TERR_OK
        ):
            stored += 1
    return stored


def logged_typedefs(start: int) -> dict[str, tuple[str, int, str | None]]:
    typedefs: dict[str, tuple[str, int, str | None]] = {}
    with open(LOG, encoding="utf-8", errors="replace") as log:
        log.seek(start)
        for line in log:
            match = TYPEDEF.search(line)
            if match:
                path, number, name, pointee = match.groups()
                typedefs.setdefault(name, (path, int(number), pointee))
    return typedefs


def closing(text: str, opening: int) -> int:
    depth = 0
    for index in range(opening, len(text)):
        depth += text[index] == "("
        depth -= text[index] == ")"
        if depth == 0:
            return index
    return -1


def split_parameters(text: str) -> list[str]:
    parts, depth, last = [], 0, 0
    for index, char in enumerate(text):
        depth += char in "(["
        depth -= char in ")]"
        if char == "," and depth == 0:
            parts.append(text[last:index].strip())
            last = index + 1
    parts.append(text[last:].strip())
    return parts[:-1] if parts[-1] == "..." else parts


def parameter_name(text: str, til: ida_typeinf.til_t) -> str:
    pointer = FUNCTION_POINTER.search(text)
    if pointer:
        return pointer.group(1)
    while match := ANNOTATION.search(text):
        end = closing(text, match.end() - 1)
        text = text[: match.start()] + " " + (text[end + 1 :] if end >= 0 else "")
    words = [
        word
        for word in IDENTIFIER.findall(re.sub(r"\[[^\]]*\]", " ", text))
        if not QUALIFIER.fullmatch(word)
    ]
    if (
        len(words) < 2
        or KEYWORD.fullmatch(words[-1])
        or ida_typeinf.tinfo_t().get_named_type(til, words[-1])
    ):
        return ""
    return words[-1]


@functools.cache
def header_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as header:
        return header.read().split("\n")


def declared_names(
    path: str, line: int, name: str, til: ida_typeinf.til_t
) -> list[str]:
    if not os.path.isfile(path):
        return []
    text = COMMENT.sub(" ", "\n".join(header_lines(path)[line - 1 : line + 80]))
    depth = 0
    for index, char in enumerate(text):
        depth += char == "("
        depth -= char == ")"
        if char == ";" and depth == 0:
            text = text[:index]
            break
    match = re.search(rf"\b{re.escape(name)}\b\s*\)?\s*\(", text)
    end = closing(text, match.end() - 1) if match else -1
    if end < 0 or "#" in text[match.end() : end]:
        return []
    parts = split_parameters(text[match.end() : end])
    return [parameter_name(part, til) for part in parts]


def name_parameters(til: ida_typeinf.til_t, start: int) -> int:
    named = 0
    typedefs = logged_typedefs(start)
    for name, (_, _, pointee) in typedefs.items():
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(til, name):
            continue
        pointer = tif.is_funcptr()
        function = tif.get_pointed_object() if pointer else tif
        details = ida_typeinf.func_type_data_t()
        if not function.is_func() or (pointer and function.get_type_name()):
            continue
        source = pointee if pointer and pointee in typedefs else name
        path, line, _ = typedefs[source]
        names = declared_names(path, line, source, til)
        if not any(names) or not function.get_func_details(details):
            continue
        if len(names) != len(details):
            continue
        for argument, parameter in zip(details, names, strict=True):
            argument.name = parameter
        rebuilt = ida_typeinf.tinfo_t()
        rebuilt.create_func(details)
        if pointer:
            rebuilt.create_ptr(ida_typeinf.tinfo_t(rebuilt))
        replaced = rebuilt.set_named_type(til, name, ida_typeinf.NTF_REPLACE)
        named += replaced == ida_typeinf.TERR_OK
    return named


def constant_names(headers: list[str]) -> dict[str, list[str]]:
    scanned: list[str] = []
    for path in headers:
        with open(path, encoding="utf-8", errors="replace") as header:
            scanned += DEFINE.findall(header.read())
    unique = list(dict.fromkeys(scanned))
    return {
        enum: [name for name in unique if name.startswith(spec.names)]
        if isinstance(spec.names, str)
        else list(spec.names)
        for enum, spec in CONSTANTS.items()
    }


def with_values(source: str, names: dict[str, list[str]]) -> str:
    members = "".join(
        f"#ifdef {name}\n    {VALUES}_{name} = {name},\n#endif\n"
        for name in dict.fromkeys(name for group in names.values() for name in group)
    )
    path = f"{source}.values.h"
    with open(source, encoding="utf-8") as text, open(path, "w") as out:
        out.write(
            f"{text.read()}\nenum {VALUES} : unsigned long long {{\n"
            f"    {VALUES}_none,\n{members}}};\n"
        )
    return path


def build_constants(til: ida_typeinf.til_t, names: dict[str, list[str]]) -> int:
    helper = ida_typeinf.tinfo_t()
    details = ida_typeinf.enum_type_data_t()
    if not helper.get_named_type(til, VALUES) or not helper.get_enum_details(details):
        raise RuntimeError(f"clang left no {VALUES} enum")
    values = {
        member.name.removeprefix(f"{VALUES}_"): member.value for member in details
    }
    built = 0
    for enum, spec in CONSTANTS.items():
        mask = (1 << spec.size * 8) - 1
        seen: set[int] = set()
        members = []
        for name in names[enum]:
            if name in SKIPPED or name not in values:
                continue
            value = values[name] & mask
            single = value != 0 and value & (value - 1) == 0
            if value in seen or value >= spec.below or (spec.bitmask and not single):
                continue
            seen.add(value)
            members.append(f"{name} = 0x{value:X}")
        if not members:
            continue
        base = "unsigned __int64" if spec.size == 8 else "__int32"
        bitmask = "__bitmask " if spec.bitmask else ""
        declaration = f"enum {bitmask}{enum} : {base} {{ {', '.join(members)} }};"
        if ida_typeinf.parse_decls(til, declaration, None, ida_typeinf.HTI_DCL):
            raise RuntimeError(f"cannot add enum {enum}")
        if enum in TYPEDEFS:
            typedef = ida_typeinf.tinfo_t()
            typedef.create_typedef(til, enum)
            typedef.set_named_type(til, TYPEDEFS[enum], ida_typeinf.NTF_REPLACE)
        built += len(members)
    ida_typeinf.del_named_type(til, VALUES, ida_typeinf.NTF_TYPE)
    return built


def members(tif: ida_typeinf.tinfo_t) -> int | None:
    if tif.is_enum():
        details = ida_typeinf.enum_type_data_t()
        return len(details) if tif.get_enum_details(details) else 0
    if tif.is_udt():
        details = ida_typeinf.udt_type_data_t()
        return len(details) if tif.get_udt_details(details) else 0
    return None


def drop_shadowed(til: ida_typeinf.til_t, base: str) -> int:
    below = ida_typeinf.load_til(os.path.join(OUTPUT, f"{base}.til"))
    if below is None:
        raise RuntimeError(f"cannot load {base}.til from {OUTPUT}")
    flags = ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF
    dropped = []
    name = ida_typeinf.first_named_type(til, ida_typeinf.NTF_TYPE)
    while name:
        own, other = ida_typeinf.tinfo_t(), ida_typeinf.tinfo_t()
        if (
            own.get_named_type(til, name)
            and other.get_named_type(below, name)
            and other.get_size() != ida_typeinf.BADSIZE
            and own._print(name, flags) != other._print(name, flags)
        ):
            mine, theirs = members(own), members(other)
            if mine is None or theirs is None or theirs >= mine:
                dropped.append(name)
        name = ida_typeinf.next_named_type(til, name, ida_typeinf.NTF_TYPE)
    for name in dropped:
        ida_typeinf.del_named_type(til, name, ida_typeinf.NTF_TYPE)
    return len(dropped)


def build(
    name: str, source: str, argv: str, headers: list[str], base: str | None
) -> None:
    groups = constant_names(headers) if headers else None
    if groups:
        source = with_values(source, groups)
    ida_srclang.set_parser_argv("clang", argv + " -ferror-limit=0")
    start = os.path.getsize(LOG)
    til = ida_typeinf.new_til(f"{name}.til", name)
    errors = ida_srclang.parse_decls_with_parser("clang", til, source, True)
    made = failed = 0
    for function, (declared, parameters) in logged_functions(start).items():
        split = split_return(declared)
        if split is None:
            failed += 1
            continue
        result, arguments = split
        names = [
            declarator(kind, parameter or f"a{index + 1}")
            for index, (kind, parameter) in enumerate(parameters)
        ]
        if arguments.rstrip().endswith("..."):
            names.append("...")
        declaration = f"{result} {function}({', '.join(names) or 'void'});"
        tif = ida_typeinf.tinfo_t()
        parsed = ida_typeinf.parse_decl(tif, til, declaration, ida_typeinf.PT_SIL)
        if (
            parsed is None
            or not tif.is_func()
            or tif.set_symbol_type(til, function, ida_typeinf.NTF_SYMM)
            != ida_typeinf.TERR_OK
        ):
            failed += 1
            continue
        made += 1
    variables = store_variables(til, start)
    typedefs = name_parameters(til, start)
    constants = build_constants(til, groups) if groups else 0
    shadowed = f", {drop_shadowed(til, base)} types left to {base}" if base else ""
    ida_typeinf.compact_til(til)
    if not ida_typeinf.store_til(til, None, os.path.join(OUTPUT, f"{name}.til")):
        raise RuntimeError(f"cannot store {name}.til in {OUTPUT}")
    ida_kernwin.msg(
        f"bin-decomp til {name}: {made} prototypes, {variables} variables, "
        f"{failed} skipped, "
        f"{typedefs} function typedefs named, {constants} constants, "
        f"{errors} clang errors{shadowed}\n"
    )


def main() -> None:
    ida_typeinf.set_compiler_id(ida_typeinf.COMP_MS)
    with open(BUILDS, encoding="utf-8") as builds:
        for entry in json.load(builds):
            build(
                entry["name"],
                entry["source"],
                entry["argv"],
                entry["headers"],
                entry["base"],
            )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        ida_kernwin.msg(traceback.format_exc())
        ida_pro.qexit(1)
    ida_pro.qexit(0)
