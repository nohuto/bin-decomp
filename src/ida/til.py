import json
import os
import re
import traceback

import ida_kernwin
import ida_pro
import ida_srclang
import ida_typeinf

BUILDS = os.environ["BIN_DECOMP_BUILDS"]
OUTPUT = os.environ["BIN_DECOMP_OUTPUT"]
LOG = os.environ["BIN_DECOMP_LOG"]
AST = re.compile(r"kind=(\w+)\(\d+\) name=(\S*) type=(.*?)\(\d+\) sizeof=")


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


def build(name: str, source: str, argv: str) -> None:
    ida_srclang.set_parser_argv("clang", argv + " -ferror-limit=0")
    start = os.path.getsize(LOG)
    til = ida_typeinf.new_til(f"{name}.til", name)
    errors = ida_srclang.parse_decls_with_parser("clang", til, source, True)
    # clang stores no prototypes in the til, they come from the ast dump in the log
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
            or tif.set_symbol_type(til, function, ida_typeinf.NTF_SYMU)
            != ida_typeinf.TERR_OK
        ):
            failed += 1
            continue
        made += 1
    ida_typeinf.compact_til(til)
    if not ida_typeinf.store_til(til, None, os.path.join(OUTPUT, f"{name}.til")):
        raise RuntimeError(f"cannot store {name}.til in {OUTPUT}")
    ida_kernwin.msg(
        f"bin-decomp til {name}: {made} prototypes, {failed} skipped, "
        f"{errors} clang errors\n"
    )


def main() -> None:
    ida_typeinf.set_compiler_id(ida_typeinf.COMP_MS)
    with open(BUILDS, encoding="utf-8") as builds:
        for entry in json.load(builds):
            build(entry["name"], entry["source"], entry["argv"])


if __name__ == "__main__":
    try:
        main()
    except Exception:
        ida_kernwin.msg(traceback.format_exc())
        ida_pro.qexit(1)
    ida_pro.qexit(0)
