#!/usr/bin/env python3
"""Static ELF metadata & dynamic-linking inspector for Exp 2A report evidence.

Collects exact checksec attributes, section/segment permissions, dynamic table
tags (DT_STRTAB, DT_SYMTAB, DT_JMPREL, DT_VERSYM, DT_BIND_NOW), and PLT/GOT
addresses across all official lab targets and the 5 mitigation builds.
"""

import json
import subprocess
from pathlib import Path

from pwn import ELF, context

context.log_level = "error"
REPO_ROOT = Path(__file__).resolve().parent.parent

TARGETS = [
    ("Q1_ret2text", "01_basic_rop/01_ret2text/ret2text"),
    ("Q2_ret2shellcode", "01_basic_rop/02_ret2shellcode/ret2shellcode"),
    ("Q3_ret2syscall", "01_basic_rop/03_ret2syscall/rop"),
    ("Q4_ret2libc1", "01_basic_rop/04_ret2libc1/ret2libc1"),
    ("Q5_ret2libc2", "01_basic_rop/05_ret2libc2/ret2libc2"),
    ("Q6_ret2libc3", "01_basic_rop/06_ret2libc3/ret2libc3"),
    ("M1_ret2csu_level5", "02_medium_rop/ret2csu_level5/level5"),
    ("A1_pwn200_32_norelro", "03_advanced_rop/ret2dlresolve_pwn200/32/main_no_relro_32"),
    ("A1_pwn200_32_partial", "03_advanced_rop/ret2dlresolve_pwn200/32/main_partial_relro_32"),
    ("A1_pwn200_32_full", "03_advanced_rop/ret2dlresolve_pwn200/32/main_full_relro_32"),
    ("A1_pwn200_64_norelro", "03_advanced_rop/ret2dlresolve_pwn200/64/main_no_relro_64"),
    ("A1_pwn200_64_partial", "03_advanced_rop/ret2dlresolve_pwn200/64/main_partial_relro_64"),
    ("A2_srop_smallest", "03_advanced_rop/srop_smallest/smallest"),
]


def inspect_dynamic_tags(elf: ELF):
    tags = {}
    for name in ("DT_STRTAB", "DT_SYMTAB", "DT_JMPREL", "DT_PLTGOT", "DT_VERSYM", "DT_BIND_NOW", "DT_FLAGS"):
        val = elf.dynamic_value_by_tag(name)
        if val is not None:
            tags[name] = hex(val)
    return tags


def inspect_segments(path: Path):
    out = subprocess.check_output(["readelf", "-lW", str(path)], text=True)
    gnu_stack = ""
    gnu_relro = ""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("GNU_STACK"):
            gnu_stack = " ".join(s.split())
        elif s.startswith("GNU_RELRO"):
            gnu_relro = " ".join(s.split())
    return gnu_stack, gnu_relro


def main():
    report = []
    print("=" * 102)
    print(f"{'Target':22s} | {'Arch':5s} | {'RELRO':7s} | {'Canary':6s} | {'NX':5s} | {'PIE':5s} | {'Static':6s} | {'BSS':10s}")
    print("-" * 102)
    for label, rel_path in TARGETS:
        p = REPO_ROOT / rel_path
        e = ELF(str(p))
        dyn_tags = inspect_dynamic_tags(e)
        gnu_stack, gnu_relro = inspect_segments(p)
        bss_addr = hex(e.bss()) if e.get_section_by_name(".bss") else "N/A"
        row = {
            "label": label,
            "path": rel_path,
            "arch": e.arch,
            "bits": e.bits,
            "relro": str(e.relro),
            "canary": bool(e.canary),
            "nx": bool(e.nx),
            "pie": bool(e.pie),
            "statically_linked": bool(e.statically_linked),
            "entry": hex(e.entry),
            "bss": bss_addr,
            "plt": {k: hex(v) for k, v in sorted(e.plt.items())},
            "got": {k: hex(v) for k, v in sorted(e.got.items())},
            "dynamic_tags": dyn_tags,
            "gnu_stack": gnu_stack,
            "gnu_relro": gnu_relro,
        }
        report.append(row)
        print(
            f"{label:22s} | {e.arch:5s} | {str(e.relro):7s} | {str(bool(e.canary)):6s} | "
            f"{str(bool(e.nx)):5s} | {str(bool(e.pie)):5s} | {str(bool(e.statically_linked)):6s} | {bss_addr:10s}"
        )

    print("\n=== Dynamic Linking Metadata (pwn200 RELRO Comparison) ===")
    for row in report:
        if row["label"].startswith("A1_pwn200"):
            print(f"\n[{row['label']}] ({row['arch']}, RELRO={row['relro']})")
            print(f"  BSS        : {row['bss']}")
            print(f"  GNU_RELRO  : {row['gnu_relro'] or '(none)'}")
            print(f"  Dynamic    : {row['dynamic_tags']}")
            print(f"  PLT        : {row['plt']}")
            print(f"  GOT        : {row['got']}")

    out_dir = REPO_ROOT / "results"
    out_dir.mkdir(exist_ok=True)
    out_file = out_dir / "elf_metadata.json"
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved static metadata JSON -> {out_file.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
