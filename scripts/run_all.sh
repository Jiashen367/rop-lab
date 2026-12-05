#!/usr/bin/env bash
set -euo pipefail

# Unified verification suite for Exp 2A (designed to run inside `rop-lab` container)
# Usage inside container:  ./scripts/run_all.sh
# Usage from host macOS:   docker compose exec -T rop-lab ./scripts/run_all.sh

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
mkdir -p results

echo "========================================================================"
echo " UCAS Software & System Security - Exp 2A Automated Verification Suite"
echo " Host/Container: $(uname -s) $(uname -r) ($(uname -m))"
echo " GLIBC         : $(ldd --version | head -n 1)"
echo "========================================================================"

echo ""
echo "[1/5] Building & running 5-variant binary mitigation matrix..."
make -C 04_mitigation_lab clean all > /dev/null
python3 04_mitigation_lab/run_matrix.py | tee results/04_mitigation_matrix.log

echo ""
echo "[2/5] Running static ELF / RELRO / dynamic-linking metadata inspection..."
python3 06_analysis/elf_inspector.py | tee results/06_elf_metadata.log

echo ""
echo "[3/5] Running Basic ROP verification (Q1 - Q6)..."
{
    python3 05_exploits/01_ret2text.py
    echo ""
    python3 05_exploits/02_ret2shellcode.py --maps --mode classic || true
    echo ""
    python3 05_exploits/02_ret2shellcode.py --mode stack
    echo ""
    python3 05_exploits/02_ret2shellcode.py --mode mprotect
    echo ""
    python3 05_exploits/03_ret2syscall.py
    echo ""
    python3 05_exploits/04_ret2libc1.py
    echo ""
    python3 05_exploits/05_ret2libc2.py
    echo ""
    python3 05_exploits/06_ret2libc3.py
} | tee results/01_basic_rop.log

echo ""
echo "[4/5] Running Medium ROP verification (ret2csu on 64-bit level5)..."
python3 05_exploits/07_ret2csu_level5.py | tee results/02_medium_ret2csu.log

echo ""
echo "[5/5] Running Advanced ROP verification (ret2dlresolve RELRO matrix)..."
python3 05_exploits/08_ret2dlresolve.py --target all | tee results/03_advanced_ret2dlresolve.log

echo ""
echo "========================================================================"
echo " Summary of Verification Outcomes:"
echo "========================================================================"
grep -hE "^\[(PASS|FAIL)\]" results/01_basic_rop.log results/02_medium_ret2csu.log results/03_advanced_ret2dlresolve.log
echo "Logs saved under ./results/"
