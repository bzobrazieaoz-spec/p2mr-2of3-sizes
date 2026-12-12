"""Размеры P2MR-спенда для схемы 2-из-3 (SHRINCS + NAEST + ML-DSA).

Константы — из первоисточников, ссылки в SOURCES. Считаем witness и vbytes для
двух конструкций из брифа: A (один лист, все три проверки) и B (три листа, по паре).

Запуск: python p2mr_2of3.py
"""

from __future__ import annotations

SOURCES = {
    "shrincs": "SHRINCS BIP v0.2.0 (github.com/SHRINCS/shrincs-bip): pk 48 B, stateful 548-4619 B, stateless 5777 B",
    "mldsa44": "FIPS 204 ML-DSA-44: pk 1312 B, sig 2420 B",
    "naest": "Localhost Research NAEST, 2026-11-30: pk 32 B, sig 7210 B (watch-only) / 8570 B (stealth)",
    "bip360": "BIP-360 v0.13.0: witness = [count][args...][script][control], control = 1 + 32*m",
}

# --- подписи и ключи (байты) ----------------------------------------------
SHRINCS_PK, SHRINCS_SF, SHRINCS_SL = 48, 548, 5777
MLDSA_PK, MLDSA_SIG = 1312, 2420
NAEST_PK, NAEST_SIG = 32, 7210

# --- пределы, названные в брифе -------------------------------------------
ELEMENT_CAP = 6000          # 6000-байтовый предел элемента стека в черновиках P2MR 0xC2
STANDARD_WU = 400_000       # стандартный предел веса транзакции
BASE_VBYTES = 10.5          # version+locktime+counters+outpoint+sequence+2 выхода ≈ 10.5 vB


def compact_size(n: int) -> int:
    """Длина CompactSize-префикса для n байт."""
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    return 5


def push(data_len: int) -> int:
    """OP_PUSHBYTES_n + данные (для длин больше 75 нужен pushdata, берём 3 байта)."""
    return (1 + data_len) if data_len <= 75 else (3 + data_len)


def witness_bytes(stack: list[int], script_len: int, depth: int) -> int:
    total = 1  # число элементов в witness
    for size in stack:
        total += compact_size(size) + size
    total += compact_size(script_len) + script_len
    control = 1 + 32 * depth
    total += compact_size(control) + control
    return total


def vbytes(wit: int) -> float:
    return BASE_VBYTES + wit / 4


def check(name: str, items: list[tuple[str, int]], wit: int) -> None:
    print(f"  {name}: witness {wit} B, {vbytes(wit):.1f} vB")
    for label, size in items:
        mark = "OK" if size <= ELEMENT_CAP else "ПРЕВЫШАЕТ 6000"
        print(f"     элемент {label:16s} {size:5d} B  {mark}")


def main() -> None:
    print("Источники:")
    for key, text in SOURCES.items():
        print(f"  {key}: {text}")
    print()

    # --- конструкция A: один лист, три проверки, всё раскрыто ---------------
    # скрипт: <pk> VERIFY ×3 + порог 2-из-3
    script_a = push(SHRINCS_PK) + 1 + push(NAEST_PK) + 1 + push(MLDSA_PK) + 1 + 4
    for label, shrincs_sig in (("A, stateful SHRINCS", SHRINCS_SF), ("A, stateless SHRINCS", SHRINCS_SL)):
        stack = [shrincs_sig, NAEST_SIG, MLDSA_SIG]
        wit = witness_bytes(stack, script_a, depth=0)
        print(f"Конструкция A ({label}); скрипт {script_a} B, control 1 B")
        check("спенд", [("SHRINCS", shrincs_sig), ("NAEST", NAEST_SIG), ("ML-DSA-44", MLDSA_SIG)], wit)
        print(f"     вес {wit} WU (предел {STANDARD_WU})")
        print()

    # --- конструкция B: три листа по паре, контрольный блок глубины 2 ------
    leaves = {
        "SHRINCS+NAEST": (SHRINCS_PK, NAEST_PK, 1 + 1 + 4),
        "SHRINCS+ML-DSA": (SHRINCS_PK, MLDSA_PK, 1 + 1 + 4),
        "NAEST+ML-DSA": (NAEST_PK, MLDSA_PK, 1 + 1 + 4),
    }
    for label, shrincs_sig in (("stateful", SHRINCS_SF), ("stateless", SHRINCS_SL)):
        print(f"Конструкция B ({label} SHRINCS), дерево из трёх листьев, глубина 2")
        for name, (pk_a, pk_b, ops) in leaves.items():
            script = push(pk_a) + 1 + push(pk_b) + 1 + ops
            sig_a = shrincs_sig if "SHRINCS" in name else NAEST_SIG
            sig_b = MLDSA_SIG if "ML-DSA" in name else NAEST_SIG
            if name == "SHRINCS+NAEST":
                sig_a, sig_b = shrincs_sig, NAEST_SIG
            wit = witness_bytes([sig_a, sig_b], script, depth=2)
            print(f"  {name}: скрипт {script} B")
            check("спенд", [(name.split('+')[0], sig_a), (name.split('+')[1], sig_b)], wit)
        print()

    print("Проверка пределов:")
    print(f"  SHRINCS stateless {SHRINCS_SL} B <= {ELEMENT_CAP}: {SHRINCS_SL <= ELEMENT_CAP}")
    print(f"  NAEST {NAEST_SIG} B <= {ELEMENT_CAP}: {NAEST_SIG <= ELEMENT_CAP}")
    print(f"  ML-DSA-44 {MLDSA_SIG} B <= {ELEMENT_CAP}: {MLDSA_SIG <= ELEMENT_CAP}")


if __name__ == "__main__":
    main()
