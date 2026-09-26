#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 IEEE 官方 OUI 注册库编译成 Rust 静态表（src/scan/oui_data.rs）。

数据来源（IEEE 官方，权威且可复核）：
  MA-L  24 位  https://standards-oui.ieee.org/oui/oui.csv        （约 4.0 万条）
  MA-M  28 位  https://standards-oui.ieee.org/oui28/mam.csv      （约 6.6 千条）
  MA-S  36 位  https://standards-oui.ieee.org/oui36/oui36.csv    （约 7.2 千条）

存储布局（目的：把 5.2 MB 文本压到约 0.9 MB 二进制，且查找为纯二分）：
  OUI_*_KEYS  按 MAC 前缀升序排列的整数键 -> 可直接 binary_search
  OUI_*_NAME  与 KEYS 同序的厂商名索引（u16，指向厂商名池）
  VENDOR_OFF  K+1 个字节偏移
  VENDOR_BLOB 以 \\n 分隔的去重厂商名字节池（约 2 万个名字，去重率约 50%）

用法：
  python tools/gen_oui.py <oui.csv> <mam.csv> <oui36.csv> [输出路径]
"""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "src" / "scan" / "oui_data.rs"
PER_LINE = 16


def rust_str(s: str) -> str:
    """转成安全的 Rust 字符串字面量内容（保留可读的非 ASCII 原字符）。"""
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append(" ")  # 控制字符统一降级为空格，避免污染分隔语义
        else:
            out.append(ch)
    return "".join(out)


def load_csv(path: Path, bits: int, dup: set) -> list:
    """读一份注册库 -> [(key:int, name:str)]，`dup` 用于跨库查重。"""
    rows = []
    bad = 0
    with path.open("r", encoding="utf-8", newline="") as fh:
        for rec in csv.DictReader(fh):
            assign = (rec.get("Assignment") or "").strip().upper()
            name = " ".join((rec.get("Organization Name") or "").split())
            if not assign or not name:
                bad += 1
                continue
            try:
                v = int(assign, 16)
            except ValueError:
                bad += 1
                continue
            if len(assign) * 4 != bits:
                bad += 1
                continue
            # 左对齐到 48 位：与 MAC 拼出的 48 位整数可直接比较
            key = v << (48 - bits)
            if key in dup:
                bad += 1
                continue
            dup.add(key)
            rows.append((key, name))
    print(f"  {path.name}: {len(rows)} 条有效（跳过 {bad} 条）")
    return rows


def emit_array(fh, rust_type: str, name: str, values) -> None:
    fh.write(f"pub static {name}: [{rust_type}; {len(values)}] = [\n")
    for i in range(0, len(values), PER_LINE):
        chunk = ", ".join(str(v) for v in values[i : i + PER_LINE])
        fh.write(f"    {chunk},\n")
    fh.write("];\n\n")


def main() -> int:
    if len(sys.argv) < 4:
        return print(__doc__) or 2

    srcs = [(Path(sys.argv[1]), 24), (Path(sys.argv[2]), 28), (Path(sys.argv[3]), 36)]
    for p, _ in srcs:
        if not p.is_file():
            return print(f"缺少输入文件：{p}") or 1
    out = Path(sys.argv[4]) if len(sys.argv) > 4 else DEFAULT_OUT

    print("读取 IEEE 注册库：")
    dup: set = set()
    tables = {}
    for path, bits in srcs:
        rows = load_csv(path, bits, dup)
        rows.sort(key=lambda r: r[0])
        tables[bits] = rows

    total = sum(len(r) for r in tables.values())
    print(f"合计 {total} 条，跨库去重后无冲突")

    # ── 厂商名去重池：按首次出现顺序编号，保证输出稳定可复现 ──
    names: list = []
    index: dict = {}
    pools = {}
    for bits in (24, 28, 36):
        idx_list = []
        for _, nm in tables[bits]:
            i = index.get(nm)
            if i is None:
                i = len(names)
                index[nm] = i
                names.append(nm)
            idx_list.append(i)
        pools[bits] = idx_list

    print(f"厂商名去重：{total} -> {len(names)} 个唯一厂商名")

    offsets = [0]
    for nm in names:
        offsets.append(offsets[-1] + len(nm.encode("utf-8")) + 1)  # +1 = '\n'
    blob = "".join(f"{rust_str(n)}\n" for n in names)

    if len(names) > 0x10000:
        return print(f"厂商名数量 {len(names)} 超出 u16 上限，需改用 u32 索引") or 1

    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(
            "//! IEEE 官方 OUI 注册库静态表 —— **本文件由 tools/gen_oui.py 自动生成，请勿手工修改**。\n"
            "//!\n"
            "//! 数据来源（IEEE 标准协会公开发布，可自行复核）：\n"
            "//!   MA-L 24 位  https://standards-oui.ieee.org/oui/oui.csv\n"
            "//!   MA-M 28 位  https://standards-oui.ieee.org/oui28/mam.csv\n"
            "//!   MA-S 36 位  https://standards-oui.ieee.org/oui36/oui36.csv\n"
            "//!\n"
            "//! 键值 = IEEE 指派的**原始前缀整数**（MA-L 24 位 / MA-M 28 位 / MA-S 36 位），\n"
            "//! 查找键为 `MAC 拼出的 48 位整数 >> (48 - 位宽)`。MA-S 为 36 位，故其键用 u64 存放。\n"
            "//! `_NAME` 是与 `_KEYS` 同序的厂商名索引，指向 `VENDOR_BLOB` 中的去重名字池。\n\n"
        )
        # 键宽 = 注册表位宽：MA-S 36 位，u32 装不下，必须用 u64
        for bits, label, rust_ty in ((24, "L", "u32"), (28, "M", "u32"), (36, "S", "u64")):
            rows = tables[bits]
            fh.write(f"// ── MA-{label}（{bits} 位，{len(rows)} 条）──\n\n")
            keys = [r[0] >> (48 - bits) for r in rows]
            assert keys[-1] < (1 << bits), f"MA-{label} 键值超出 {bits} 位"
            emit_array(fh, rust_ty, f"OUI_{label}_KEYS", keys)
            emit_array(fh, "u16", f"OUI_{label}_NAME", pools[bits])

        fh.write(f"// ── 厂商名去重池（{len(names)} 个）──\n\n")
        emit_array(fh, "u32", "VENDOR_OFF", offsets)
        fh.write(f"pub static VENDOR_BLOB: &str = \"{blob}\";\n")

    print(f"已写出 {out.relative_to(ROOT)}  {out.stat().st_size} 字节")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
