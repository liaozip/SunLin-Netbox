# -*- coding: utf-8 -*-
"""
核验 ELF 产物的**动态链接契约**，重点是 glibc 版本需求上限。

# 为什么需要它

本项目的 Linux 产物必须是「动态链接 glibc」（gnu），不能用 musl 静态：

    musl 静态链接不提供动态加载器，`dlopen()` 是恒失败的桩；而 X11 / Wayland /
    OpenGL 在依赖栈里全靠运行时 dlopen 加载（x11-dl、wayland-sys、glutin），
    于是 winit 创建事件循环时必然报 `The wayland library could not be loaded`。

但换成动态链接后，**新的失败模式**出现了：glibc 是向后兼容、不向前兼容的。
在 glibc 2.39 的机器上构建，产物会向符号表写入 2.39 的版本需求，拿到
麒麟 V10（glibc 2.28）上跑就会直接报：

    ./netbox: /lib64/libc.so.6: version `GLIBC_2.34' not found

因此**必须在本地就能核验产物所需的最高 GLIBC 版本**，而不是等真机上炸了才知道。
这就是本脚本存在的理由 —— 它是「能不能在国产系统上跑起来」的唯一前置判据。

# 判据

  * PT_INTERP 存在且指向 ld-linux / ld.so   —— 必须是动态可执行
  * PT_DYNAMIC 存在                        —— 必须带动态符号表
  * 最高 GLIBC_x.y ≤ 脚本声明的 glibc 下限  —— 否则目标系统会报 version not found

# 实现说明

纯 Python 解析，不依赖 readelf / objdump：本机只有 MinGW 版 objdump，对
aarch64 / loongarch64 / riscv64 的 ELF 会直接报 "file format not recognized"。
架构无关的解析器一次编写即可校验全部国产架构。

用法:
    python tools/verify_elf_glibc.py [--max GLIBC版本] BIN [BIN ...]

    --max 2.17    断言最高 GLIBC 需求不超过 2.17（默认按每个文件自动报告）
"""
import argparse
import os
import struct
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3

# --- 动态段标签 ---
DT_STRTAB = 5
DT_SYMTAB = 6
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF

MACHINE = {
    0x03: "EM_386 (x86 32)",
    0x28: "EM_ARM (arm)",
    0x3E: "EM_X86_64 (x86_64)",
    0xB7: "EM_AARCH64 (aarch64)",
    0xF3: "EM_RISCV (riscv)",
    0x102: "EM_LOONGARCH (loongarch)",
    0x15: "EM_PPC64 (ppc64)",
    0x08: "EM_MIPS (mips)",
}


def _u(b, endian, fmt, off):
    return struct.unpack_from(endian + fmt, b, off)[0]


def parse(path):
    with open(path, "rb") as f:
        b = f.read()
    if len(b) < 64 or b[:4] != b"\x7fELF":
        raise ValueError("不是 ELF 文件")

    ei_class, ei_data = b[4], b[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError("ELF 标识异常")

    endian = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    e_machine = _u(b, endian, "H", 0x12)

    if is64:
        e_phoff, e_phentsize, e_phnum = _u(b, endian, "Q", 0x20), _u(b, endian, "H", 0x36), _u(b, endian, "H", 0x38)
    else:
        e_phoff, e_phentsize, e_phnum = _u(b, endian, "I", 0x1C), _u(b, endian, "H", 0x2A), _u(b, endian, "H", 0x2C)

    phdrs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(b):
            break
        p_type = _u(b, endian, "I", off)
        if is64:
            # p_offset / p_vaddr / p_filesz / p_memsz 均为 64 位
            p_offset = _u(b, endian, "Q", off + 0x08)
            p_vaddr = _u(b, endian, "Q", off + 0x10)
            p_filesz = _u(b, endian, "Q", off + 0x20)
            p_memsz = _u(b, endian, "Q", off + 0x28)
        else:
            p_offset = _u(b, endian, "I", off + 0x04)
            p_vaddr = _u(b, endian, "I", off + 0x08)
            p_filesz = _u(b, endian, "I", off + 0x10)
            p_memsz = _u(b, endian, "I", off + 0x14)
        phdrs.append((p_type, p_offset, p_vaddr, p_filesz, p_memsz))

    return {
        "bytes": b, "is64": is64, "endian": endian,
        "endian_name": "小端" if endian == "<" else "大端",
        "machine": MACHINE.get(e_machine, "未知(0x%x)" % e_machine),
        "phdrs": phdrs,
    }


def vaddr_to_off(phdrs, vaddr):
    """把虚拟地址映射到文件偏移（跨全部 PT_LOAD 段查找）。"""
    for p_type, p_offset, p_vaddr, p_filesz, p_memsz in phdrs:
        if p_type != PT_LOAD:
            continue
        # 用 memsz 判定，避免落在 .bss 里的地址被判为不可映射
        if p_vaddr <= vaddr < p_vaddr + max(p_filesz, p_memsz):
            return p_offset + (vaddr - p_vaddr)
    return None


def read_cstr(b, off):
    end = b.find(b"\x00", off)
    if off < 0 or off >= len(b):
        return ""
    return b[off:end if end >= 0 else len(b)].decode("utf-8", "replace")


def dynamic_entries(e):
    """返回 [(tag, val), ...]"""
    for p_type, p_offset, _vaddr, p_filesz, _memsz in e["phdrs"]:
        if p_type != PT_DYNAMIC:
            continue
        step = 16 if e["is64"] else 8
        fmt = "qQ" if e["is64"] else "iI"
        out = []
        off = p_offset
        limit = p_offset + p_filesz
        while off + step <= min(limit, len(e["bytes"])):
            tag = _u(e["bytes"], e["endian"], fmt[0], off)
            val = _u(e["bytes"], e["endian"], fmt[1], off + (8 if e["is64"] else 4))
            if tag == 0:
                break
            out.append((tag, val))
            off += step
        return out
    return []


def glibc_requirements(e):
    """解析 .gnu.version_r，返回该产物要求的全部 GLIBC_x.y（去重排序后的原始字符串）。"""
    dyn = dynamic_entries(e)
    if not dyn:
        return None  # 无动态段

    d = dict(dyn)
    strtab_v = d.get(DT_STRTAB)
    verneed_v = d.get(DT_VERNEED)
    verneed_n = d.get(DT_VERNEEDNUM, 0)
    if strtab_v is None:
        return []

    strtab_off = vaddr_to_off(e["phdrs"], strtab_v)
    if strtab_off is None:
        return []
    if not verneed_v or not verneed_n:
        return []

    verneed_off = vaddr_to_off(e["phdrs"], verneed_v)
    if verneed_off is None:
        return []

    b, endian = e["bytes"], e["endian"]
    names = []
    off = verneed_off
    for _ in range(verneed_n):
        if off + 16 > len(b):
            break
        vn_cnt = _u(b, endian, "H", off + 2)
        vn_aux = _u(b, endian, "I", off + 8)
        vn_next = _u(b, endian, "I", off + 12)

        aux = off + vn_aux
        for _j in range(vn_cnt):
            if aux + 16 > len(b):
                break
            vna_name = _u(b, endian, "I", aux + 8)
            vna_next = _u(b, endian, "I", aux + 12)
            nm = read_cstr(b, strtab_off + vna_name)
            if nm:
                names.append(nm)
            if vna_next == 0:
                break
            aux += vna_next

        if vn_next == 0:
            break
        off += vn_next

    return names


def version_key(name):
    """'GLIBC_2.17' -> (2, 17)；非 GLIBC_ 前缀返回 None。"""
    if not name.startswith("GLIBC_"):
        return None
    parts = name[len("GLIBC_"):].split(".")
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def main():
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--max", dest="max_ver", default=None,
                    help="断言最高 GLIBC 需求不超过该版本，例如 2.17")
    ap.add_argument("bins", nargs="*")
    args = ap.parse_args()

    if not args.bins:
        print(__doc__)
        return 2

    limit = None
    if args.max_ver:
        parts = args.max_ver.split(".")
        try:
            limit = tuple(int(p) for p in parts)
            while len(limit) < 2:
                limit = limit + (0,)
        except ValueError:
            print("--max 参数非法：%s" % args.max_ver)
            return 2

    rc = 0
    for path in args.bins:
        print("==== %s ====" % path)
        if not os.path.exists(path):
            print("  [FAIL] 文件不存在")
            rc = 1
            continue
        try:
            e = parse(path)
        except Exception as exc:  # noqa: BLE001
            print("  [FAIL] %s" % exc)
            rc = 1
            continue

        types = [p[0] for p in e["phdrs"]]
        has_interp, has_dynamic = PT_INTERP in types, PT_DYNAMIC in types
        interp = None
        for p_type, p_offset, _v, p_filesz, _m in e["phdrs"]:
            if p_type == PT_INTERP and p_filesz:
                interp = read_cstr(e["bytes"], p_offset)
                break

        print("  机器架构    : %s · %s" % (e["machine"], "64 位" if e["is64"] else "32 位"))
        print("  体积        : %s B" % format(len(e["bytes"]), ","))
        print("  动态加载器  : %s" % (interp if interp else "**不存在**"))

        if not has_interp:
            print("  [FAIL] 无 PT_INTERP —— 这不是动态可执行文件；")
            print("         若为 musl 静态产物，在 Linux 上必然因无 dlopen 而无法启动 GUI。")
            rc = 1
            print()
            continue
        if not has_dynamic:
            print("  [FAIL] 无 PT_DYNAMIC —— 动态可执行文件异常")
            rc = 1
            print()
            continue

        names = glibc_requirements(e)
        if names is None:
            print("  [FAIL] 无法读取动态段")
            rc = 1
            print()
            continue

        glibc = sorted({n for n in names if version_key(n)}, key=lambda s: version_key(s))
        other = sorted({n for n in names if n and not version_key(n)})

        if glibc:
            need = version_key(glibc[-1])
            label = ".".join(str(x) for x in need)
            print("  GLIBC 需求  : %d 项，最高 **%s**" % (len(glibc), label))
            print("                全部：%s" % ", ".join(glibc))
            if limit is not None:
                if need <= limit:
                    print("  结论        : **合格** —— 最高需求 %s ≤ 下限 %s" % (label, args.max_ver))
                else:
                    print("  结论        : **[FAIL] 超限** —— 需 %s > 下限 %s，"
                          "在国产系统上会报 `version `GLIBC_%s' not found`" % (label, args.max_ver, label))
                    rc = 1
        else:
            print("  GLIBC 需求  : 未检出（可能静态链接 libc）")

        if other:
            print("  其它版本需求: %s" % ", ".join(other))
        print()

    print("全部通过" if rc == 0 else "存在不合格产物")
    return rc


if __name__ == "__main__":
    sys.exit(main())
