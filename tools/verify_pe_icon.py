# -*- coding: utf-8 -*-
"""
核验 Windows 产物里由 build.rs + windres 嵌入的资源：
  1) RT_GROUP_ICON(14) / RT_ICON(3) 与 assets/logo.ico 是否**逐帧 sha256 一致**
  2) RT_VERSION(16) 的 8 个字段 + 语言/码页是否已按 UTF-8 正确写入（无乱码）

为何用 pefile 而非 Add-Type：本机安全策略会拦死 Add-Type，pefile 是纯 Python 解析。

用法:
    python tools/verify_pe_icon.py [EXE] [ICO]
默认:
    EXE = dist/netbox-windows-x64.exe
    ICO = assets/logo.ico
"""
import hashlib
import os
import re
import struct
import sys

# 控制台默认 GBK，遇到非 GBK 字符会 UnicodeEncodeError 中断 —— 强制 UTF-8。
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass

try:
    import pefile
except ImportError:
    sys.exit("需要 pefile：pip install pefile -i https://pypi.tuna.tsinghua.edu.cn/simple")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_EXE = os.path.join(ROOT, "dist", "netbox-windows-x64.exe")
DEFAULT_ICO = os.path.join(ROOT, "assets", "logo.ico")

RT_ICON = 3
RT_GROUP_ICON = 14
RT_VERSION = 16


# ── ICO 解析 ───────────────────────────────────────────────────────────
def read_ico(path):
    """返回 [(w, h, bitcount, bytes), ...]，按文件内顺序。"""
    with open(path, "rb") as f:
        raw = f.read()
    reserved, ico_type, count = struct.unpack("<HHH", raw[:6])
    assert reserved == 0 and ico_type == 1, "不是合法 ICO"
    frames = []
    off = 6
    for _ in range(count):
        w, h, cc, rsv, planes, bc, size, img_off = struct.unpack("<BBBBHHII", raw[off:off + 16])
        off += 16
        frames.append(((w or 256), (h or 256), bc, raw[img_off:img_off + size]))
    return frames


# ── PE 资源遍历 ────────────────────────────────────────────────────────
def leaf_bytes(pe, data_entry):
    """pefile 各版本对叶子节点的包装不一致：可能带 .struct，也可能本身就是 Structure。"""
    st = getattr(data_entry, "struct", data_entry)
    return pe.get_data(st.OffsetToData, st.Size)


def walk_resources(pe):
    """返回 {type_id: {name_id: {"lang": bytes}}}"""
    out = {}
    res = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if res is None:
        return out
    for t in res.entries:
        type_id = t.id
        if type_id is None:  # 具名类型，非本轮关注
            continue
        bucket = out.setdefault(type_id, {})
        for n in t.directory.entries:
            name_id = n.id if n.id is not None else n.name
            langs = {}
            for l in n.directory.entries:
                langs[l.id] = leaf_bytes(pe, l.data)
            bucket[name_id] = langs
    return out


def parse_group_icon(blob):
    """解析 GRPICONDIR，返回 [(w, h, bitcount, bytesInRes, icon_id)]"""
    reserved, gtype, count = struct.unpack("<HHH", blob[:6])
    rows = []
    off = 6
    for _ in range(count):
        w, h, cc, rsv, planes, bc, size, nid = struct.unpack("<BBBBHHIH", blob[off:off + 14])
        off += 14
        rows.append(((w or 256), (h or 256), bc, size, nid))
    return rows


def parse_version(blob):
    """VS_VERSIONINFO 务实解析：不做完整结构体解码，只抽可读 UTF-16 字符串。

    版本资源是自描述的可变长记录，逐字段跟随 wLength 解析很脆；而我们真正要回答的
    只有两个问题 —— (a) 8 个字段值是否写对，(b) 中文是否乱码。直接扫字符串最稳。
    """
    vals = {}
    try:
        vals["wLength"] = struct.unpack("<H", blob[0:2])[0]
        vals["wValueLength"] = struct.unpack("<H", blob[2:4])[0]
        vals["wType"] = struct.unpack("<H", blob[4:6])[0]
    except Exception as exc:  # noqa: BLE001
        vals["解析异常"] = str(exc)

    strs = extract_strings(blob)
    # 语言/码页块名形如 080404b0（8 位十六进制）
    blocks = sorted({s for s in strs if re.fullmatch(r"[0-9a-fA-F]{8}", s)})
    return vals, blocks, strs


def extract_strings(blob):
    """粗提取所有可读 UTF-16 字符串，用于确认中文未乱码。"""
    out = []
    cur = []
    for j in range(0, len(blob) - 1, 2):
        ch = blob[j:j + 2].decode("utf-16-le", "replace")
        if ch and (ch.isprintable() and ch != "\ufffd"):
            cur.append(ch)
        else:
            if len(cur) >= 3:
                out.append("".join(cur))
            cur = []
    if len(cur) >= 3:
        out.append("".join(cur))
    return out


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_EXE
    ico = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_ICO
    print(f"EXE = {exe}")
    print(f"ICO = {ico}")
    if not os.path.exists(exe):
        sys.exit("EXE 不存在")
    if not os.path.exists(ico):
        sys.exit("ICO 不存在")

    ico_frames = read_ico(ico)
    print(f"\nICO 帧数 = {len(ico_frames)}")
    for w, h, bc, data in ico_frames:
        print(f"  {w}x{h} {bc}bpp  {len(data):>7} B  sha256={hashlib.sha256(data).hexdigest()[:16]}")

    pe = pefile.PE(exe, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    res = walk_resources(pe)

    # ── 图标 ──
    print("\n── RT_GROUP_ICON / RT_ICON ──")
    groups = res.get(RT_GROUP_ICON, {})
    icons = res.get(RT_ICON, {})
    print(f"RT_GROUP_ICON 条目 = {len(groups)} ; RT_ICON 条目 = {len(icons)}")

    group_rows = []
    for name_id, langs in sorted(groups.items()):
        for _lang, blob in langs.items():
            group_rows.extend(parse_group_icon(blob))
    print(f"组内引用帧数 = {len(group_rows)}")

    # 把嵌入的 RT_ICON 数据按 (w,h,bpp,size) 建索引
    embedded = {}
    for icon_id, langs in icons.items():
        for _lang, blob in langs.items():
            embedded[icon_id] = blob

    ok_all = True
    if len(group_rows) != len(ico_frames):
        ok_all = False
        print(f"[FAIL] 帧数不一致: 组内 {len(group_rows)} vs ICO {len(ico_frames)}")

    n = min(len(group_rows), len(ico_frames))
    for g in group_rows:
        w, h, bc, size, nid = g
        blob = embedded.get(nid)
        if blob is None:
            ok_all = False
            print(f"[FAIL] RT_ICON id={nid} ({w}x{h}) 缺失")
            continue
        print(f"  id={nid:<4} {w}x{h} {bc}bpp  decl={size:>7}  real={len(blob):>7}  sha256={hashlib.sha256(blob).hexdigest()[:16]}")

    for k in range(n):
        gi = group_rows[k]
        w, h, bc, _size, nid = gi
        blob = embedded.get(nid)
        fw, fh, fbc, fdata = ico_frames[k]
        if blob is None:
            continue
        same = hashlib.sha256(blob).hexdigest() == hashlib.sha256(fdata).hexdigest()
        tag = "MATCH" if same else "DIFF"
        if not same:
            ok_all = False
        print(f"  帧{k}: 嵌入 {w}x{h}/{bc}bpp  vs  ICO {fw}x{fh}/{fbc}bpp  -> {tag}")

    print("\n图标结论: " + ("PASS —— 嵌入图标与 assets/logo.ico 逐帧一致" if ok_all else "FAIL"))

    # ── 版本信息 ──
    print("\n── RT_VERSION ──")
    vers = res.get(RT_VERSION, {})
    if not vers:
        print("[WARN] 未找到 RT_VERSION")
    else:
        for name_id, langs in sorted(vers.items()):
            for lang, blob in langs.items():
                vals, blocks, strs = parse_version(blob)
                print(f"  资源 id={name_id} lang={lang} size={len(blob)}")
                for k, v in vals.items():
                    print(f"    {k} = {v}")
                print(f"    语言/码页块 = {blocks}")
                print("    可读字符串:")
                for s in strs:
                    print(f"      {s}")

    print("\n完成。")


if __name__ == "__main__":
    main()
