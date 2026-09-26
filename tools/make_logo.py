#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把源图标降采样为裸 RGBA 字节块，供 `include_bytes!` 直接嵌入。

为什么不用运行期解码 PNG：
  1. 零第三方解码依赖（本项目除 egui/eframe 外不引入任何 crate）；
  2. 没有「图片损坏 / 解码失败」这一运行期故障面；
  3. 启动时不需要任何解析开销。

产物（默认写入 assets/）：
  logo.rgba    size x size x 4 字节，逐行排列，**非预乘** RGBA（egui 侧再预乘）
  logo.png     同尺寸 PNG，仅供人工查看与仓库留档
  logo.ico     多尺寸 Windows 图标，供 build.rs 嵌入为 exe 图标资源

用法：
  python tools/make_logo.py [源图片] [尺寸]
"""

import sys
from pathlib import Path

try:
    from PIL import Image
except ImportError:  # pragma: no cover
    sys.exit("需要 Pillow：pip install Pillow -i https://pypi.tuna.tsinghua.edu.cn/simple")

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = Path(r"D:\liaozip\Pictures\SL-LOGO-ICO.png")
DEFAULT_SIZE = 128

# exe 图标需覆盖 Windows 各处取用的尺寸：
#   16  资源管理器小图标 / 任务栏小视图
#   24  部分列表视图
#   32  Alt+Tab、桌面快捷方式
#   48  中图标视图
#   64  大图标视图
#   128 特大图标
#   256 超大图标 / 缩略图（Vista 起 PNG 压缩存储）
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)


def to_square(img):
    """把非正方图居中补透明边成正方形。

    源 LOGO 若为长宽不等的图，直接 `resize((n, n))` 会**拉伸变形**；
    这里先补边再缩放，保证等比。源图本就是正方形时，此函数为恒等变换。
    """
    w, h = img.size
    if w == h:
        return img
    side = max(w, h)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(img, ((side - w) // 2, (side - h) // 2))
    return canvas


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_SRC
    size = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_SIZE

    if not src.is_file():
        return print(f"源图片不存在：{src}") or 1

    img = Image.open(src).convert("RGBA")
    orig = img.size
    img = to_square(img)
    # LANCZOS：LOGO 属于「缩小时要保边」的场景，双线性会糊掉细笔画。
    img = img.resize((size, size), Image.LANCZOS)

    out_dir = ROOT / "assets"
    out_dir.mkdir(parents=True, exist_ok=True)

    raw = out_dir / "logo.rgba"
    raw.write_bytes(img.tobytes())
    img.save(out_dir / "logo.png", "PNG", optimize=True)

    # ICO：以最大尺寸为基准，由 Pillow 逐级 LANCZOS 缩略，一张文件装全部尺寸。
    ico = out_dir / "logo.ico"
    to_square(Image.open(src).convert("RGBA")).resize(
        (max(ICO_SIZES), max(ICO_SIZES)), Image.LANCZOS
    ).save(ico, format="ICO", sizes=[(s, s) for s in ICO_SIZES])

    expect = size * size * 4
    got = raw.stat().st_size
    assert got == expect, f"裸数据长度异常：期望 {expect}，实际 {got}"

    print(f"源图 {orig[0]}x{orig[1]} -> {size}x{size}")
    print(f"  {raw.relative_to(ROOT)}  {got} 字节")
    print(f"  {(out_dir / 'logo.png').relative_to(ROOT)}  {(out_dir / 'logo.png').stat().st_size} 字节")
    print(f"  {ico.relative_to(ROOT)}  {ico.stat().st_size} 字节  尺寸 {list(ICO_SIZES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
