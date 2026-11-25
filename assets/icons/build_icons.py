#!/usr/bin/env python3
"""SmartVPN 图标构建脚本：从人工抠好的 source-cut.png 生成 PNG / ICO / iconset 全套资源。

用法（在仓库根目录）：
    python assets/icons/build_icons.py            # 生成全部资源
    python assets/icons/build_icons.py --verify   # 只做像素 / ICO 校验，不写文件
    python assets/icons/build_icons.py --no-denoise   # 保留源图颗粒（PNG 体积翻倍）

输入：
    assets/icons/source-cut.png  人工抠图（677x684 RGBA）——轮廓的唯一权威来源
    assets/icons/source.png      原始图（845x849），仅作来源参考，不参与生成

为什么要后处理（见 docs/ICONS.md）：
  1. 手抠的 alpha 把方块内部的白色路径 / 地球 / 箭杆一起抠掉了（它们和背景一样是
     低饱和色），这些位置 alpha=0 但 RGB 仍是原像素 —— 必须补回不透明。
  2. 手抠外轮廓基本是硬边（只有约 3.9k 个半透明像素），1024px 下能看到阶梯锯齿 ——
     用「对方块轮廓拟合圆角矩形 + 4x 超采样覆盖率」重建 alpha，得到干净的反锯齿边；
     再用凸包做安全网，保证解析轮廓不会比手抠轮廓外扩超过 2px。
  3. 反锯齿带的颜色取「内侧最近不透明像素」（边缘延伸）。手抠的半透明像素本身已经
     是方块色而不是方块色与背景灰的混合，再做颜色脱混会过冲出一圈亮边（实测色差
     19.9 -> 76.8），所以不脱混。
  4. 源图有细颗粒，1024 PNG 会涨到 ~965KB；默认做一次极轻降噪（NL-means h=3 +
     bilateral 9/16/7），肉眼无差但体积降到 ~330KB。--no-denoise 可关闭。
"""

from __future__ import annotations

import os
import struct
import sys

import cv2
import numpy as np
from PIL import Image
from scipy import ndimage

HERE = os.path.dirname(os.path.abspath(__file__))
CUT = os.path.join(HERE, "source-cut.png")

PNG_SIZES = [1024, 512, 256, 128, 64, 48, 32, 16]
ICO_BMP_SIZES = [16, 24, 32, 48]          # BMP 帧：兼容性最好
ICO_PNG_SIZES = [64, 128, 256]            # PNG 帧：Vista+ 支持，省 ~230KB
TRAY_SIZES = [16, 20, 24, 32, 40, 48]     # 托盘全部用 BMP 帧
ICONSET = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]
SUPERSAMPLE = 4        # 解析 alpha 的超采样倍数
DENOISE_H = 3.0        # NL-means 强度（0 = 关闭）


def _disk(r: int) -> np.ndarray:
    y, x = np.mgrid[-r : r + 1, -r : r + 1]
    return (x * x + y * y) <= r * r


def fit_rounded_rect(alpha: np.ndarray) -> dict:
    """从手抠 alpha 的外轮廓拟合圆角矩形（x0,y0,x1,y1,radius）。

    白色箭杆 / 地球等笔画会在轮廓上造成空洞（例如左边缘那 30 行 xmin 突然跳到
    240），所以实测轮廓先做长度 61 的中值滤波，再用中值绝对误差拟合，
    空洞行不影响结果。
    """
    h, w = alpha.shape
    op = alpha > 0.5
    xmin = np.argmax(op, axis=1)
    xmax = w - 1 - np.argmax(op[:, ::-1], axis=1)
    ymin = np.argmax(op, axis=0)
    ymax = h - 1 - np.argmax(op[::-1, :], axis=0)
    med = lambda v: ndimage.median_filter(v, size=61, mode="nearest")
    xmin_f, xmax_f, ymin_f, ymax_f = med(xmin), med(xmax), med(ymin), med(ymax)

    # 先按行定左右边，再按列定上下边；带中心取图像中心 / 已测边中点，
    # 避免被角落或孤立杂点带偏
    band_y = slice(max(0, h // 2 - 100), min(h, h // 2 + 100))
    x0, x1 = int(np.median(xmin_f[band_y])), int(np.median(xmax_f[band_y]))
    xmid = (x0 + x1) // 2
    band_x = slice(max(0, xmid - 100), min(w, xmid + 100))
    y0, y1 = int(np.median(ymin_f[band_x])), int(np.median(ymax_f[band_x]))

    yy, xx = np.arange(h), np.arange(w)

    def pred_rows(r):
        """圆角矩形每行的左右边界（矩形外为 NaN）。"""
        d_top = np.sqrt(np.maximum(r * r - np.square(np.clip(yy, y0, y0 + r) - (y0 + r)), 0.0))
        d_bot = np.sqrt(np.maximum(r * r - np.square(np.clip(yy, y1 - r, y1) - (y1 - r)), 0.0))
        lo = np.where((yy >= y0) & (yy <= y0 + r), x0 + r - d_top,
                      np.where((yy > y0 + r) & (yy < y1 - r), x0,
                               np.where((yy >= y1 - r) & (yy <= y1), x0 + r - d_bot, np.nan)))
        hi = np.where((yy >= y0) & (yy <= y0 + r), x1 - r + d_top,
                      np.where((yy > y0 + r) & (yy < y1 - r), x1,
                               np.where((yy >= y1 - r) & (yy <= y1), x1 - r + d_bot, np.nan)))
        return lo, hi

    def pred_cols(r):
        d_l = np.sqrt(np.maximum(r * r - np.square(np.clip(xx, x0, x0 + r) - (x0 + r)), 0.0))
        d_r = np.sqrt(np.maximum(r * r - np.square(np.clip(xx, x1 - r, x1) - (x1 - r)), 0.0))
        top = np.where((xx >= x0) & (xx <= x0 + r), y0 + r - d_l,
                       np.where((xx > x0 + r) & (xx < x1 - r), y0,
                                np.where((xx >= x1 - r) & (xx <= x1), y0 + r - d_r, np.nan)))
        bot = np.where((xx >= x0) & (xx <= x0 + r), y1 - r + d_l,
                       np.where((xx > x0 + r) & (xx < x1 - r), y1,
                                np.where((xx >= x1 - r) & (xx <= x1), y1 - r + d_r, np.nan)))
        return top, bot

    best = None
    for r in np.arange(80.0, 220.0, 0.5):
        lo, hi = pred_rows(r)
        m = np.isfinite(lo)
        err_x = np.median(np.abs(lo[m] - xmin_f[m])) + np.median(np.abs(hi[m] - xmax_f[m]))
        top, bot = pred_cols(r)
        m2 = np.isfinite(top)
        err_y = np.median(np.abs(top[m2] - ymin_f[m2])) + np.median(np.abs(bot[m2] - ymax_f[m2]))
        err = float(err_x + err_y)
        if best is None or err < best[0]:
            best = (err, float(r))
    err, r = best
    return {"x0": x0, "y0": y0, "x1": x1, "y1": y1, "radius": r,
            "fit_err_px": err, "w": x1 - x0 + 1, "h": y1 - y0 + 1, "op": op}


def coverage_alpha(shape: tuple[int, int], rect: dict) -> np.ndarray:
    """圆角矩形的 4x 超采样覆盖率 -> 反锯齿 alpha（0..1）。"""
    h, w = shape
    r = rect["radius"]
    x0, y0, x1, y1 = rect["x0"], rect["y0"], rect["x1"], rect["y1"]
    s = SUPERSAMPLE
    acc = np.zeros((h, w), np.float64)
    yy = np.arange(h)[:, None]
    xx = np.arange(w)[None, :]
    for dy in (np.arange(s) + 0.5) / s - 0.5:
        for dx in (np.arange(s) + 0.5) / s - 0.5:
            y2, x2 = yy + dy, xx + dx
            cx = np.clip(x2, x0 + r, x1 - r)
            cy = np.clip(y2, y0 + r, y1 - r)
            acc += ((x2 - cx) ** 2 + (y2 - cy) ** 2) <= r * r
    return acc / (s * s)


def boundary_deviation(alpha: np.ndarray, a_in: np.ndarray) -> dict:
    """解析轮廓 vs 手抠轮廓的外边界偏差（只量干净行 / 列，跳过笔画空洞）。"""
    h, w = alpha.shape
    op = a_in > 0.5
    xmin = np.argmax(op, axis=1)
    xmax = w - 1 - np.argmax(op[:, ::-1], axis=1)
    ymin = np.argmax(op, axis=0)
    ymax = h - 1 - np.argmax(op[::-1, :], axis=0)
    med = lambda v: ndimage.median_filter(v, size=61, mode="nearest")

    def cross(a):
        idx = np.where(a > 0.5)[0]
        return (idx[0], idx[-1]) if len(idx) else (-1, -1)

    lo = np.array([cross(alpha[y])[0] for y in range(h)])
    hi = np.array([cross(alpha[y])[1] for y in range(h)])
    tp = np.array([cross(alpha[:, x])[0] for x in range(w)])
    bt = np.array([cross(alpha[:, x])[1] for x in range(w)])
    ok = (np.abs(xmin - med(xmin)) < 5) & (lo >= 0)
    okc = (np.abs(ymin - med(ymin)) < 5) & (tp >= 0)
    d = np.r_[np.abs(lo[ok] - xmin[ok]), np.abs(hi[ok] - xmax[ok]),
              np.abs(tp[okc] - ymin[okc]), np.abs(bt[okc] - ymax[okc])]
    return {"dev_max_px": float(d.max()), "dev_p99_px": float(np.percentile(d, 99)),
            "dev_mean_px": float(d.mean()), "dev_samples": int(d.size)}


def cutout(path: str, denoise: float = DENOISE_H) -> tuple[np.ndarray, dict]:
    """返回 (RGBA float 0..255, 元信息)。"""
    rgba = np.asarray(Image.open(path).convert("RGBA"))
    rgb_raw = rgba[..., :3].astype(np.float64)
    a_in = rgba[..., 3].astype(np.float64) / 255.0
    h, w = a_in.shape

    rect = fit_rounded_rect(a_in)
    alpha = coverage_alpha((h, w), rect)

    # 安全网：方块是凸的，用手抠轮廓的凸包限制解析轮廓，绝不外扩超过 2px；
    # 凸包内部（被抠掉的白色笔画）保持不透明
    pts = cv2.findNonZero(rect["op"].astype(np.uint8))
    hull = np.zeros((h, w), np.uint8)
    cv2.fillConvexPoly(hull, cv2.convexHull(pts), 1)
    allowed = ndimage.binary_dilation(hull.astype(bool), _disk(2))
    alpha = np.where(allowed, alpha, 0.0)

    if denoise > 0:
        # 极轻降噪：NL-means 去颗粒 + 轻微双边平滑（透明区无所谓，只影响内部）
        rgb_raw = cv2.fastNlMeansDenoisingColored(np.rint(rgb_raw).astype(np.uint8), None,
                                                  denoise, denoise, 7, 21).astype(np.float64)
        rgb_raw = cv2.bilateralFilter(np.rint(rgb_raw).astype(np.uint8), 9, 16, 7).astype(np.float64)

    # 反锯齿带的颜色：直接取内侧最近不透明像素（边缘延伸）。
    # 手抠的半透明像素本身已经是「方块色」而不是「方块色 x 背景灰」，
    # 再做颜色脱混反而会过冲（实测色差 19.9 -> 76.8），所以不脱混。
    nearest = ndimage.distance_transform_edt(alpha <= 0.99, return_distances=False, return_indices=True)
    fg = rgb_raw[nearest[0], nearest[1]]
    fg = np.where(alpha[..., None] > 0.02, fg, 0.0)

    info = {k: v for k, v in rect.items() if k != "op"}
    info.update(boundary_deviation(alpha, a_in))
    info.update({"src": (w, h), "band_px": int(((alpha > 0) & (alpha < 1)).sum()),
                 "restored_px": int(((alpha > 0.98) & (a_in < 0.02)).sum())})
    return np.dstack([fg, alpha * 255.0]), info


def resize_rgba(arr: np.ndarray, size: int) -> np.ndarray:
    """等比缩放（按长边适配）到 size x size 方形画布并居中；预乘 alpha，不拉伸。

    放大用 BILINEAR（源只有 677px，LANCZOS 放大只会加振铃和体积），
    缩小用 LANCZOS。
    """
    h, w = arr.shape[:2]
    scale = size / max(h, w)
    nw, nh = max(1, int(round(w * scale))), max(1, int(round(h * scale)))
    resample = Image.BILINEAR if scale > 1.0 else Image.LANCZOS
    a = arr[..., 3:4] / 255.0
    prem = np.dstack([arr[..., :3] * a, arr[..., 3:4]])
    im = Image.fromarray(np.rint(np.clip(prem, 0, 255)).astype(np.uint8), "RGBA")
    im = im.resize((nw, nh), resample)
    o = np.asarray(im).astype(np.float64)
    oa = np.clip(o[..., 3:4], 0.0, 255.0) / 255.0
    # LANCZOS 会在圆角外留下 1-3/255 的振铃残值，清掉以保证「圆角外 alpha=0」
    oa = np.where(oa < 0.02, 0.0, oa)
    rgb = np.where(oa > 1e-3, o[..., :3] / np.maximum(oa, 1e-3), 0.0)
    small = np.dstack([np.clip(rgb, 0.0, 255.0), oa * 255.0])
    canvas = np.zeros((size, size, 4), np.float64)
    ox, oy = (size - nw) // 2, (size - nh) // 2
    canvas[oy : oy + nh, ox : ox + nw] = small
    return canvas


def png_bytes(arr: np.ndarray) -> bytes:
    import io
    im = Image.fromarray(np.rint(np.clip(arr, 0, 255)).astype(np.uint8), "RGBA")
    buf = io.BytesIO()
    im.save(buf, "PNG", optimize=True, compress_level=9)
    return buf.getvalue()


def save_png(arr: np.ndarray, path: str) -> int:
    data = png_bytes(arr)
    with open(path, "wb") as f:
        f.write(data)
    return len(data)


def ico_entry_bmp(arr: np.ndarray) -> bytes:
    """32 位 BGRA BMP 帧（AND 掩码全 0，透明度走 alpha 通道）。"""
    h, w = arr.shape[:2]
    bgra = np.rint(np.clip(arr, 0, 255)).astype(np.uint8)[..., [2, 1, 0, 3]][::-1]
    px = bgra.tobytes()
    andmask = b"\x00" * ((((w + 31) // 32) * 4) * h)
    bih = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, len(px), 0, 0, 0, 0)
    return bih + px + andmask


def write_ico(path: str, frames: list[tuple[int, np.ndarray, str]]) -> int:
    """frames: (边长, RGBA, "bmp"|"png")。"""
    n = len(frames)
    body, entries = b"", b""
    offset = 6 + 16 * n
    for size, arr, kind in frames:
        data = png_bytes(arr) if kind == "png" else ico_entry_bmp(arr)
        b = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", b, b, 0, 0, 1, 32, len(data), offset)
        body += data
        offset += len(data)
    with open(path, "wb") as f:
        f.write(struct.pack("<HHH", 0, 1, n) + entries + body)
    return os.path.getsize(path)


def verify() -> None:
    print("== verify ==")
    a = np.asarray(Image.open(os.path.join(HERE, "smartvpn-256.png")).convert("RGBA"))
    alpha = a[..., 3]
    print("256px: alpha==0", int((alpha == 0).sum()), " alpha==255", int((alpha == 255).sum()),
          " partial", int(((alpha > 0) & (alpha < 255)).sum()))
    inner = alpha[32:224, 32:224]
    print("  inner alpha min", int(inner.min()), "mean", round(float(inner.mean()), 2))
    edge = (alpha > 0) & (alpha < 255)
    e = a[edge][:, :3]
    sat = e.max(1) - e.min(1)
    print("  edge px", int(edge.sum()),
          "edge sat p10/p50",
          (int(np.percentile(sat, 10)), int(np.percentile(sat, 50))) if sat.size else "n/a")

    # 逐帧检查：四个角像素必须完全透明，中心必须完全不透明
    bad = []
    frames = [(f"smartvpn-{s}.png", None) for s in PNG_SIZES]
    for ico in ("smartvpn.ico", "smartvpn-tray.ico"):
        ic = Image.open(os.path.join(HERE, ico))
        print(f"  {ico}: header {ic.size}, frames {sorted(s[0] for s in ic.info['sizes'])}")
        frames += [(ico, s) for s in sorted(x[0] for x in ic.info["sizes"])]
    for name, size in frames:
        im = Image.open(os.path.join(HERE, name))
        if size is not None:
            im.size = (size, size)
        al = np.asarray(im.convert("RGBA"))[..., 3]
        corners = (int(al[0, 0]), int(al[0, -1]), int(al[-1, 0]), int(al[-1, -1]))
        label = name if size is None else f"{name} {size}px"
        if max(corners) > 0 or int(al[al.shape[0] // 2, al.shape[1] // 2]) != 255:
            bad.append(f"{label} corners={corners} center={int(al[al.shape[0] // 2, al.shape[1] // 2])}")
    print(f"  逐帧角像素/中心检查：{len(frames)} 帧，不合格 {len(bad)} 帧"
          + ("" if not bad else " -> " + "; ".join(bad)))

    total = sum(os.path.getsize(os.path.join(r, f))
                for r, _d, fs in os.walk(HERE) for f in fs
                if f.endswith((".png", ".ico")) and f not in ("source.png", "source-cut.png"))
    print(f"  total resource bytes (excl. source.png / source-cut.png): {total/1024:.1f} KB")


def main() -> int:
    if "--verify" in sys.argv:
        verify()
        return 0
    if not os.path.exists(CUT):
        raise SystemExit(f"missing {CUT}")
    denoise = 0.0 if "--no-denoise" in sys.argv else DENOISE_H

    master, info = cutout(CUT, denoise)
    print(f"cut {info['src']}  拟合圆角矩形 x{info['x0']}..{info['x1']} y{info['y0']}..{info['y1']}"
          f" = {info['w']}x{info['h']} px  r={info['radius']:.1f}px  "
          f"轮廓偏差 max {info['dev_max_px']:.1f}px / p99 {info['dev_p99_px']:.1f}px / "
          f"均值 {info['dev_mean_px']:.2f}px（{info['dev_samples']} 条边界采样）")
    print(f"补回内部不透明像素 {info['restored_px']}  反锯齿带 {info['band_px']} px  降噪 {'off' if denoise == 0 else f'NL-means h={denoise}'}")

    sizes = sorted(set(PNG_SIZES + ICO_BMP_SIZES + ICO_PNG_SIZES + TRAY_SIZES))
    rendered = {s: resize_rgba(master, s) for s in sizes}

    total = 0
    for s in PNG_SIZES:
        sz = save_png(rendered[s], os.path.join(HERE, f"smartvpn-{s}.png"))
        total += sz
        print(f"  png {s:>4}px  {sz/1024:8.1f} KB")
    app = write_ico(os.path.join(HERE, "smartvpn.ico"),
                    [(s, rendered[s], "bmp") for s in ICO_BMP_SIZES] +
                    [(s, rendered[s], "png") for s in ICO_PNG_SIZES])
    tray = write_ico(os.path.join(HERE, "smartvpn-tray.ico"),
                     [(s, rendered[s], "bmp") for s in TRAY_SIZES])
    total += app + tray
    print(f"  ico  app  {app/1024:8.1f} KB  frames={ICO_BMP_SIZES}(bmp)+{ICO_PNG_SIZES}(png)")
    print(f"  ico  tray {tray/1024:8.1f} KB  frames={TRAY_SIZES}(bmp)")
    iconset = os.path.join(HERE, "smartvpn.iconset")
    os.makedirs(iconset, exist_ok=True)
    for name, s in ICONSET:
        total += save_png(rendered[s], os.path.join(iconset, name))
    print(f"  iconset {len(ICONSET)} files")
    print(f"total generated bytes (excl. source.png / source-cut.png): {total/1024:.1f} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
