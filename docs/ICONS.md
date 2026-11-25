# SmartVPN 图标资源

生成日期：2026-11-25。全部资源由 `assets/icons/build_icons.py` 从**人工抠图**生成，
没有任何重绘 / AI 再生成；构图、配色、发光效果完全来自源图。

## 一、文件清单

| 文件 | 尺寸 | 体积 | 用途 |
|---|---|---|---|
| `assets/icons/source.png` | 845x849 | 756.5 KiB | 原始来源参考（浅灰背景 + 外部投影 + 蓝色圆角方块），**不参与生成** |
| `assets/icons/source-cut.png` | 677x684 RGBA | 588.9 KiB | 人工抠图，生成的唯一输入（轮廓权威来源） |
| `assets/icons/build_icons.py` | — | 15.7 KiB | 生成 + 校验脚本 |
| `assets/icons/smartvpn-1024.png` | 1024x1024 | 328.1 KiB | 主图：商店 / README / 文档 / 高分屏 |
| `assets/icons/smartvpn-512.png` | 512x512 | 154.0 KiB | GitHub / 文档头像、Linux `.desktop` |
| `assets/icons/smartvpn-256.png` | 256x256 | 55.9 KiB | 大图标视图 |
| `assets/icons/smartvpn-128.png` | 128x128 | 20.5 KiB | 中图标视图 |
| `assets/icons/smartvpn-64.png` | 64x64 | 6.9 KiB | 安装向导 / 关于框 |
| `assets/icons/smartvpn-48.png` | 48x48 | 4.4 KiB | 大托盘（250% DPI） |
| `assets/icons/smartvpn-32.png` | 32x32 | 2.3 KiB | 窗口标题栏 / 150% DPI 托盘 |
| `assets/icons/smartvpn-16.png` | 16x16 | 0.8 KiB | 任务栏 / 100% DPI 托盘 |
| `assets/icons/smartvpn.ico` | 7 帧 | 100.5 KiB | **exe 资源图标**（文件 / 任务栏 / 属性框） |
| `assets/icons/smartvpn-tray.ico` | 6 帧 | 25.4 KiB | **托盘图标**（`Shell_NotifyIconW`） |
| `assets/icons/smartvpn.iconset/` | 10 个文件 | 780.7 KiB | macOS `iconutil -c icns` 输入 |

生成资源合计（不含两张输入图、不含脚本）：**1,514,975 B = 1479.5 KiB**。
其中 1024 PNG 占 328 KiB，iconset 因为要重复 1024/512/256 各一份，占 781 KiB。

## 二、ICO 帧结构

| 文件 | 帧 | 编码 |
|---|---|---|
| `smartvpn.ico` | 16 / 24 / 32 / 48 / 64 / 128 / 256 | 16-48 为 32bpp BMP 帧（兼容性最好）；64 / 128 / 256 为 PNG 压缩帧（Vista+ 支持，省约 230 KiB） |
| `smartvpn-tray.ico` | 16 / 20 / 24 / 32 / 40 / 48 | 全部 32bpp BMP 帧；运行时由 `include_bytes!` + `CreateIconFromResourceEx` 选中当前 DPI 帧 |

- 每帧都由同一张主图（677x684 抠图）按目标边长渲染，再写进 ICO；不是从别的帧二次缩放。
- BMP 帧带全 0 AND 掩码，透明度走 32bpp 的 alpha 通道。
- 16/20/24/32/40/48 覆盖 100% / 125% / 150% / 200% / 250% / 300% DPI 下的托盘尺寸。

## 三、macOS iconset 命名

`assets/icons/smartvpn.iconset/`：`icon_16x16.png`、`icon_16x16@2x.png`(32)、
`icon_32x32.png`(32)、`icon_32x32@2x.png`(64)、`icon_128x128.png`(128)、
`icon_128x128@2x.png`(256)、`icon_256x256.png`(256)、`icon_256x256@2x.png`(512)、
`icon_512x512.png`(512)、`icon_512x512@2x.png`(1024)。
以后 Mac 分支直接：`iconutil -c icns assets/icons/smartvpn.iconset -o SmartVPN.icns`。

## 四、重新生成

```
python assets/icons/build_icons.py            # 生成全部资源
python assets/icons/build_icons.py --verify   # 只校验，不写文件
python assets/icons/build_icons.py --no-denoise   # 保留源图颗粒（1024 PNG 约 965 KiB）
```

依赖（本次实测版本）：Python 3.11.4、Pillow 12.1.1、numpy 2.2.6、scipy 1.17.0、opencv-python 4.13.0。
脚本只读 `source-cut.png`，只写 `assets/icons/**`，不动代码、不动 git。

## 五、抠图与后处理（与手抠图的差异，必须知道）

输入 `source-cut.png` 是手工抠的，直接用它会有三个问题，脚本按下面的方式处理：

1. **内部笔画被抠掉了**：白色箭杆 / 发光节点 / 地球和背景一样是低饱和色，手抠时它们
   的 alpha 也是 0（RGB 仍是原像素）。脚本按拟合出的方块轮廓把这些位置补回不透明，
   共补回 **16,201 px**。
2. **外轮廓是硬边**：手抠只有约 3.9k 个半透明像素，1024px 下能看到阶梯锯齿。脚本对
   手抠轮廓拟合圆角矩形（`x=1..676`、`y=0..682`，即 **676x683 px**，圆角半径
   **146.5px**，约为边长的 21.6%），再用 4x 超采样覆盖率生成 alpha，得到干净的
   反锯齿边。为防止拟合跑偏，再用**手抠轮廓的凸包**做安全网：解析轮廓不会比手抠
   轮廓外扩超过 2px。
3. **反锯齿带的颜色**：取「内侧最近不透明像素」的颜色（边缘延伸）。实测手抠的半透明
   像素本身已经是方块色而不是「方块色 x 背景灰」，再做颜色脱混反而会过冲出一圈亮边
   （与内侧像素的色差均值 19.9 → 76.8），所以**不做脱混**。
4. **轻降噪**：源图有细颗粒，1024 PNG 会涨到约 965 KiB。默认对不透明区域做
   NL-means(h=3) + bilateral(9/16/7)，肉眼无差但 1024 降到 328 KiB。这是与源图像素
   唯一的差异，`--no-denoise` 可完全关闭。

缩放规则：按长边等比适配到方形画布并居中，**不拉伸**；放大用 BILINEAR（源只有 677px，
LANCZOS 放大只会加振铃和体积），缩小用 LANCZOS；缩放后把 <5/255 的 alpha 残值清零。

## 六、验证结果（本次实跑）

`python assets/icons/build_icons.py --verify` 输出：

```
== verify ==
256px: alpha==0 3318  alpha==255 60331  partial 1887
  inner alpha min 255 mean 255.0
  edge px 1887 edge sat p10/p50 (77, 178)
  smartvpn.ico: header (256, 256), frames [16, 24, 32, 48, 64, 128, 256]
  smartvpn-tray.ico: header (48, 48), frames [16, 20, 24, 32, 40, 48]
  逐帧角像素/中心检查：21 帧，不合格 0 帧
  total resource bytes (excl. source.png / source-cut.png): 1479.5 KB
```

生成时的一致性指标（同一次构建）：

```
cut (677, 684)  拟合圆角矩形 x1..676 y0..682 = 676x683 px  r=146.5px
轮廓偏差 max 7.0px / p99 2.0px / 均值 0.86px（2620 条边界采样）
补回内部不透明像素 16201  反锯齿带 2450 px  降噪 NL-means h=3.0
```

要点：

- 拟合轮廓 vs 手抠轮廓的外边界偏差：**max 7.0px / p99 2.0px / 均值 0.86px**（2620 条边界采样，
  跳过被笔画打断的行/列）。
- 反锯齿带 2450 px，带内颜色与内侧不透明像素**色差 0**（边缘延伸，无灰边/白边）。
- 8 张 PNG 与 13 个 ICO 帧的**四个角像素 alpha 全部为 0**（脚本逐帧检查，无一例外）。
- 内部（去掉边缘 1/6）alpha 最小值：1024/512/256/128/64/48/32 为 **255**，16px 为 **252**
  （16px 时反锯齿带已占画面很大比例，属正常）。
- 256px 像素统计：alpha==0 共 3318 px，alpha==255 共 60331 px，半透明 1887 px。

ICO：

- `smartvpn.ico` 帧 = 16/24/32/48/64/128/256；`smartvpn-tray.ico` 帧 = 16/20/24/32/40/48
  （用 Pillow 重新解析 ICO 头确认）。

肉眼检查（放大后查看）：

- 512px 全图：圆角平滑、渐变无带状、白色路径 / 发光节点 / 地球完整，无灰边白边。
- 256px 四角 10x 放大：alpha 过渡 1-2px，外侧无光晕；边缘内侧的浅色带是源图自带的
  斜面高光，不是抠图残留。
- 16 / 32 / 48 / 64 放大 8x：16px 能看出「蓝色圆角方块 + 一条亮线汇入右侧圆形」；
  32px 起「路径汇入地球」的主题可辨。

## 七、接入方式

### 已接入：托盘

`crates/sv-cli/src/tray.rs` 通过 `include_bytes!("../../../assets/icons/smartvpn-tray.ico")`
把 ICO 编进 exe，启动时按 `SM_CXSMICON/SM_CYSMICON` 选最小偏差帧，用
`CreateIconFromResourceEx` 创建 `HICON`，退出时 `DestroyIcon`。不需要
`rc.exe`/`windres`/Windows SDK；单测 `the_embedded_tray_icon_loads` 验证 HICON 非空。

### 未接入：exe 文件图标

exe 资源图标仍未被嵌入：本机没有 `rc.exe`/`windres`/`llvm-rc`，现在加
`embed-resource`/`winres` 的 build.rs 会让所有 `cargo build` 失败。等有 Windows
SDK 或资源编译器后再加：

- 加 `crates/sv-cli/build.rs`，把 `assets/icons/smartvpn.ico` 作为 `RT_GROUP_ICON`
  编进 `smartvpn.exe`。
- 当前 exe 在资源管理器/任务栏仍是默认图标；托盘已经使用自定义图标。

### macOS

`iconutil -c icns assets/icons/smartvpn.iconset`。

### README / 文档

用 `smartvpn-256.png`（小）或 `smartvpn-512.png`（大）。

## 八、已知限制

1. **16px 托盘偏糊**：源图笔画只有 3-4px 粗（按 677px 计），缩到 16px 后白色路径只剩
   1px 亮线。按用户要求「直接用这张图抠」，**没有做简化版小图标**；如果以后要更清晰的
   托盘，需要单独画一版加粗的 16/24 变体（会偏离源图构图）。
2. **方块本体不是严格正方形**：源图里的方块是 676x683（差约 1%，AI 原图的透视），
   脚本按长边适配居中，没有拉伸校正，所以 1024 画布左右各留约 4px 透明边。
3. **1024 是放大出来的**：源抠图只有 677x684，1024 的细节上限就是源图，不是真 1024 细节。
4. **默认有轻降噪**：与源图像素不完全一致；要逐像素一致用 `--no-denoise`（体积翻倍）。
5. **`smartvpn.ico` 的 64/128/256 帧是 PNG 压缩**：Windows Vista 及以上正常；如果以后要
   支持很老的系统或某些只认 BMP 帧的第三方工具，把脚本里的 `ICO_PNG_SIZES` 清空即可
   （体积约 +230 KiB）。
6. **两张输入图共 1.3 MiB 留在仓库里**：`source.png` 是来源参考，`source-cut.png` 是重新
   生成必需的输入。如果嫌仓库大，可以把它们挪到 LFS 或外部存档，但那样就没法一键重生成。
