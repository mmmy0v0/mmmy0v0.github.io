# Panda sprite assets

素材来源：[mayone/zoo-sprites](https://github.com/mayone/zoo-sprites)
（原文件：`sprites/panda/idle.gif`、`sprites/panda/walk.gif`）。

授权：CC0 1.0 Universal，可自由使用，无需署名（详见同目录 `LICENSE-SPRITES`）。
本页未强制署名（CC0）；如需在页脚标注素材来源，可自行添加。

## 本页做过的处理

- 把原素材的黑色 / 蓝色像素统一换成页面主色墨灰绿 `#26302a`（所有帧都统一换色）。
- 放慢 GIF 帧间隔：walk 240 ms/帧，idle 220 ms/帧，让动作更慢、更克制。
- 重新编码 GIF：每帧都是完整熊猫、`disposal=2`（每帧后清空上一帧），避免浏览器里出现残影 / 重影。
- 导出首帧为静态图：`walk.png`、`idle.png`（保留透明背景，用于减少动效模式和首屏占位）。

## 如何替换

保持文件名不变即可：

```
assets/panda/
├── walk.gif   # 行走动画（向左走；页面用 scaleX 翻转朝向）
├── idle.gif   # 停留动画
├── idle.png   # 静态首帧（减少动效 / 首屏占位）
├── walk.png   # 静态首帧（备用）
└── LICENSE-SPRITES
```

替换后无需改 HTML。如果换成了别的文件名，请在 `index.html` 的 `<script>` 里搜索
`const SPRITE = {`，把 `walk` / `idle` / `still` 三个路径改成你的新文件即可。

也可以直接换成你喜欢的其他整只熊猫 GIF / 精灵图：
只要保证是完整身体、背景透明、画布尽量为正方形（页面按正方形比例摆放）。
