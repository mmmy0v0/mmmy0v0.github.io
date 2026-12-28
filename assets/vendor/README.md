# 阅读器依赖（本地 vendored）

站内阅读弹层使用的第三方前端库只会在第一次打开笔记时按需加载，首页不会加载它们：

- `marked/` — marked 12.0.2，MIT License（`marked/LICENSE.md`）
- `katex/` — KaTeX 0.16.11，MIT License（`katex/LICENSE`），包含 `auto-render.min.js` 与 `fonts/`
- `highlight/` — highlight.js 11.9.0，BSD-3-Clause License（`highlight/LICENSE`）

来源：https://cdn.jsdelivr.net/npm/ 对应版本包（marked / katex / @highlightjs/cdn-assets）。

KaTeX 的 CSS 通过相对路径 `fonts/...` 加载字体，因此 `katex/katex.min.css` 与 `katex/fonts/` 需要保持同目录结构。
