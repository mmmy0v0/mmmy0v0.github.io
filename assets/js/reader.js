(function () {
  'use strict';

  const DATA = window.SITE_DATA || {};
  const SITE = DATA.SITE || { name: 'mmmy0v0' };
  const REPO = DATA.REPO || { owner: 'mmmy0v0', name: 'mmmy0v0.github.io', branch: 'main' };
  const PROJECTS = DATA.PROJECTS || [];
  const NOTES = DATA.NOTES || [];

  const readerTitle = document.getElementById('reader-title');
  const readerKicker = document.getElementById('reader-kicker');
  const readerBody = document.getElementById('reader-body');
  const readerBrand = document.getElementById('reader-brand');

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function encodePath(p) {
    return String(p || '').split('/').map(function (seg) {
      return encodeURIComponent(seg);
    }).join('/');
  }

  function repoUrl(kind, path) {
    return 'https://github.com/' + encodeURIComponent(REPO.owner) + '/' +
      encodeURIComponent(REPO.name) + '/' + kind + '/' +
      encodeURIComponent(REPO.branch) + '/' + encodePath(path);
  }

  function repoHomeUrl() {
    return 'https://github.com/' + encodeURIComponent(REPO.owner) + '/' + encodeURIComponent(REPO.name);
  }

  function projectTreeUrl(dir) {
    return repoUrl('tree', 'projects/' + dir);
  }

  function mdUrl(path) {
    return './' + encodePath(path);
  }

  function normalizeText(s) {
    return String(s || '').replace(/\s+/g, ' ').trim();
  }

  function buildProjectTemplate(p) {
    const tree = projectTreeUrl(p.dir);
    const tags = (p.tags && p.tags.length)
      ? p.tags.map(function (t) { return '`' + t + '`'; }).join('、')
      : '（未填写）';
    return [
      '# ' + (p.title || p.dir),
      '',
      '> 这个项目还没有独立的介绍笔记，以下内容由网站自动生成。',
      '',
      '## 项目简介',
      '',
      p.desc || '（暂无简介）',
      '',
      '## 技术标签',
      '',
      tags,
      '',
      '## 代码与仓库',
      '',
      '- [GitHub 项目目录](' + tree + ')',
      '- [GitHub 仓库](' + repoHomeUrl() + ')'
    ].join('\n');
  }

  function ensureProjectLinks(md, p) {
    const tree = projectTreeUrl(p.dir);
    if (md && md.indexOf(tree) >= 0) return md;
    return (md || '').replace(/\s*$/, '') +
      '\n\n## 代码与仓库\n\n' +
      '- [GitHub 项目目录](' + tree + ')\n' +
      '- [GitHub 仓库](' + repoHomeUrl() + ')\n';
  }

  function fetchMarkdown(path) {
    if (!path) return Promise.resolve('');
    const promise = fetch(mdUrl(path)).then(function (res) {
      if (!res.ok) throw new Error('Markdown load failed: ' + res.status);
      return res.text();
    });
    // 提前挂一个空 catch，避免读取失败时在渲染前被浏览器报告为未处理异常
    promise.catch(function () {});
    return promise;
  }

  function resolveRelative(basePath, rel) {
    if (!rel) return rel;
    const value = String(rel).trim();
    if (/^[a-z][a-z0-9+.-]*:/i.test(value) || value.indexOf('//') === 0 ||
        value.charAt(0) === '/' || value.charAt(0) === '#') {
      return value;
    }
    const baseDir = basePath ? basePath.slice(0, basePath.lastIndexOf('/') + 1) : '';
    const parts = (baseDir + value).split('/');
    const out = [];
    parts.forEach(function (seg) {
      if (!seg || seg === '.') return;
      if (seg === '..') { out.pop(); return; }
      out.push(seg);
    });
    return './' + out.join('/');
  }

  function prepareReaderDom(root, basePath, title) {
    const first = root.firstElementChild;
    if (first && first.tagName === 'H1' && normalizeText(first.textContent) === normalizeText(title)) {
      first.parentNode.removeChild(first);
    }

    root.querySelectorAll('img').forEach(function (img) {
      const src = img.getAttribute('src');
      if (src) img.setAttribute('src', resolveRelative(basePath, src));
      img.setAttribute('loading', 'lazy');
      img.setAttribute('decoding', 'async');
    });

    root.querySelectorAll('a[href]').forEach(function (a) {
      let href = a.getAttribute('href');
      if (!href) return;
      if (/^\s*javascript:/i.test(href)) {
        a.removeAttribute('href');
        return;
      }
      if (href.charAt(0) === '#') return;
      href = resolveRelative(basePath, href);
      a.setAttribute('href', href);
      if (/^https?:/i.test(href)) {
        a.setAttribute('target', '_blank');
        a.setAttribute('rel', 'noopener');
      }
    });

    root.querySelectorAll('table').forEach(function (table) {
      if (table.parentElement && table.parentElement.classList.contains('md-table-wrap')) return;
      const wrap = document.createElement('div');
      wrap.className = 'md-table-wrap';
      table.parentNode.insertBefore(wrap, table);
      wrap.appendChild(table);
    });

    if (window.renderMathInElement) {
      window.renderMathInElement(root, {
        delimiters: [
          { left: '$$', right: '$$', display: true },
          { left: '$', right: '$', display: false },
          { left: '\\(', right: '\\)', display: false },
          { left: '\\[', right: '\\]', display: true }
        ],
        throwOnError: false,
        ignoredTags: ['script', 'noscript', 'style', 'textarea', 'pre', 'code', 'option']
      });
    }

    if (window.hljs) {
      root.querySelectorAll('pre code').forEach(function (code) {
        try { window.hljs.highlightElement(code); } catch (e) {}
      });
    }
  }

  function showReaderError(message) {
    if (!readerBody) return;
    readerBody.innerHTML = '<p class="reader-error">' + esc(message) + '</p>';
  }

  function renderReaderMarkdown(markdown, basePath, title) {
    if (!window.marked) return;
    const html = window.marked.parse(markdown || '');
    readerBody.innerHTML = '<div class="md">' + html + '</div>';
    const root = readerBody.querySelector('.md');
    if (root) prepareReaderDom(root, basePath, title);
  }

  function showReaderPageError(kicker, title, message) {
    if (readerKicker) readerKicker.textContent = kicker;
    if (readerTitle) readerTitle.textContent = title;
    document.title = title + ' · ' + SITE.name;
    showReaderError(message);
  }

  function renderProject(item, mdPromise) {
    if (!item.md) {
      renderReaderMarkdown(ensureProjectLinks(buildProjectTemplate(item), item), '', item.title);
      return;
    }
    mdPromise.then(function (md) {
      const text = String(md || '').trim();
      if (!text) {
        renderReaderMarkdown(ensureProjectLinks(buildProjectTemplate(item), item), '', item.title);
        return;
      }
      renderReaderMarkdown(ensureProjectLinks(md, item), item.md, item.title);
    }).catch(function () {
      renderReaderMarkdown(ensureProjectLinks(buildProjectTemplate(item), item), '', item.title);
    });
  }

  function renderNote(item, mdPromise) {
    mdPromise.then(function (md) {
      if (!String(md || '').trim()) {
        showReaderError('这篇笔记的 Markdown 文件是空的。');
        return;
      }
      renderReaderMarkdown(md, item.md, item.title);
    }).catch(function () {
      showReaderError('这篇笔记的 Markdown 文件没有找到：' + (item.md || '（未配置路径）'));
    });
  }

  function finish(state) {
    if (!window.marked || !window.katex || !window.hljs || !window.renderMathInElement) {
      showReaderError('阅读组件加载失败，请刷新重试。');
      return;
    }
    if (state.kind === 'project') renderProject(state.item, state.mdPromise);
    else renderNote(state.item, state.mdPromise);
  }

  function start() {
    if (!readerBody) return;
    if (readerBrand) readerBrand.textContent = SITE.name;

    let params;
    try {
      params = new URLSearchParams(window.location.search);
    } catch (e) {
      showReaderPageError('站内阅读', '无法读取链接', '请检查链接后重试。');
      return;
    }

    let state = null;
    const projectDir = params.get('project');

    if (projectDir) {
      const project = PROJECTS.find(function (p) { return p.dir === projectDir; });
      if (!project) {
        showReaderPageError('项目介绍', '没有找到这个项目', '项目目录：' + projectDir);
        return;
      }
      state = { kind: 'project', item: project, mdPromise: fetchMarkdown(project.md) };
    } else {
      let path = params.get('note') || '';
      if (!path) {
        showReaderPageError('站内阅读', '没有指定阅读内容', '请从主页的卡片进入。');
        return;
      }
      path = path.replace(/^\.\//, '');
      const note = NOTES.find(function (n) { return n.md === path; });
      if (note) {
        state = { kind: 'note', item: note, mdPromise: fetchMarkdown(note.md) };
      } else {
        const project = PROJECTS.find(function (p) { return p.md === path || p.dir === path; });
        if (!project) {
          showReaderPageError('站内阅读', '没有找到这篇笔记', '路径：' + path);
          return;
        }
        state = { kind: 'project', item: project, mdPromise: fetchMarkdown(project.md) };
      }
    }

    if (readerKicker) readerKicker.textContent = state.kind === 'project' ? '项目介绍' : '论文阅读笔记';
    if (readerTitle) readerTitle.textContent = state.item.title || '';
    document.title = (state.item.title || '阅读') + ' · ' + SITE.name;

    let done = false;
    function onReady() {
      if (done) return;
      done = true;
      finish(state);
    }

    if (document.readyState === 'complete') {
      onReady();
    } else {
      document.addEventListener('DOMContentLoaded', onReady, { once: true });
      window.addEventListener('load', onReady, { once: true });
    }
  }

  start();
})();
