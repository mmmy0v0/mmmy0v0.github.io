/* ============================================================
   个人信息与内容数据区：主页和站内阅读页共用
   - SITE：个人信息 / 页脚日期
   - PROJECTS：项目卡片与项目介绍 Markdown 路径
   - NOTES：论文笔记卡片与 Markdown 路径
   - 新增项目或笔记时，只需把 .md 放进对应目录，再在这里加一条
   ============================================================ */
window.SITE_DATA = {
  SITE: {
    name: 'mmmy0v0',                       // ← 改成你的真实姓名/昵称（当前用 GitHub 用户名）
    tagline: '写代码，读论文，记笔记。',    // ← 改成你的一句话定位语
    github: 'https://github.com/mmmy0v0',  // ← 你的 GitHub 主页（已填真实地址）
    updated: '2026-12-28'                  // ← 页面最后更新日期
  },

  REPO: {
    owner: 'mmmy0v0',                 // GitHub 用户名（注意是 3 个 m）
    name: 'mmmy0v0.github.io',        // 仓库名
    branch: 'main'                    // 分支名
  },

  PROJECTS: [
    {
      dir: 'network-scan-situational-awareness',   // projects/ 下的目录名
      title: '网络扫描监测与态势感知系统',
      desc: '通过扫描探针采集网络攻击告警并实时分析，在可视化大屏上呈现目标网段安全态势的网络安全态势感知平台。',
      tags: ['Python', 'Flask', '网络扫描', '态势感知'],
      md: 'projects/network-scan-situational-awareness/INTRO.md'  // 站内阅读的项目介绍；留空则自动生成模板
    },
    {
      dir: 'zero-trust-secure-file-transfer',
      title: '基于零信任架构的安全文件传输与共享系统',
      desc: '基于"永不信任、始终验证"原则，采用 JWT 双因素认证与加密数字信封技术，实现安全加密的文件传输与共享平台。',
      tags: ['Python', 'Flask', '零信任'],
      md: 'projects/zero-trust-secure-file-transfer/INTRO.md'  // 站内阅读的项目介绍；留空则自动生成模板
    }
  ],

  NOTES: [
    {
      title: 'A Watermark for Large Language Models (2023)',
      summary: '在生成时用绿名单轻微调节采样概率嵌入水印，检测端无需模型参数即可做统计检验。',
      paper: 'https://proceedings.mlr.press/v202/kirchenbauer23a/kirchenbauer23a.pdf',
      md: 'paper-reading-notes/2023-Kirchenbauer-LLM-Watermark.md'  // 站内阅读的 Markdown
    },
    {
      title: "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection (2023)",
      summary: '提出间接提示注入（IPI），把攻击面从用户输入扩展到模型读取的外部数据，并给出威胁分类与验证。',
      paper: 'https://arxiv.org/abs/2302.12173',
      md: 'paper-reading-notes/2023-Greshake-IndirectPromptInjection.md'  // 站内阅读的 Markdown
    },
    {
      title: 'DeepLog: Anomaly Detection and Diagnosis from System Logs through Deep Learning (2017)',
      summary: '把日志键序列当作受程序逻辑约束的语言，用 LSTM 预测下一个日志键，并结合参数与工作流实现在线异常检测和诊断。',
      paper: 'https://dl.acm.org/doi/pdf/10.1145/3133956.3134015',
      md: 'paper-reading-notes/2017-du-deeplog.md'  // 站内阅读的 Markdown
    },
    {
      title: 'Explaining and Harnessing Adversarial Examples (2015)',
      summary: '把对抗脆弱性解释为高维输入上的线性行为，提出一次反向传播即可生成对抗样本的 FGSM，并展示对抗训练的效果。',
      paper: 'https://arxiv.org/pdf/1412.6572',
      md: 'paper-reading-notes/2015-Goodfellow-FGSM.md'  // 站内阅读的 Markdown
    }
  ]
};
