# Web Security Audit Skill

[English](README.md) | 简体中文

面向 AI 编程代理、证据驱动、可跨项目复用的本地静态安全审计与人工复核工具。

**当前版本：0.1.0，早期 Alpha。** 已有可运行 CLI 和 Skill；它实现了[完整规划](docs/requirements.md)中的有限子集，不能用于宣称网站已全面安全或通过认证。

## 已实现

- 有界、只读的项目发现；文档和框架线索不会被当作安全控制已生效。
- 6 项内置窄范围检查：Python shell/eval/TLS/debug 调用、凭据形态文本、根 Node 锁文件存在性。
- Gitleaks、Semgrep 适配器：显式启用、临时快照、项目自有配置。
- OTP/MFA、对象权限、会话和 API 资源控制的 4 项结构化复核任务。
- JSON、Markdown、惰性 HTML、SARIF、证据、覆盖率、修复建议和基线比较。
- 严格 JSON 契约、保守门禁、到期豁免记录与稳定退出码。

## 运行

需要 Python 3.11+，建议使用独立环境。在仓库目录执行：

```text
python -m pip install -c requirements-dev.lock .
web-security-audit doctor
web-security-audit audit --path /项目路径 --offline --output /已存在父目录/新的报告目录
```

报告目录必须位于被审计项目之外，且尚不存在。默认复核任务缺少运行证据时返回退出码 2，表示审计不完整；源码可疑线索标为 POTENTIAL，不直接确认为漏洞。

外部工具按需安装并显式授权执行；工具不会自动安装扫描器。主动网络测试始终拒绝。详见[使用](docs/usage.md)、[安装](docs/installation.md)、[实现范围](docs/implementation-status.md)和[局限](docs/limitations.md)。

## Skill 与开发

[SKILL.md](SKILL.md) 可配合仓库完整资源在 Codex、Claude Code 中使用，安装方法见[指南](docs/installation.md)。安装 Python 包不会自动注册 Skill。

开发检查：安装 requirements-dev.lock，执行 unittest、Ruff 和 scripts/check_project.py。参见 [CI](https://github.com/QQ595332727/web-security-audit-skill/actions) 和[测试说明](docs/testing-and-acceptance.md)。

[架构](docs/architecture.md) · [17 类目标范围](docs/coverage-matrix.md) · [审计方法](docs/audit-methodology.md) · [安全模型](docs/safety-model.md) · [来源](docs/standards-and-sources.md) · [路线图](ROADMAP.md) · [SEO/GEO 策略](docs/seo-geo-strategy.md)

仅用于自有或明确授权的系统。自动审计无法证明不存在漏洞，不能替代专业安全评估。

Copyright 2026 QQ595332727。采用 [Apache-2.0](LICENSE)，第三方条款见 [NOTICE](NOTICE)。
