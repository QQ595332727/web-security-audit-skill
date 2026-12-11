# Web Security Audit Skill

[English](README.md) | 简体中文

面向 AI 编程代理、证据驱动、支持全局安装与跨项目复用的 Web 安全审计项目。

**当前状态：规划与说明文档阶段。** 尚无可安装 Skill、扫描器、CLI、工具适配器或自动化安全门禁。

功能正常，不代表安全。例如，六位数验证码登录功能即使正常工作，若服务端缺少有效的尝试限制，仍可能存在在线猜测风险。

## 规划范围

覆盖身份认证、OTP/MFA、访问控制、会话、API、注入、密钥、依赖、基础设施等 Web 安全边界。通过代码、配置和获授权的运行证据支持结论，区分已确认问题、潜在风险和未验证事项。

可选 SEO/GEO 评估将单独提供搜索可见性与可信内容建议，以争取 SERP 排名、点击率及 AI 引用机会；不承诺特定排名、点击率或推荐结果。

## 项目文档

- [需求与验收规范](docs/requirements.md)
- [总体架构](docs/architecture.md) · [17 类审计覆盖范围](docs/coverage-matrix.md)
- [审计方法与证据](docs/audit-methodology.md) · [验证码与 MFA 专项](docs/otp-security.md)
- [安全执行模型](docs/safety-model.md) · [规则与报告契约](docs/rules-and-reports.md)
- [Skill 与安装设计](docs/skill-design.md) · [CLI 与 CI 设计](docs/cli-and-ci-design.md)
- [标准与来源目录](docs/standards-and-sources.md) · [SEO/GEO 策略](docs/seo-geo-strategy.md)
- [路线图](ROADMAP.md) · [当前局限](docs/limitations.md)
- [贡献指南](CONTRIBUTING.md) · [安全问题报告](SECURITY.md)

仅用于自有或明确授权的系统。自动化审计不能证明系统不存在漏洞，也不能替代完整的专业安全评估。

## 许可证

Copyright 2026 QQ595332727。采用 [Apache License 2.0](LICENSE)，第三方引用边界见 [NOTICE](NOTICE)。
