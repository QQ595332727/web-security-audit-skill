# 标准与来源目录

核查日期：2026-12-11。此目录是规划阶段的来源清单，不是已导入的规则库、完整标准条款映射或可执行版本锁。

## 已核实的发布来源

| 来源 | 本次核实的版本/状态 | 计划用途 |
|---|---|---|
| [OWASP ASVS](https://asvs.owasp.org/) | 5.0.0，官方稳定版本，2025-05-30 发布 | 核心验证要求及分级；条款需带版本 |
| [OWASP WSTG](https://owasp.org/projects/web-security-testing-guide) | 稳定版本 4.2；5.0 为开发中 | 测试方法，避免混用 stable 与 latest |
| [OWASP Top 10](https://owasp.org/projects/top-ten) | 2025 发布版 | 风险认知与分类，不能替代完整验收 |
| [OWASP API Security](https://owasp.org/projects/api-security-project) | 2023 版 | API 风险分类 |
| [CVSS](https://www.first.org/cvss/v4.0/) | 4.0 规范资源 | 适用漏洞的严重度向量与评分 |
| [NIST SP 800-63B-4](https://csrc.nist.gov/pubs/sp/800/63/b/4/final) | Final，2025-07 发布 | 身份认证及认证器管理；结合适用背景 |
| [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226) | 2005-12，Informational | HOTP 机制及安全考虑 |
| [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) | 2011-05，Informational | TOTP 机制及安全考虑 |
| [WebAuthn Level 3](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/) | W3C Recommendation，2026-08-25 | 公钥认证；保留 Level 2 兼容性调查 |
| [SLSA](https://slsa.dev/spec/v1.2/) | 1.2 规范 | 软件供应链与来源证明 |

本次仅核实上表发布标识和页面状态，未逐条导入或完成规范性分析。不得据此宣称 ASVS 合规、认证或全部标准覆盖。

## 需要按实现范围进一步锁定的来源

| 来源 | 当前记录及下一步 |
|---|---|
| [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) | 持续更新资料；实现时固定所用页面或提交、日期和许可 |
| [CWE](https://cwe.mitre.org/) | 用作弱点分类；目录发布版本及每个条目映射待核实 |
| [CVE](https://www.cve.org/) | 具体漏洞记录；按 CVE ID、受影响版本、记录更新时间和数据提供方锁定，不能当作通用弱点分类 |
| [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) | 必须选择具体产品、版本和适用配置；不能给整套目录伪造一个统一版本 |
| [NIST SSDF](https://csrc.nist.gov/Projects/ssdf) | 安全开发实践；本轮未能从指定发布页完成版本核实，实施前确认正式版及来源 |
| [Agent Skills](https://agentskills.io/specification) | 在线格式规范；已核查入口格式，未建立内容快照锁 |
| [Codex Skills](https://developers.openai.com/codex/skills/) / [Claude Code Skills](https://code.claude.com/docs/en/skills) | 安装与发现约定；客户端支持须另行实测 |

“待核实”不等于标准无效或不适用；只表示当前规划阶段未完成锁定工作。

## 未来版本锁的必需字段

名称、官方来源、正式版本或文档日期、不可变 URL/提交、内容摘要、获取/核查时间、上游更新时间、许可证及其来源、适用范围、映射规则版本、维护者和更新理由。

发行版应固定所用正式版本。滚动资料要固定快照，CVE 数据要记录查询时效和提供方。更新需展示条款差异、校验格式与完整性，重新跑受影响的规则和回归；不能自动执行远程代码。

每项规则必须标明：权威标准明确要求、推荐实践、项目自定义策略或风险建议。条款编号应从固定来源核实，不凭记忆编造。未核实映射不应阻塞诚实记录风险，但不能被标作标准强制要求。

## 许可与引用边界

当前文档是项目原创规划，只链接外部标准，不打包标准正文、规则包或工具代码。项目的 Apache-2.0 不改变外部材料的授权。

WSTG 官方页面列明 CC BY-SA 4.0；这不意味着可以将其正文改按 Apache-2.0 发布。其它来源的具体许可、文本/数据/代码差异、署名及商业/再分发条件尚需在引入前逐项审核。未完成审核的第三方材料不进入发行包。

本仓库的 Engineering Standards 锁只约束维护流程，和上述公开安全标准目录是两套不同用途的记录，不能互相替代。
