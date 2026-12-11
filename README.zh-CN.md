# Web Security Audit Skill

[简体中文（默认入口）](README.md) | [English](README.en.md)

面向 AI 编程代理、证据驱动、可跨项目复用的本地 Web 安全审计工具。

**当前版本：0.1.0，早期 Alpha。** 已提供可运行 CLI 和 Agent Skill。默认读取本地项目进行静态检查，生成源码位置、文件摘要、待补证事项和报告，供 AI 代理或人工继续复核。完整的 [17 类审计规划](docs/coverage-matrix.md)仍在逐步实现。

## 可以执行哪些安全检查

当前规则目录共 **12 项定义：6 项内置检查、2 项可选外部工具适配、4 项结构化复核任务**。默认审计选择 6 项内置检查和 4 项复核任务；外部扫描器必须另行启用。支持发现多种项目文件，但下面的 Python 调用检查只分析 Python，Node 锁文件检查只针对根目录 Node 清单。

### 内置自动检查：6 项

| 检查项目 | 规则 ID | 具体检查内容 | 结果边界 |
|---|---|---|---|
| Python Shell 执行线索 | `PY-SHELL-001` | 用 AST 查找显式传入 `shell=True` 的函数调用 | 标记待复核位置；仍需确认调用的实际含义、输入来源与可达性 |
| Python 动态代码执行 | `PY-EVAL-001` | 查找 `eval()`、`exec()`、`builtins.eval()`、`builtins.exec()` 调用 | 不执行代码，不进行跨文件污点分析或证明可利用性 |
| Python TLS 校验关闭线索 | `PY-TLS-001` | 查找显式 `verify=False`、关键字参数 `verify_mode` / `cert_reqs` 使用 `CERT_NONE` 的调用，以及 `._create_unverified_context()` 调用 | 仅覆盖这些语法模式；仍需核对实际库、调用链和部署行为 |
| Python 调试模式线索 | `PY-DEBUG-001` | 查找显式传入 `debug=True` 的函数调用 | 不能据此判断生产环境是否暴露调试接口 |
| 凭据与私钥形态文本 | `SEC-SECRETS-001` | 在捕获的 UTF-8 文本中匹配 GitHub Token / PAT、`sk-` 前缀密钥、AWS `AKIA` 访问密钥 ID 和 PEM 私钥头等有限模式 | 不验证凭据是否有效；不覆盖所有密钥类型、二进制内容或 Git 历史；报告省略原始值 |
| Node 根目录锁文件存在性 | `DEP-LOCK-001` | 检查根 `package.json` 的 `dependencies` / `devDependencies`，以及是否读取到支持的根锁文件，如 `package-lock.json`、`npm-shrinkwrap.json`、`yarn.lock`、`pnpm-lock.yaml`、`bun.lock` | 只确认存在性，不验证版本、完整性或 CVE；有依赖且完整快照中缺锁文件时可报告 LOW / FAIL；未能读取的文件会形成证据缺口 |

Python 和凭据模式命中一般输出 `POTENTIAL`，表示可疑线索。完整、支持的快照中未命中时，`PASS` 只对应所选的窄范围静态检查；解析失败、跳过文件或达到预算会保留错误或缺口。

### 可选外部扫描：2 项

| 检查项目 | 规则 ID | 实际运行范围 | 启用条件 |
|---|---|---|---|
| Gitleaks 凭据泄露扫描 | `TOOL-GITLEAKS-001` | 用 Gitleaks 默认规则扫描临时文本快照；禁用目标源码中的 `gitleaks:allow` 抑制注释；不扫描 Git 提交历史 | 操作者安装可信 Gitleaks，并显式传入 `--tool gitleaks --allow-external-tools` |
| Semgrep Python 规则扫描 | `TOOL-SEMGREP-001` | 使用随包提供的两条规则，匹配 Python `eval()` / `exec()` 和 `subprocess.*(..., shell=True, ...)`；不加载远端规则或目标项目规则 | 操作者安装可信 Semgrep，并显式传入 `--tool semgrep --allow-external-tools` |

两个适配器都使用捕获的临时快照、可信配置、净化环境与进程预算，丢弃原始工具消息、源码片段和凭据值。命中仍需复核；未安装、执行失败或覆盖不完整不会计作通过。`--offline` 不能与外部工具同时使用，外部工具运行限制不等于操作系统网络沙箱。

### 需要补充证据的复核任务：4 项

| 复核项目 | 规则 ID | 具体检查清单 | 当前自动化程度 |
|---|---|---|---|
| OTP / MFA 防猜测与生命周期 | `AUTH-OTP-001` | 验证、重发、重置、恢复和备用入口；账户/流程绑定、服务端尝试预算、有效期、一次性消费、重试、原子计数和多实例共享状态 | 生成复核任务；可定位名称匹配的 Python 验证函数作为线索，但不自动证明限流有效 |
| 对象、字段与租户权限 | `AUTHZ-OBJECT-001` | 服务端资源归属、租户与字段边界；匿名、本人、他人和管理员；批量、后台及管理入口 | 需要追踪真实授权决策点，并另行取得授权的跨身份验证证据 |
| 会话与令牌生命周期 | `SESSION-VALIDATION-001` | 签发和验证、JWT 算法/签发者/受众/过期时间、刷新、撤销、注销和备用流程 | 需要真实调用链、配置及运行结果 |
| API 资源与部署控制 | `API-RESOURCE-001` | 实际接口的频率、请求体、批量、分页和复杂度预算；失败行为、签名、重放保护与部署配置 | 提供复核指引；不会主动发请求、压测或自动证明控制生效 |

这 4 项在源码项目中通常保持 `UNVERIFIED`；OTP 命名线索可为 `POTENTIAL`。CLI 不导入或认证人工 `PASS` / `FAIL` 断言。AI 代理或人工应按[复核指南](references/manual-review.md)另存补充证据。

## 配套审计能力

- **项目发现**：有界读取文件，识别语言和少量 Node / Python 框架候选，记录跳过项及快照摘要；文档中的能力描述不会被当作已实现控制。
- **OTP 猜测概率估算**：`otp-risk` 根据码空间、同时接受的码数和尝试次数计算均匀独立猜测模型下的概率，不自动测量真实尝试预算。
- **证据与报告**：输出 JSON、Markdown、惰性 HTML、SARIF，以及项目画像、覆盖率、修复建议和证据清单，共 8 个文件。
- **门禁与复验**：严格校验 JSON 契约，保留缺证据状态和到期豁免记录；比较新增、持续、未复现问题。未复现仍需补证，旧基线不会隐藏本轮问题。

## 快速运行

需要 Python 3.11+，建议使用独立环境。在仓库目录执行；示例路径须替换为实际本地目录：

```text
python -m pip install -c requirements-dev.lock .
web-security-audit rules
web-security-audit doctor --path /项目路径
web-security-audit audit --path /项目路径 --offline --output /已存在父目录/新的报告目录
```

按模块检查，或显式运行外部扫描器：

```text
web-security-audit audit --path /项目路径 --offline --module injection --module secrets --output /已存在父目录/新的静态报告
web-security-audit audit --path /项目路径 --module secrets --tool gitleaks --allow-external-tools --output /已存在父目录/新的凭据报告
web-security-audit audit --path /项目路径 --module injection --tool semgrep --allow-external-tools --output /已存在父目录/新的代码报告
web-security-audit otp-risk --space 1000000 --accepted 1 --attempts 100
```

报告目录必须位于被审计项目之外，且尚不存在。工具不会自动安装扫描器。退出码 `2` 表示仍有待复核项或证据缺口，默认应用控制任务缺少运行证据时会出现此结果。完整参数、策略、工具路径和退出码见[使用指南](docs/usage.md)，环境准备见[安装指南](docs/installation.md)。

## 当前尚未自动实现的检查

SQL / NoSQL 注入、XSS、SSRF、CSRF、CORS / CSP 等浏览器控制、文件上传安全、数据库 / RLS 权限、通用跨文件数据流、分布式并发行为、CVE 数据库查询及完整的 17 类领域审计均未自动实现。部分主题可按复核指南人工分析，但不能计为本工具已完成的自动检查。

主动 DAST / ZAP、网络攻击或压测、自动修复、自动 SEO / GEO 测量、签名报告及全量标准映射尚未实现。主动网络测试在当前代码中被拒绝；L1 / L2 / L3 仅记录目标标签。详见[实现状态](docs/implementation-status.md)、[局限](docs/limitations.md)和[路线图](ROADMAP.md)。

## Skill 与开发

[SKILL.md](SKILL.md) 可配合仓库完整资源在 Codex、Claude Code 中使用。安装 Python 包不会自动注册 Skill，步骤见[安装指南](docs/installation.md)。

开发检查：安装 `requirements-dev.lock`，执行 unittest、Ruff 和 `scripts/check_project.py`。参见 [CI](https://github.com/QQ595332727/web-security-audit-skill/actions) 和[测试说明](docs/testing-and-acceptance.md)。

[架构](docs/architecture.md) · [17 类长期规划](docs/coverage-matrix.md) · [审计方法](docs/audit-methodology.md) · [安全模型](docs/safety-model.md) · [来源](docs/standards-and-sources.md) · [SEO/GEO 策略](docs/seo-geo-strategy.md)

仅用于自有或明确授权的系统。运行时安全结论需要对应环境中的证据。

Copyright 2026 QQ595332727。采用 [Apache-2.0](LICENSE)，第三方条款见 [NOTICE](NOTICE)。
