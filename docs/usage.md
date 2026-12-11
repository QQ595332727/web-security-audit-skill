# 0.1.0 使用指南

这是本地静态检查和 Agent 复核工具。它不执行项目代码、生产攻击、源码修复、依赖安装或部署。

## 基础命令

以下是已实现接口。路径须替换为自己的本地目录；输出的父目录须存在，最终目录须是新的且位于被审计项目之外。

```text
web-security-audit --version
web-security-audit rules
web-security-audit doctor --path /project
web-security-audit discover --path /project --json
web-security-audit audit --path /project --dry-run
web-security-audit audit --path /project --offline --output /reports/new-run
web-security-audit audit --path /project --module injection --module secrets --output /reports/new-static-run
web-security-audit gate --input /reports/new-run/audit-report.json
web-security-audit report --input /reports/new-run/audit-report.json --output /reports/new-render
web-security-audit verify --path /project --baseline /reports/new-run/audit-report.json --output /reports/new-verification
web-security-audit otp-risk --space 1000000 --accepted 1 --attempts 100
```

默认机器输出为 JSON；--json 是显式兼容选项。--dry-run 只列选择计划，不读取目标源码或执行工具。discover 仅输出画像，不写报告。

--level L1/L2/L3 记录审计目标标签；0.1 的规则集不会因该参数变成完整 ASVS 等级验证。模块可重复选择：otp、authorization、session、api、injection、cryptography、infrastructure、secrets、supply-chain。选择较窄模块后，PASS 也只覆盖这个明确子范围。

verify 重跑基线的模块/工具选择，可用 --finding 指定关注 ID，但不会跳过其它已选规则。基线与本轮规则/工具范围须一致。未复现不代表修复已获证明；旧问题不会被基线隐藏。

## 外部扫描器

```text
web-security-audit doctor --path /project --probe
web-security-audit audit --path /project --module secrets --tool gitleaks --allow-external-tools --output /reports/new-gitleaks-run
web-security-audit audit --path /project --module injection --tool semgrep --allow-external-tools --output /reports/new-semgrep-run
```

仅在自己明确选择的可信安装存在时使用。可重复 --tool-path，格式为 gitleaks=/绝对路径/可执行文件 或 semgrep=/绝对路径/可执行文件。不能执行被审计目录中的工具或 Windows shell 包装文件。覆盖路径必须对应已选择工具。

外部扫描在独立临时目录中读取捕获的文本快照，使用仓库自有规则/配置、净化环境、输出和时间预算；目标中的 .gitleaksignore、.gitleaks.toml、.semgrepignore 等行为配置不复制，省略项记录在工具执行信息中。原始片段、凭据值和工具消息不进入结果。

--offline 与外部工具选择不能同时使用。默认不执行任何外部扫描器；--allow-external-tools 不等于 OS 网络沙箱。扫描器本身仍是受信任程序；有强制离线要求时应由操作者提供独立网络隔离。当前内置实现不打开网络连接。

Gitleaks 适配器支持 8.19+ 的 8.x，本地真实验证版本 8.30.1。Semgrep 适配器接受 1.x/2.x，专用 CI 固定测试 1.189.0；其余版本不构成兼容性保证。

## 策略与输出

--policy 读取操作者显式指定的完整 JSON 策略；不会自动加载目标仓库的策略。示例默认值在 src/web_security_audit/data/default-policy.json，格式由同目录 schemas/policy.schema.json 约束。默认阻断的 HIGH/CRITICAL 不能移除。

可以调整有上限的文件/字节/深度/时间/进程输出和发现数量预算。命中限额或读取失败会显式保留缺口或错误，不给出完整通过。

豁免需包含 finding_id、原因、授权人、带时区到期时间、补偿控制。0.1 仅记录并检查到期，EXEMPTED 不计通过、不绕过门禁；到期恢复原状态。

audit 输出 8 个文件：audit-report.json、audit-report.md、audit-report.html、audit-report.sarif、project-profile.json、coverage.json、remediation-plan.md、evidence.json。不会覆盖已有目录或自动修改目标 .gitignore。report 命令是显式的报告转换，输出到指定的新目录，不自动知道原始目标的绝对位置。

## 退出状态

| 码 | 含义 |
|---|---|
| 0 | 选定窄范围的门禁通过，不代表网站安全 |
| 1 | 已确认结果触发阻断严重度 |
| 2 | 存在待验证、潜在线索、豁免或范围缺口 |
| 3 | 参数、输入、策略、路径、输出或不可继续的预算错误 |
| 4 | 工具/解析执行错误或中断 |

四项应用控制复核任务对普通源码项目默认 UNVERIFIED，因此默认完整调用返回 2 很常见。不能通过删除这些结果或改存储的 gate 字段把它变成通过。

报告来自外部时始终视为未签名的断言；Schema 和一致性验证不证明作者或证据真实。
