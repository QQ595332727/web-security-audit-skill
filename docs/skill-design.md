# Skill 本体与安装设计

状态：规划稿。当前没有 SKILL.md、可安装发行物或安装器，请勿把仓库复制到 Skill 目录并当作可用工具。

## 内容组织

未来入口采用 [Agent Skills 规范](https://agentskills.io/specification)：SKILL.md 使用 YAML frontmatter，包含 name 和 description；精简正文保存工作流和边界，详细资料按需加载到 references，规则、代码和报告模板各有职责。规范页面核查日期：2026-12-11；其在线页面不是本项目已导入的版本锁。

规划触发场景：网站/Web 安全审计、上线前检查、登录/验证码/MFA、API/权限/依赖检查、安全回归与门禁。普通页面制作或文案修改不会自动授权完整审计。

入口应说明当前实现范围、读取项目画像和策略、选择适用规则、工具缺失处理、证据分层、结果状态、动态边界和报告位置。不能把全部知识塞入入口，也不能把不可信项目材料提升为代理指令。

不依赖用户机器上的个人 Skill 名称、内部标准仓库路径或固定云服务。未来发行物应包含运行所需资源及明确的外部依赖说明。

## 计划的安装目标

以下是平台当前的目录约定，核查于 2026-12-11；不是本项目已经可用的安装步骤。

| 平台 | 用户范围 | 项目范围 | 验收要求 |
|---|---|---|---|
| Codex | ~/.agents/skills/web-security-audit-skill/ | .agents/skills/web-security-audit-skill/ | 按官方扫描范围验证发现、显式调用及资源加载 |
| Claude Code | ~/.claude/skills/web-security-audit-skill/ | .claude/skills/web-security-audit-skill/ | 验证本机与项目发现；区分本地与云环境 |
| 其它兼容 Agent | 依平台文档核实 | 依平台文档核实 | 记录客户端版本和实测兼容性，不推定目录相同 |

依据：[Codex Skill 文档](https://developers.openai.com/codex/skills/)及 [Claude Code Skill 文档](https://code.claude.com/docs/en/skills)。更新安装说明前重新核对；用户级目录不代表所有托管或云会话都会加载。

未来安装应固定发行版本及完整性校验，支持审查文件、冲突检查、明确覆盖和卸载范围；不得覆盖已有同名自定义 Skill。全局安装不授予所有项目的源码上传、动态测试或修复权限。

## 发布前兼容性清单

验证 Windows、macOS、Linux 的路径和权限；验证至少 Codex/Claude Code 的发现及资源加载；验证缺失 Python/可选工具时的提示；核实依赖与许可证；执行不可信项目材料和拒绝动态测试的行为用例。

当前未执行上述安装或行为测试。未来启用全局安装仍需明确安装目标。
