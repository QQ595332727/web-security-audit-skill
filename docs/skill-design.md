# Skill 本体设计与当前实现

当前 SKILL.md、references、辅助脚本和 CLI 已实现，安装步骤见[安装指南](installation.md)。这是 0.1.0 的有限实现，不是完整自动审计引擎。

入口遵循 [Agent Skills 规范](https://agentskills.io/specification)：使用 name、description 和精简的工作流，细节按需读取。refs 分别说明应用控制复核与机器证据边界；用户文档、JSON 规则、Schema 和代码各有职责。

触发场景是明确请求的网站/Web 安全审核、上线前检查、认证/OTP/MFA、API、权限、依赖与回归评估；普通页面编辑不会授权扩大为全站审计。Skill 默认可被正常发现，没有设置显式调用专用策略。

0.1 不自动安装扫描器、不全局写入用户目录、不修改被审计项目、不上传报告或执行主动网络测试。Python 包安装与 Agent Skill 注册是两件事，前者不会自动完成后者。

Codex 与 Claude Code 的本机和项目级目录不同，见[安装表](installation.md)。其他客户端、云会话和完整 Agent 行为验收仍需各自验证；格式检查不能代替真实使用行为测试。

长期目标仍包括更好的客户端验收、平台兼容和可审查安装/卸载流程。任何全局安装都不得覆盖既有同名定制 Skill，也不授予所有项目的上传、动态测试或修复权限。
