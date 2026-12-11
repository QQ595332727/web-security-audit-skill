# 0.1.0 本地交付验证记录

日期：2026-12-11。环境：Windows x64 / Python 3.14.3。工程标准锁：0.3.0 / 698b625ec90bef676645932528c6139df1221229。源代码通过 GitHub MCP 获取和提交；本地目录为隔离源快照，没有伪称本地 Git 分支或工作树状态。

## 已实际运行

- Ruff 静态检查及格式检查通过。
- 包内 4 类 JSON Schema、Skill 元数据和本地文档链接检查通过。
- Skill Creator quick_validate.py 通过。
- unittest：81 项，其中 76 项通过、5 项跳过。跳过项是本地缺少真实 Semgrep、POSIX FIFO，以及缺少 Windows symlink 创建权限的 3 项；Windows junction、硬链接、路径/输出边界和进程树终止均实际通过。
- 真实 Gitleaks 8.30.1 集成在合成数据上通过；官方 Windows 发行包 SHA-256 为 d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e，下载时已核对。
- wheel 和 sdist 构建通过；wheel 包含 JSON 规则、4 类 Schema 和 LICENSE/NOTICE；源码包包含 Skill 资源，未发现归档链接或越界路径。
- 新建干净虚拟环境安装 wheel，通过控制台版本入口与包内 12 项规则资源读取，确认未从 editable 源目录导入。

## 使用本工具对自身检查

由干净安装的 CLI 对本项目运行内置检查和真实 Gitleaks。结果：11 项选定定义中，6 项窄检查 PASS，4 项应用控制 UNVERIFIED，1 项 NOT_APPLICABLE，0 项 FAIL/POTENTIAL/ERROR。门禁为 INCOMPLETE，退出码 2，不能描述为整体安全通过。Gitleaks 返回 0，版本 8.30.1，报告不保留原始凭据值或工具输出。

此处 PASS 仅指选定静态模式/配置事实，不是 Web 安全保证。未获得生产、数据库、并发、多实例或真实客户端安全证据。

## CI、来源和剩余限制

Linux/Windows、Python 3.11/3.14 与真实 Semgrep 的远端结果以 [GitHub Actions](https://github.com/QQ595332727/web-security-audit-skill/actions) 的实际运行记录为准；配置文件存在不代表执行通过。本地不声称执行过 Semgrep。

本次不创建 PyPI 发行、GitHub Release、生产部署或全局 Skill 安装。依赖元数据见 [dependencies.md](dependencies.md)，完整限制见 [limitations.md](limitations.md)。未执行外部已知漏洞数据库扫描或独立专业安全认证。

本地验证的 src/scripts/tests 内容清单 SHA-256（按路径排序后序列化其文件 SHA-256）：495b9c5ea6fbb1076496229b4bf716c26fd99064214b6d069a6053ccc5efbae2。测试或代码改动后须重新建立证据，不将此摘要作为数字签名或来源认证。
