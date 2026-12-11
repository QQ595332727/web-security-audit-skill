# 安装与验证

0.1.0 提供 Python CLI 与仓库形式的 Agent Skill，尚未发布到 PyPI 或创建软件 Release。不要安装名称相同但来源未核实的外部软件包。

## Python CLI

在从本仓库获得的、已核对修订的代码目录中使用 Python 3.11+ 创建独立环境，然后安装：

```text
python -m venv .venv
python -m pip install -c requirements-dev.lock .
web-security-audit --version
web-security-audit doctor
```

第二步及后续命令应使用所创建环境中的 Python/CLI。Windows 可使用 .venv\Scripts\python.exe；Linux/macOS 为 .venv/bin/python。也可以按 Python 平台说明激活环境后执行。约束文件固定已测试依赖；安装工具自身时可能从 PyPI 下载依赖，审计目标时不会自动安装任何工具。

从本项目自行构建且核对来源的 wheel 也可安装。Python 包安装不会自动写入 Codex 或 Claude 的 Skill 目录。

## Agent Skill

将经过审查的仓库资源放进下列名称为 web-security-audit-skill 的文件夹，保留 SKILL.md、references、docs、scripts、src、pyproject.toml、许可证和依赖约束等相对结构。不要复制 .venv、构建缓存或审计报告。先给选择的 Python 环境安装该包，然后在 Agent 中验证 Skill 发现和调用。

| 客户端 | 用户范围 | 项目范围 |
|---|---|---|
| Codex | ~/.agents/skills/web-security-audit-skill/ | .agents/skills/web-security-audit-skill/ |
| Claude Code | ~/.claude/skills/web-security-audit-skill/ | .claude/skills/web-security-audit-skill/ |

依据：[Codex](https://developers.openai.com/codex/skills/)和 [Claude Code](https://code.claude.com/docs/en/skills) 的本地 Skill 约定，核查日期 2026-12-11。云会话不一定读取用户机器目录；其他 Agent 须单独确认发现和执行方式。

辅助入口 scripts/audit.py 接受和 CLI 相同的参数；scripts/doctor.py 转入 doctor。缺失依赖时返回明确错误。Skill 内容通过自动格式和相对链接检查；实际目标 Agent 的完整行为验收仍需在使用环境中进行，不宣称所有客户端已验收。

本次实现没有自动全局安装 Skill，没有覆盖现有目录，也没有发布 Python 包。全局安装不赋予对所有项目的网络测试、上传或修复权限。

## 开发与构建

```text
python -m pip install -r requirements-dev.lock
python -m pip install --no-build-isolation --no-deps -e .
python -m unittest discover -s tests -v
python -m ruff check .
python -m ruff format --check .
python scripts/check_project.py
python -m build --no-isolation
```

构建产物是本地文件，不代表已在 PyPI 或 GitHub Release 发布。当前操作系统和工具运行证据见[实现状态](implementation-status.md)。
