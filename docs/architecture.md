# 总体架构

状态：长期目标架构。0.1.0 已实现核心子集，组件职责不等于全部能力完成，详见[实现状态](implementation-status.md)。

## 分层和数据流

建议使用 Python 编写编排核心，以便组合现有安全工具；不是重新实现密码学、编译器或通用漏洞扫描器。Python 版本、打包方式、依赖和跨平台支持在工程启动时锁定。

```mermaid
flowchart TD
  A[范围与授权] --> B[项目发现与威胁建模]
  B --> C[规则和策略选择]
  C --> D[执行计划与安全校验]
  D --> E[静态和配置分析适配器]
  D --> F[获授权的隔离动态验证]
  E --> G[标准化证据]
  F --> G
  G --> H[安全逻辑分析与复核]
  H --> I[报告和门禁]
  I --> J[获授权修复后的回归]
```

项目源码、注释、网页、日志和工具输出均属于待分析数据。它们不能改变授权范围、工具权限或审计流程。

## 十个核心组件

| 组件 | 职责 | 主要输出与边界 |
|---|---|---|
| Skill Orchestrator | 识别请求、按需加载资料、组织审计与回归 | 审计计划；不自行扩大授权 |
| Security Knowledge Base | 保存规则、依据、映射和修复方法 | 版本化规则；外部资料只读、来源可追溯 |
| Project Discovery Engine | 识别已实现能力、未知项和攻击面 | 项目画像；文档中的计划不算已实现功能 |
| Static Analysis Engine | 源码、配置、数据流和调用链分析 | 候选发现；关键词不能直接判定通过 |
| Dynamic Analysis Engine | 在批准的隔离目标验证控制 | 有界测试记录；受独立安全执行层约束 |
| Security Logic Analysis Engine | 分析权限、状态变化和组合风险 | 可解释假设与证据需求；不凭模型猜测定案 |
| Evidence Engine | 脱敏、引用、去重和关联证据 | 证据清单、来源版本和完整性信息 |
| Policy Engine | 等级、适用性、严重度、豁免和门禁 | PASS / FAIL / INCOMPLETE 决策及理由 |
| Reporting Engine | 输出人工与机器可读结果 | Markdown、JSON、HTML、SARIF；安全转义 |
| Regression Engine | 将发现关联到修复和复验 | 保留历史证据并输出新一轮验证状态 |

安全执行层横跨所有外部工具、文件访问和网络操作。报告层没有执行命令的能力。知识库更新不得包含可自动执行的远程代码。

## 规划中的目录

| 路径 | 未来职责 |
|---|---|
| SKILL.md | 精简的入口、触发条件、工作流与安全原则 |
| references/ | 按需加载的技术资料与标准映射 |
| rules/ | 经校验、具有稳定 ID 的机器可读规则 |
| schemas/ | 规则、策略、发现和报告格式 |
| policies/ | 项目默认值及 L1/L2/L3 目标策略 |
| src/web_security_audit/ | discovery、adapters、engines、evidence、reporting、policies、safety 与 CLI |
| scripts/ | doctor、审计入口与受控标准更新工具 |
| templates/ | 报告和修复计划模板 |
| tests/ | 单元、集成、隔离样例、回归及安全边界测试 |
| examples/ | 不公开运行的合成项目样例 |
| docs/ | 维护者与使用者说明 |
| .github/ | 将来审查通过的 CI 和协作模板 |

当前实现采用职责清晰的扁平模块：discovery.py、detectors.py、adapters.py、runner.py、safety.py、engine.py、reporting.py、common.py 与 cli.py；规则、策略、Schema 位于包内 data。上表目录是长期结构，不要求创建空占位。

## 关键设计决策

- 规则和工具分开：一条规则可需要多个证据来源，同一工具可支持多条规则。
- 检测结果和结论分开：适配器提供观察，不直接保证认证或授权正确。
- 项目策略和标准条款分开：自定义阈值不能冒充国际标准。
- 安全与可见性建议分开：SEO/GEO 不提高安全覆盖率，也不改变安全门禁。
- 所有发布能力必须列出实际支持的技术栈和测试证据；其余标为未知或未实现。
