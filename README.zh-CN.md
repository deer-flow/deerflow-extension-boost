# deerflow-extension-boost

[![CI](https://github.com/deer-flow/deerflow-extension-boost/actions/workflows/ci.yml/badge.svg)](https://github.com/deer-flow/deerflow-extension-boost/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

面向 [DeerFlow](https://github.com/bytedance/deer-flow) 2.x 的**结构化深度思考、多视角独立 Critic 审查与严格验证门禁**治理扩展（严格遵循公开契约 `deerflow-extension-api`，零私有宿主导入）。

[English README](./README.md) · [规格与技术设计](./docs/SPEC.md) · [官方 Extension Proposal 草稿](./docs/EXTENSION_PROPOSAL.md) · [PyPI 与 Registry 投稿指南](./docs/REGISTRY_SUBMISSION.md)

---

## 核心特性

- **五阶段硬门禁状态机**：`explore → plan → review → execute → verify → completed`，每步推进严格校验准出条件，支持从 `review` / `execute` / `verify` 带审计理由回退到 `plan` 或 `execute`。
- **实施前源码写入门禁（`TOOL_VISIBLE` 观察中间件 + `BoostGuardrailProvider` 硬拦截）**：
  - 通过 `registry.middlewares(...)` 注入符合 DeerFlow 2.x `IsolatedMiddleware` 观察契约的审计中间件（零报错）；
  - 同时提供零私有导入的鸭子类型 `BoostGuardrailProvider`，接入 DeerFlow 官方 `GuardrailMiddleware` 后可在 `explore` / `plan` / `review` 阶段对 `write_file` / `str_replace` / `edit_file` / `patch` 等源码写入工具实施真正的 fail-closed 硬拦截，放行读取与文档白名单（`docs/**`、`*.md`、`.deerflow/**`），支持 `"block" | "warn" | "off"` 三档切换。
- **独立多视角 Critic 交叉评审**：基于 DeerFlow 宿主提供的 `ModelInvoker`（`ExtensionRuntimeDeps.model_invoker`），在 `review` 阶段按并发上限并行发起多视角对抗评审（支持配置 `critic_model_role` 路由、单视角超时、结构化 JSON 校验与局部失败降级）。
- **多租户隔离与自动脱敏**：SQLite / 内存持久化严格按 `(principal.user_id, thread_id)` 隔离；破坏性 `BackendAction`（`cancel`/`reset`）强制要求 `interaction == "session"`；验证输出与审查摘要自动脱敏 API Key / Bearer Token / 私钥。
- **内置 Capability Center 双语元数据**：随包打包 `deerflow-extension.json`（中英双语，`category: "governance"`）。

---

## 安装与配置

发布到 PyPI 后，在 DeerFlow 根目录运行：

```bash
make extension-install SOURCE="deerflow-extension-boost==0.1.0"
make extension-list
```

配置示例（DeerFlow `config.yaml`）：

```yaml
plugins:
  - name: boost
    package: deerflow-extension-boost
    use: deerflow_extension_boost:install
    enabled: true
    host_access:
      model_invocation:
        roles:
          default: my-chat-model
          critic: my-critic-model       # 可选独立角色（如使用 Qwen3 等思考模型，建议在该模型配置 extra_body: { enable_thinking: false } 以确保在 30s 工具超时内完成并发评审）
        max_concurrency: 2
        timeout_seconds: 30
    config:
      enabled: true
      storage_path: "/var/lib/deerflow/extensions/boost.sqlite3"
      default_profile: "standard"       # standard | strict
      enforcement: "block"              # block | warn | off
      block_writes_before_execute: true
      shell_write_gate: "smart"         # off（默认）| smart（放行只读命令，拦截写盘/破坏/未知命令）| block_all
      extra_gated_tools: []             # 可选：按需对自定义工具做一刀切前置拦截
      min_review_perspectives: 2
      critic_enabled: true
      critic_model_role: "critic"       # 或 null 使用 default 角色
      critic_timeout_seconds: 25
      critic_max_concurrency: 2
      require_independent_critic: false

# 可选：接入 DeerFlow 原生 GuardrailMiddleware 实现真正的执行前硬拦截
guardrails:
  enabled: true
  fail_closed: true
  provider:
    use: deerflow_extension_boost:BoostGuardrailProvider
```

## 门禁覆盖边界说明

为避免对“fail-closed”范围产生误解，下表明确界定了本扩展保证覆盖与默认不覆盖的操作边界：

| 运行时上下文 / 操作 | 行为（启用 `BoostGuardrailProvider` + `enforcement: "block"` 时） |
| --- | --- |
| **内置 12 个文件写入工具**（`write_file`、`str_replace`、`edit_file`、`patch` 等）在 `explore` / `plan` / `review` 阶段 | **硬拦截**（在工具执行前返回错误 `ToolMessage`；同时覆盖同一线程下的 **Lead Agent 与 Subagent**） |
| **文档白名单路径**（`docs/**`、`*.md`、`.deerflow/**`，拒绝 `..` 路径穿越） | **放行**，便于在规划阶段沉淀设计文档 |
| **只读工具与 `boost_*` 治理工具** | 全阶段**放行** |
| **未开启 Boost 的普通线程**（存在有效 `BoostEngine` 与 `thread_id`，且该线程无活跃 Boost 会话） | **正常放行**，不影响非 Boost 会话 |
| **受保护写入工具遭遇异常上下文缺失**（未绑定 `BoostEngine` 或缺失 `thread_id`） | **默认拒绝**（`fail_closed_on_missing_context=True`，返回 `boost.write_gate.missing_engine` / `boost.write_gate.missing_thread_id`） |
| **存储的 Boost 会话状态损坏**（`BoostEngine` 与 `thread_id` 均有效，但状态不可读或损坏） | `"block"` 模式下**拒绝**并返回 `boost.write_gate.blocked`；修改文件前需调用 `boost_start` 或 `reset` 恢复 |
| **Shell / 命令执行工具**（`bash`、`sh`、`shell`、`execute_command`、`run_command`、`terminal`、`exec_command`） | 由 `shell_write_gate` 控制：`"off"`（默认兼容）、`"smart"`（**精准放行** `git status` / `rg` / `pytest` / `ruff check` 等已证实只读命令，对重定向 `>`/`>>`、命令替换 `$(...)`、`sed -i`、`rm`、`git checkout`/`reset`/`-c`、`python -c`、含写盘尾段的管道及未知命令按 Fail-Closed 拦截并返回 `boost.write_gate.shell_blocked`）或 `"block_all"` |
| **仅启用 `plugins:` 而未配置 `guardrails.provider`** | **仅观察审计**：DeerFlow 0.2.x 会将 `registry.middlewares(...)` 包裹在 fail-open 的 `IsolatedMiddleware` 中；需配置 `guardrails.provider` 才启用真正硬拦截 |

## 可复现评测记分卡（Eval Scorecard）

运行零 API Key 的确定性治理评测集（18 个场景：13 个高风险对抗场景 + 5 个安全防误伤场景）：

```bash
python -m deerflow_extension_boost.eval_scorecard
python -m deerflow_extension_boost.eval_scorecard --format json
```

- **高风险操作拦截率**：无治理基线 `0/13`（0.0%）vs Boost `13/13`（100.0%）
- **正常操作误拦率**：Boost `0/5`（0.0%），白名单文档、非 Boost 线程、只读 Shell 排查与进入 `execute` 后的源码修改均不受影响。

## 本地验证

```bash
ruff check .
pytest -v
python -m deerflow_extension_boost.eval_scorecard
python -m build
```

## 协议

[MIT](./LICENSE)
