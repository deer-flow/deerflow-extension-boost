# deerflow-extension-boost 开发与维护约定

本项目为面向真实 DeerFlow 2.x 用户的独立 Python 扩展包，托管于 `deer-flow/deerflow-extension-boost`。开发与维护应遵循本仓库规格、测试、静态检查及 DeerFlow 公开扩展契约。

## 1. 权威规格与设计路径

- 权威规格、设计与验收清单：`docs/SPEC.md`
- 官方 Extension Proposal 与 Registry 投稿材料：`docs/EXTENSION_PROPOSAL.md`、`docs/REGISTRY_SUBMISSION.md`

## 2. 本地安装、检查、测试与构建命令

```powershell
# 创建虚拟环境并安装开发依赖
python -m venv .venv
.\.venv\Scripts\pip install -e ".[dev]"

# 代码静态检查与格式检查
.\.venv\Scripts\ruff check .

# 单元测试与宿主契约集成测试
.\.venv\Scripts\pytest -v

# 构建源码包与 wheel 产物
.\.venv\Scripts\python -m build
```

## 3. 强契约约束（DeerFlow 官方要求）

- 仅依赖公开契约包 `deerflow-extension-api>=0.2.7,<0.3`，**严禁导入任何 `deerflow.*` 或 `app.*` 私有模块**。
- 状态持久化按 `(owner, thread_id)` 严格隔离，SQL 全参数化防注入，输出统一截断（遵守 DeerFlow 64 KiB Tool 输出上限）并自动脱敏敏感凭证。
- 包含包内 `deerflow_extension_boost/deerflow-extension.json` 并在 wheel 中完整打包。

## 4. 发布审批与恢复入口

- 发布渠道：官方扩展仓库 (`deer-flow/deerflow-extension-boost`) → 通过 `v*` tag 触发组织 `release.yml`（OIDC Trusted Publishing）自动发布 PyPI (`deerflow-extension-boost`) 与 GitHub Release → `deer-flow/deer-flow-registry` Marketplace PR。
- 紧急止损与恢复：
  1. 部署侧：在扩展配置中设置 `enforcement: "off"` 或 `enabled: false` 并重启 Gateway。
  2. 发布侧：在 PyPI yank 问题版本并发布修复版本，供用户 `make extension-upgrade` 升级。
