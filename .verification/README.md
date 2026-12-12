# 精简验证工程使用指南

本目录与 `scripts/verify.py` 构成 SecOps v1.2 的风险驱动可持续验证工程。核心原则：**先查受影响域 → 按风险分层执行 → 同步增补未覆盖边界 → 以落盘证据为准 → 清理测试残留**。

- **可持续验证技能（SOP）**：[`.verification/SKILL.md`](SKILL.md)
- **功能验证地图（11 大域）**：[`.verification/features.md`](features.md)

## 常用命令

```bash
# 1. 根据代码改动映射受影响域与推荐层级（L5 防漂移）
.venv/bin/python scripts/verify.py check-diff [--files path1,path2]

# 2. 运行时健康检查（L3，四个端口、Python 3.14、Agno SDK、OpenViking、依赖与角色状态）
.venv/bin/python scripts/verify.py doctor

# 3. 按层执行验证（可选 L0 | L1 | L3 | L4 | all）
.venv/bin/python scripts/verify.py run --layer L0
.venv/bin/python scripts/verify.py run --layer L4
.venv/bin/python scripts/verify.py run --layer L1 --group auth,profile,chat,floating-assistant,task,kb-skill,preview,swarms
.venv/bin/python scripts/verify.py run --layer all

# 4. 清理测试产生的 vrf-* 临时数据（Profile/会话/任务/协作任务看板/共享技能/自定义KB/文档），并核对默认 seed 完好
.venv/bin/python scripts/verify.py cleanup
```

## 证据输出

- 每次执行自动落盘至 `artifacts/verify/latest/`（已加入 `.gitignore`，不污染仓库与构建产物）。
- 日志与 JSON 证据均经过脱敏处理，不会写入 `X-Bridge-Token`、`Bearer` 或 `sk-*` 明文凭据。
- 所有自动化创建的临时资源统一使用 `vrf-` 前缀，确保 `cleanup` 可安全回收且不误伤 3 个默认 seed Profile 与 3 个默认 seed 知识库。
