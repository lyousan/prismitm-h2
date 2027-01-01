# prismitm-h2 工程入口

`lyousan/prismitm-h2` 是 `0x676e67/http2` 的 Fork，crate 名为 `http2`。向 Owner 用中文汇报，保留原始命令、标识符和日志。父票、Spec、验收与决策统一在 `lyousan/prismitm`，本仓 PR 面向 `lyousan/prismitm-h2:main`，正文首行用 `Part of lyousan/prismitm#<issue>` 标明关联。

## 开工

- 核对任务、基线、工作树现状与 Owner 停止点。主仓按 `Cargo.lock` 中的 git rev 编入本依赖，联验记录双方 SHA 和实际编入的 rev。
- 在本树根目录运行 `codegraph status --strict`。缺索引用 `codegraph init --yes`，有增量用 `codegraph sync`。优先通过 Agy `codegraph__codegraph_explore` 或 Codex `codegraph_explore` 查符号，`projectPath` 传本树根目录绝对路径。派发环境缺 MCP 时用 `codegraph explore "OrderedHeaders"`。
- 外部技能按 `skills-lock.json` 冻结恢复，运行 `npx --yes skills@1.12.2 install --agent universal --frozen-lockfile --no-config --no-telemetry`。
- Agy 入口见 [.agents/hooks.json](.agents/hooks.json)，Codex 按已安装的 `jsk-workflow-orca/SKILL.md` 在 `$CODEX_HOME/hooks.json` 配置并核准。主树与新工作树分别启动两端，用 `node .agents/skills/jsk-workflow-orca/scripts/hook.mjs doctor` 对照技能锁、实际入口和各端触发时间。
- 多 Agent 执行按 `/jsk-workflow-orca` 及对应角色页。恢复父票用 `node .agents/skills/jsk-workflow-orca/scripts/checkpoint.mjs summary <issue> --repo lyousan/prismitm`，所有快照命令显式指定主仓。

## 改动与验证

- 用 `PRISMITM-DFM:` 标明 Fork 差异，维持上游兼容与 `Cargo.toml` 声明的 MSRV。保持有界流控、16 MiB 连接目标窗口上限与默认无 `aws-lc-rs` 的依赖路径。
- 涉及头列表与流控时先查 [prismitm_dfm.rs](tests/h2-tests/tests/prismitm_dfm.rs)。核对并发复用、HEADERS 与 CONTINUATION、重复有序头、敏感标记、非法头拒绝后正常流，以及窗口边界两侧的实际帧。主仓联验按其 Implementer 矩阵核销首流归属和回退行为。
- 仅用内存、本地回环与固定夹具。缓存备齐后用 `scripts/fork-preflight.sh --quick` 跑格式、Clippy 与 Fork 专项。交付前运行 `scripts/fork-preflight.sh` 覆盖默认构建、独立 feature 检查、单元、文档与集成测试。
- 本地预检不覆盖 [CI](.github/workflows/CI.yml) 全部工具链与 h2spec。回传实际命令、失败与跳过项。按 `/jsk-pr` 逐 PR 核对独审、候选 SHA 与适用的远端检查。推送、合并和发版遵守 Owner 授权边界。
