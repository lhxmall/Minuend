# Coalesce 本地开发交接

## 从哪里继续

本次核对的 [GitHub main](https://github.com/lhxmall/coalesce/commit/e21b31f5c574f6883bf5fd8f73a9a8cef167812f) 为 `e21b31f`，是开发分支 `local/offline-v4-replay` 的祖先。业务版本 `7bab3a1` 与品牌分支 `local/brand66-docs`（`edf7ece`）在本地合入 `e1d326b`，仅补齐入门指南中的版本选择和克隆说明。未操作远端 PR #66。外部名称为 Coalesce，内部 minuend 命令、crate、签名域与历史格式保持兼容。

在备份解压目录执行以下命令。新克隆的 origin 指向本地 bundle。发布前另行核对 GitHub 最新基线和 PR 差异，只提交仓库内容，勿提交备份、日志、测试目录或本地配置。

```sh
git clone -b local/offline-v4-replay ./Coalesce.bundle coalesce-v2
cd coalesce-v2
git bundle verify ../Coalesce.bundle
git merge-base --is-ancestor e21b31f HEAD
git merge-base --is-ancestor edf7ece HEAD
git status --short
```

## 离线复现

交接环境为 Rust/Cargo 1.101.0、Node 24.24.0、solc-js 0.8.30。首次安装需要正常依赖源或已有缓存。遵循 Cargo.lock 和 contracts/package-lock.json。以下从仓库根运行，不需要钱包。

```sh
cargo build --locked -p minuend-watch
export PATH="$PWD/target/debug:$PATH"
cargo test --locked -p minuend-usdc-v2
node --test --test-concurrency=1 tools/ua/cli.test.mjs tools/ua/receipt.test.mjs tools/ua/reports.test.mjs
node --test tools/ua/lifecycle.test.mjs
node tools/ua/examples/portfolio-roundtrip.mjs
(cd contracts && npm ci --ignore-scripts --no-audit --no-fund && npm run build && npm test)
node contracts/test/panel.mjs
```

双所脚本用原生 Rust 持久化和重放。账户、许可、成交、入队和回款材料均为演练输入。HL 在高度 14 回到 3 USDC，Lighter 在高度 16 回到 1500 USDC。两所的余额和风险各自独立。双历史节点的资金事件和签名策略分别检查承诺，仅验收本机回环追赶、重启及切源。详见[操作指南](../tools/ua/README.md)和[合约说明](../contracts/README.md)。

## 目标架构与当前边界

用户钱包签署具体操作，DAG 节点各自垫付 Gas，在 HyperEVM 或 Lighter EVM 竞速。每条链有独立金库，源链按请求动态锁款，无固定配额、共享保证金或 Arbitrum 中转。适配器独立执行，目标链确认首次有效执行。当前内存 EVM 只记录首位有效提交者，金库没有外发，记录后仍允许原所有者撤销未发送预留。

DAG 的局部确定性回放只用于复现候选。目标是每小时提交 Rollup 候选，由 Obyte 主网稳定顺序及 AA 规则定序、挑战与结算。EVM 竞速只决定外部执行，侧链不设独立全局主顺序，不新增验证者投票或可信见证者。

## UI 接口与后续任务

- **P0 用户授权**　`status hl rehearsal DIR HEIGHT PIN --preview ID`（也可用 lighter）提供 funding-intent-preview v1，仅限未入队的 to_core。amountE6 为微 USDC 整数字符串。vault、deadline 为 null，钱包授权缺失。V4 只签限额和撤权。先定义同一用户可核验的预留、链、金库、操作、金额及期限绑定，再联测原生执行和合约。预览不可签发或提交。
- **P0 交付与结算**　先区分锁定、发送和取消，再接通两所原生 EVM 到 Core。独立核实账户归属、最终根、事件包含、部分实收及原账户退款。API、EVM 请求成功和未认证提款消息均不入账。权威 AA、争议数据可用性和生产最终性仍缺失。见[证据清单](../tools/ua/EXTERNAL-EVIDENCE.md)。
- **P1 前端和节点**　独立 [coalesce-ui](https://github.com/lhxmall/coalesce-ui) v0.3 已消费 `match-transfer ... --local-evm` 的 transfer-execution v1（PR #3 已合并，16 项前端测试通过；真实浏览器与钱包联测未完成）。接下来可接 funding-intent-preview v1。分栏显示 transfer 与 localEvm，保留 unlinked、零信用、未核验标志。用 overview --holds 展示场所占用，勿合计重复金额。后续在隔离环境验收跨主机恢复。未部署、未广播、未使用真实资金。

## 验收记录

- `c7eb17f` 最近一次历史全量 381/381，含 Rust 242、适配器 26、余额 6、CLI 等 29、Runtime 60、Oscript 18。见[状态记录](USDC-V2-STATUS.md)。
- `edd658c` 定向 45 项，`1fb78b2` 定向 41 项并通过双所面板，`7bab3a1` 预览生命周期 2/2。各次覆盖有重叠，不累加。
- 本地整合版 `e1d326b` 首轮定向 53/54。Rust USDC 18/18、Node CLI 与报告 14/14、内存 EVM 4/4、生命周期 17/18。Solidity 构建和双所 panel 脚本成功。HL BTC 成交回放在 lifecycle.test.mjs 第 537 行测试非法参数时，子进程输入管道报 EPIPE，整组退出 1。保持代码和断言原样单独复测 1/1 通过，间歇失败未修复。建议下一步对照同文件已有文件描述符输入处理修复测试传参，再跑全量。
- 本轮未重跑工作区全部包、其他适配器、Runtime 或实验 Oscript。后续运行 `cargo test --workspace --locked`、`node --test --test-concurrency=1 tools/ua/*.test.mjs`，另按 [Oscript 说明](../obyte-local/experimental/README.md) 配置隔离依赖，单独复验合约及面板。生产路径未验收。

### 发布收尾复测

交接后针对已记录的 HL 测试输入管道 EPIPE，将非法参数拒绝场景的原始 JSON 改由文件描述符提供；原业务代码、拒绝断言及返回状态不变。双所 BTC 定向 2/2，随后完整 `tools/ua/lifecycle.test.mjs` 串行复跑 18/18，无失败。此前完整工作区 381/381 的历史检查点仍不等于当前版本全量验收。主网资金操作仍关闭。

GitHub #64（setup-node v7）已独立合入主干，发布也保留该依赖更新。历史 #48/#49/#50 的提交均包含在仍保留的 #51 分支中，重复 PR 已关闭；#47 和 #32 为未完成核验的真实待办，不因本地交接而关闭。界面独立仓库 #3 已合并。

GitHub PR #67 首轮 lint 报告 Rust 格式差异。发布收尾使用官方 Rust 1.101.0 rustfmt/clippy（组件 SHA256 校验），仅格式化两个 Rust 文件；本地 `cargo fmt --all -- --check` 和 `cargo clippy --workspace --all-targets -- -D warnings` 均通过。合并仍以 GitHub 最新必需检查结果为准。
