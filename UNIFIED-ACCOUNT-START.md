# Coalesce 统一账户：从哪开始

> **本地开发版**　[当前离线回归](docs/USDC-V2-STATUS.md) `c7eb17f` 通过 381/381 项。先跑[双所资金演练](tools/ua/README.md#从空目录跑通双场所组合预留和回款)，再按[双历史节点说明](tools/ua/README.md#同一演练节点的双历史状态)查看各自进度。`node tools/ua/cli.mjs status hl rehearsal DIR --sync CASH_PINS POLICY_PINS --holds` 显示本地资金高度的占用。将 `hl` 换成 `lighter` 可查另一场所。仅限本机回环，策略同步不触发资金操作。

> 同一 304 条 Lighter 演练资金事件、同一策略头、每轮全新接收目录，按旧新新旧顺序测试。首次追赶旧版 6867、6624 ms，新版 6592、6221 ms。每版仅两次，未复现此前单次变慢，不能断言稳定提速。

> [JSON 报表](tools/ua/README.md#导出-json-报表) 使用 reportType 区分 cash-flow 和 pnl，schemaVersion 为 1，USDC 金额按六位微单位整数字符串读取。单页 `--page` 输出一个对象，`--pages 2` 至 `--pages 4` 输出连续页面数组，一次读取只完整回放一次固定目标历史。每页最多 64 条事件。历史版本 fe5ba82 离线全量回归 376/376 通过。另有两所跨批流水、损益和资金费联合验收 2/2 通过，合计 378 项。运行 `node --test tools/ua/reports.test.mjs` 可复现联合验收。

## 从空目录跑通双场所组合预留和回款

常规生命周期测试会执行下方脚本并自动清理临时账本。可在仓库根目录单独运行 `node --test --test-name-pattern='documented portfolio roundtrip' tools/ua/lifecycle.test.mjs`，检查 HL 第 14 步和 Lighter 第 16 步的独立回放承诺及可用余额。

在仓库根目录执行以下命令。需要 Node 和 Rust，首次构建需备齐锁定依赖。脚本只在独立临时目录中使用本地演练夹具，不接入真实账户。

```bash
cargo build --locked -p minuend-watch
PATH="$PWD/target/debug:$PATH" node tools/ua/examples/portfolio-roundtrip.mjs
```

每次写入都调用原生专用命令，无需手写完整事件。示例从空账本登记模拟资金、BTC 多头与 ETH 空头，预览并确认组合预留。撤销父许可后拆分，只将 ETH 用途入队，取消其余未发送部分，再登记 Core 结果、退款、出场预留和回款。每步都启动新进程回放。输出中金额为微 USDC 整数字符串，最后一行按场所给出临时目录和承诺。

| 场所 | 组合预留 USDC | 退款 USDC | 回款 USDC | 最终可用 USDC | 最终高度 |
| --- | ---: | ---: | ---: | ---: | ---: |
| HL | 3 | 0 | 2 | 3 | 14 |
| Lighter | 3.6 | 0.8 | 1.2 | 1500 | 16 |

最后核对预留与待回款历史、期末承诺及两个市场的仓位。脚本在导出前保存逐步测试承诺，并在独立创世目录执行 verify-history，确认与源端状态一致。期末承诺还须匹配 b585cea 留存的测试向量。这些检查只验证本机回放。示例使用固定的演练许可、回执和风险输入，不能证明外部资产归属、真实成交、到账或链上最终性。

## 确认演练风险预留

从零余额开始，用 [simulate-funding 和 core-result](tools/ua/README.md#演练资金与-core-结果) 分别登记模拟资金和入队后的结果。待退款与回款须独立核销。

在同一个 `minuend-watch v2` 入口，用 `plan-risk` 预览单市场预留，检查后将原请求和预览承诺交给 `reserve-risk`。有 ETH 仓位时使用 `plan-portfolio` 和 `reserve-portfolio`。撤销尚未发送的父许可后，可用 [split-portfolio](tools/ua/README.md#拆分组合预留) 按原分配拆成子预留。可直接用 [单市场操作步骤](tools/ua/README.md#从风险场景规划演练预留) 或 [组合示例](tools/ua/README.md#组合风险预留) 核对写入结果。可用 [revoke-through 和 cancel-unsent](tools/ua/README.md#取消未发送的演练预留) 分两步撤销许可并释放指定的未发送预留。撤销会覆盖所选序号及更早的许可，单独撤销不会释放余额。提回前用 [reserve-withdrawal](tools/ua/README.md#演练出场预留) 预留 Core 余额。用 [queue](tools/ua/README.md#登记演练入队) 登记入场或提回的模拟入队回执。用 [deliver](tools/ua/README.md#登记演练回款和退款) 逐笔登记演练回款或退款。用 [record-fill](tools/ua/README.md#录入全仓演练成交) 逐笔录入 BTC、ETH 全仓演练成交，费用及本地盈亏不进入现金。签名策略与资金演练使用独立历史，提交策略不会执行资金动作。

## 按检查点核对演练账本

运行 `node tools/ua/cli.mjs overview --holds < refs.json` 可同时查看两个场所的未完成请求。按[双场所输入模板](tools/ua/README.md#双场所只读对账)分别指定账户和检查点。同名请求与可用余额均按场所区分。

要从空目录复现双场所对账，在已安装 Rust 和 Node 的项目根目录执行下列命令。用例在临时目录中调用真实 CLI 建立两本演练账本，结束时清理。无需提供账户或密钥。

```sh
node --test --test-name-pattern='overview holds reconcile' tools/ua/reports.test.mjs
```

用例将两边第 64 条事件的总览与首个流水页的期末及第二页的期初核对。自行查询时，按各自场所的流水页 `to` 和 `endPin` 选择同一高度的快照，`previous` 填该高度前一条事件的承诺。若要验证它属于指定目标历史，再用下方 `--at` 从目标头回放到该高度。两边高度相同不表示交易所时间相同。

先按下文构建 minuend-watch 并加入 PATH。在仓库根目录使用同一实例的目录和独立保存的高度、承诺。VENUE 取 hl 或 lighter，TO 是本次固定的查询截止高度。

```sh
# 查看截止高度和期初的未完成请求
node tools/ua/cli.mjs status "$VENUE" rehearsal "$DIR" "$TO" "$TO_PIN" --holds
node tools/ua/cli.mjs status "$VENUE" rehearsal "$DIR" "$TO" "$TO_PIN" --holds --at "$FROM" "$FROM_PIN"
minuend-watch v2 status-at rehearsal "$DIR" "$TO" "$TO_PIN" "$FROM" "$FROM_PIN"
node tools/ua/cli.mjs cash-flow "$VENUE" rehearsal "$DIR" "$FROM" "$FROM_PIN" "$TO" "$TO_PIN" --page
node tools/ua/cli.mjs match-funding "$VENUE" rehearsal "$DIR" "$TO" "$TO_PIN" < funding.json
node tools/ua/cli.mjs pnl "$VENUE" rehearsal "$DIR" "$TO" "$TO_PIN" < pnl.json
```

[流水续页](tools/ua/README.md#区间资金流水)每页最多返回 64 条事件。连续读取时可将命令末尾的 `--page` 换成 `--pages 3`。用最后一页的 next 数组作为 DIR 后的参数，直到 null。不要更换目标头，底层仍需完整回放。资金费使用 reports 和可选 checkpoints，损益使用 fills、funding 和可选 checkpoints。[输入格式](tools/ua/README.md#历史损益与费用汇总)按场所区分账户字段。外部时间对应关系和 Lighter 费用单位未核实，报告不能用于入账。

> 996bc25 定向通过 15 项（Lighter 适配器 11 项、成交报告和对账 4 项）。[官方 SDK](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/lighter/models/trade.py) 分列交易费与集成方费用。[开发网 ETH 样本](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/recentTrades?market_id=0&limit=10) 未给出费用或已实现盈亏。费用单位、成本法、盈亏扣费与舍入规则仍未核实，不将报告折算入账。
>
> **历史版本 2e36dcf 离线回归 374/374 通过。** Rust 工作区 242 项，Node 114 项，实验 Oscript 18 项。已包含 Lighter 分列交易费与集成方费用的 CLI 用例。 [双历史节点](tools/ua/README.md#同时跟随演练资金与签名策略)可用 `serve-node` 和 `follow-node` 各启动一个进程。三进程联测中，主来源停止后，接收端按本地资金、策略两份检查点分别切换到备用来源。两边都到目标，`status` 才报告 `caught-up`。跨主机传输、外部独立到账证明、账户归属及链上最终性仍未验证。见[回归记录](docs/USDC-V2-STATUS.md)。
>
> HL 离线演练使用 debug 版原生 CLI，一次模拟入金加 32 条 BTC 成交。高度 32→33 的事件包为 439 字节，三次导入耗时的中位数从 118.12 ms 降至 93.52 ms。计时含进程启动，未计网络与 Node 服务。仍需逐高度预检，接收端快照逻辑读取量按文件大小和读取路径核算为 225075 字节。

> HL 和 Lighter 均支持 BTC/ETH 分市场成交回放、场所内组合预留及只读成交和资金对账。PR #62 已合入 main，后续本地迭代以当前工作副本或相应 Git 备份为准。下方阶段一分支和 main 描述仅记录 2026-12-20 的研究基线。
>
> 在仓库根目录运行 Rust 和 Node 回归。实验 AA 另按下方固定依赖说明复现。
>
> ```sh
> cargo build --locked -p minuend-watch
> export PATH="$PWD/target/debug:$PATH"
> cargo test --workspace --locked
> node --test --test-concurrency=1 tools/ua/*.test.mjs obyte-local/test_usdc_v2.js
> ```
>
> 完整运行参数见 [真实入口与演练](tools/ua/README.md)，实验 AA 的固定依赖见 [离线复现](obyte-local/experimental/README.md)。不得使用真实资金、私钥或部署；最终准入条件见 [当前状态](docs/USDC-V2-STATUS.md)。

## 本机启动与切换

在仓库根目录完成上面的构建，并在各终端把 target/debug 加入 PATH。先为同一场所的三个独立目录分别初始化 rehearsal 和 signed，准备各自留存的两份逐高度承诺。来源必须具有目标历史。不要从收到的事件推导期望承诺。下面每条常驻命令各占一个终端。

```sh
node tools/ua/cli.mjs serve-node PRIMARY primary-funds.json primary-policy.json 43125 43126
node tools/ua/cli.mjs serve-node BACKUP backup-funds.json backup-policy.json 43127 43128
node tools/ua/cli.mjs follow-node DEST funds.json policy.json 43125 43126 43127 43128
```

在另一终端使用 `node tools/ua/cli.mjs status hl rehearsal DEST --sync funds.json policy.json`。Lighter 使用自己的目录和文件，并将 hl 改为 lighter。用 Ctrl+C 停止主来源，独立追加接收端目标，观察 failover 和两侧进度。最后正常停止其余进程。仅需单来源时省略备用命令及接收端最后一对端口。详见[三进程操作](tools/ua/README.md#配置备用来源)。

[账户设计](UNIFIED-ACCOUNT.md) · 研究基线：[unified-account-phase1](https://github.com/lhxmall/coalesce/tree/unified-account-phase1)（`6537a502`）· 2026-12-20

**第一件事：让一笔 USDC 从用户的智能账户进场，再退回同一个账户，账上始终只有一份钱。** 先改账本，再在 Hyperliquid（HL）和 Lighter 分别做这个实验。能进不能出，就先不做自动开仓；两端都能进出，也不等于能跨链共用保证金。

## 1. 选择复现版本

本页开头的[双所演练](tools/ua/README.md#从空目录跑通双场所组合预留和回款)使用本地开发版。若从包含 `8957c2d` 的完整备份恢复，请在解压目录执行 `git clone -b local/offline-v4-replay ./Coalesce.bundle coalesce-v2`，再进入 `coalesce-v2`。下面的公开分支和研究基线均不保证包含这些新命令。

### 已公开的早期 V2 分支

在另一空目录中获取早期版本，按该版本的 [CLI 指南](https://github.com/lhxmall/coalesce/blob/dev/usdc-v2-hl-lighter/tools/ua/README.md) 操作。

```sh
git clone --recurse-submodules --branch dev/usdc-v2-hl-lighter https://github.com/lhxmall/coalesce.git coalesce-v2
cd coalesce-v2
```

### 阶段一研究基线（历史步骤）

研究起点当时的 `main` 保留原永续交易所实现。后续 `main` 已通过 [PR #62](https://github.com/lhxmall/coalesce/pull/62) 纳入早期 V2。统一账户研究分支已经移除原生订单簿，有签名意图、执行器押金和场所报告，但还有借贷，0 号资产仍是 Obyte 原生币。下面的路径和检查命令均指研究分支，不是 `main`。

在自己的 GitHub 仓库开发，**建分支，不用 Fork**。下面在新目录复现基线，不改现有工作区。用装有 Rust stable、Node.js 20 和原生编译工具的 Linux 环境跑 AA 测试。

```sh
git clone --recurse-submodules --branch unified-account-phase1 https://github.com/lhxmall/coalesce.git coalesce-v2
cd coalesce-v2
git switch -c unified-account-v2 6537a502
cargo test --workspace
npm install --prefix vendor/aa-testkit --no-audit --no-fund
npm install --prefix obyte-local --no-audit --no-fund
node obyte-local/aa_plan.js --check
node obyte-local/test_dispute_risk_math.js
node obyte-local/test_dispute_risk_aa.js
```

首个改动通过验收并提交后，执行 `git push -u origin unified-account-v2`。先对照 `unified-account-phase1` 审查增量，不把整条研究线顺带合入 `main`。

其他账号需要独立副本时，才在 [GitHub 点 Fork](https://docs.github.com/zh/pull-requests/collaborating-with-pull-requests/working-with-forks/fork-a-repo)，选不同的所有者，取消「只复制默认分支」，从副本里的 `unified-account-phase1` 开发。若只复制了 `main`，可在副本的本地仓库执行 `git fetch https://github.com/lhxmall/coalesce.git refs/heads/unified-account-phase1`，再从 `6537a502` 建分支。

**本地 EVM fork 是另一件事。** 它能用来测授权、限额和重复提交；复制 EVM 状态不会让另一侧 Core 替你撮合、清算或退款。涉及 Core 的验收必须有对应网络的真实结果。

## 2. 首个代码改动：无借贷的 USDC 账本

先用隔离的新创世状态，外部入金默认关闭。不要把旧快照、保险金或旧提款证明按新单位解释。按下表一起改执行、证明和验收，不能只删前端入口。

| 范围 | 需要改什么 | 验收时故意做错什么 |
| --- | --- | --- |
| `minuend-types/src/asset.rs`、`minuend-state/src/lib.rs` | `AssetId(0)` 表示 USDC，账本按 6 位小数记整数。区分网络、代币合约、托管位置和收款账户。创世保险余额从零开始，实收再记 | 旧 `INSURANCE_SEED` 会预记 10,000 个单位；在无入金的新账本中不得出现这笔 USDC |
| `minuend-dag`、`minuend-exec`、`minuend-state/src/lending.rs`、快照和回放 | 删除借还、存取借贷池、份额、利息、授信及对应状态。升级编码、签名域和快照版本，旧操作编号不挪作新义 | 用旧签名重放，或把旧的还款触发器当作卖出授权，均须拒绝 |
| `minuend-account`、`minuend-state/src/{risk,liquidation,trigger}.rs` | 抵押品设置折价、个人及总量上限。触发器 kind 0 改为折算。按预言机价估算所需卖量，约束成交价与费用，只按实收 USDC 补缺口 | 报价过期、无人接单、部分成交或抵押不足时，不凭报价增发 USDC，不记用户负债，不把缺口报成已补齐 |
| `minuend-settle/src/{deposit_verify,frame}.rs`、`minuend-watch/src/prove_risk.rs`、`obyte-local/` | 旧 `aa_unit` 不能证明 EVM 入金。同步修改见证树、允许变动的行、争议谓词、地址依赖、夹具及发布脚本 | 错链、错币、错账户、重复事件、伪造回款、篡改未授权余额均不得通过。诚实批次不得被误罚 |

表内 Rust 路径相对 `crates/`。精度相同不代表资产相同。旧字段 `haircut_bps` 表示**扣掉**的比例；若试验取 BTC 计值 50%、ETH 计值 65%，字段分别为 `5000`、`3500`。这是测试向量，不是主网参数。首轮只开 USDC；其他抵押品还需确定可验证的成交对手、滑点上限和不足额处置。

删除的是借贷 `pool/loan/lp/cl` 行及相关规则，不是提交者保证金池，也不是资产供应量校验。逐项复核 `hloan`、借还与份额、期末计息、清算和 `frame/fend`，同步更新 `aa_plan.js`。**先量复杂度再加谓词**，逐个记录变更前后 `complexity / ops`；上限为 100 / 2,000，仓库脚本在剩余不足 150 ops 时也返回非零。

```sh
node obyte-local/tools/check_aa_complexity.js obyte-local/agents/*.aa
```

首个改动验收：重跑第 1 节的 Rust、AA 地址、数学和风险争议检查，补跑 `node obyte-local/test_settlement_aa.js` 与 `node obyte-local/test_vault_withdraw_aa.js`，附上复杂度差异。研究分支的 [CI](https://github.com/lhxmall/coalesce/blob/unified-account-phase1/.github/workflows/ci.yml) 没覆盖全部风险 AA；仅看 `main` 的 CI 不能验收这次改造。

## 3. 第一次实测：先收回钱，再开仓

注册时由用户签名绑定 Coalesce 身份、网络和各自的专属智能账户，不由节点生成并保管一把万能私钥。测试账户只允许向绑定的场所入金、按限价和数量交易、只减仓及原路提回。验证签名时绑定链、合约、账户、动作、金额上限、截止时间与一次性序号。用另一个执行器重复提交、修改收款人或在撤权后提交，合约都必须拒绝。

### 只读调查结果

下面是测试环境的一次采样，不是部署或交易记录。两端分别准备测试币和 gas，启动前重读链 ID、合约、市场和精度。**不要把主网资金转到这些地址。**

| 项目 | HyperEVM 测试网 | Lighter EVM 开发网 |
| --- | --- | --- |
| EVM RPC / 实测链 ID | `https://rpc.hyperliquid-testnet.xyz/evm` / `998` | `https://evm-rpc.devnet.lighterevm.axiom.xyz` / `19529` |
| 测试 USDC / 实测 `decimals()` | [Circle](https://developers.circle.com/stablecoins/usdc-contract-addresses) `0x2B3370eE501B4a559b57D449569354196457D8Ab` / 6 | [资产表](https://docs.lighter.xyz/evm/interop/tokens/token-transfers) `0x10846f5B52bf7962FaBAC54EbBf981A03acdBE1a` / 6 |
| 资金与交易入口 | [CoreDepositWallet](https://developers.circle.com/cctp/references/hypercore-contract-addresses) 与 [CoreWriter](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore) 均查到合约代码 | [EvmInteropManager 与 EvmToCoreEntrypoint](https://docs.lighter.xyz/evm/chain-info) 均查到合约代码；Core 链 ID 为 `300`，不是 EVM 链 ID |
| BTC 永续 | 测试网 `/info` 的 `meta` 返回索引 `3`，`l2Book` 买卖两侧各返回 20 档 | [市场 1](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/orderBookDetails?market_id=1) 为 active，但[盘口](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/orderBookOrders?market_id=1&limit=10)买卖均为 0 |

市场编号不是跨网常量。Lighter [开发网有过重置](https://docs.lighter.xyz/evm/changelog)，不能只凭链 ID 复用旧账户、合约或请求号。无对手盘时可以验收资金往返、挂单与撤单；成交、补仓后风险变化、只减仓平仓仍算**未验证**。

### HL：从同地址往返开始

1. 用智能账户限额授权 [CoreDepositWallet](https://developers.circle.com/cctp/references/coredepositwallet-contract-interface)，调用 `deposit(amount, 0)` 存到默认永续账户。**不要直接转币到合约地址**，那不会触发入账。核对同地址的 HyperCore 余额；[Core 余额是协议记账](https://developers.circle.com/cctp/concepts/cctp-on-hypercore)，不再叠加钱包已转出的 USDC。
2. 先验证无仓回款。Circle 的 [sendAsset 示例](https://developers.circle.com/cctp/howtos/withdraw-usdc-from-hypercore-to-hyperevm)用私钥签名，只能提回 HyperEVM 同地址。智能账户须另测 `CoreWriter` 动作 13 经 USDC 系统地址回款；用普通钱包跑通不能证明合约可退出。核对 Core 扣减与本账户实际收款。
3. 再入金，等账户在[后续区块](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interaction-timings)已存在，再发带唯一 `cloid` 的限价单。查订单、成交及仓位；加一笔本地 USDC，查权益和维持要求，再用 `reduceOnly` 减仓、平仓、提回。入队不是成交，同块首次入金并下单不能作为成功路径。

### Lighter：分开核对受理、入账和退款

1. 核对 `getAssetConfig(3)` 中的 EVM 代币和 `tickSize`。由专属账户调用 [`sendToCore`](https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core)，收款人填自己，`isL1Account=false`、`Perps=0`。首笔入金后按 [EVM 域和地址](https://docs.lighter.xyz/evm/interop/accounts)核对主账户 `accountIndex`；同地址的 L1 账户不是它。
2. 保存 `reqId`，在后续区块用 [`READ_CORE`](https://docs.lighter.xyz/evm/interop/message-passing/evm-and-core) 读结果。`0` 可能待处理或编号不存在，`2` 是失败，`1` 仍须读 `acceptedAmount`。按 EVM 最小单位计算：实收 = `acceptedAmount × tickSize`，应退 = 发送量 − 实收。退款归 `to`，不一定归付款人；另查退款投递，失败不会自动重试，可能永久损失。
3. 先由智能账户调用 `sendToEvm` 原路小额提回。Core 成功只表示已安排转出，必须再查 EVM 投递回执和余额。随后用 `createOrder` 验证限价单；按返回的 `orderIndex` 追踪实际成交，复测二次入金、只减仓和平仓。同笔 EVM 交易内多个请求也可能分别成功或失败。

## 4. 什么时候才算联合账户

每次实验保留网络与部署版本、账户、意图和预留编号、交易哈希与事件序号、Core 请求和订单号、前后余额、成交、费用、退款及对应区块。独立复算，不能把执行器的 `VenueReport` 或一次 RPC 查询当成可由 Obyte 裁决的外部证明。现有 F6 能检查报告是否越过意图，不能证明场所真实成交。

| 验收场景 | 必须能复算的结果 |
| --- | --- |
| 2,000 USDC 备用金，两边各请求 1,500 | 第一笔锁定后只剩 500 可用，第二笔不得再完整预留。超时不解锁；只有可验证的失败且排除迟到交付后才释放 |
| 锁定 1,500，实收 1,200，应退 300，忽略手续费 | 500 可用 + 1,200 目标入账 + 300 待退 = 2,000。退款到指定账户才恢复可用；重复、乱序回执不重复记账。投递失败记损失，不当作到账 |
| HL 盈利，Lighter 贴近清算，两边都无可提资金 | 停止增险，按授权先减危险腿，再按实际成交调整另一腿。浮盈、锁款和在途资产都不能直接算作目标场所保证金 |
| 一腿成交，另一腿失败或数据过期 | 按真实敞口重算，撤掉未成交的增险单。不可证明的正权益按零，保留已知短缺。新增风险须逐清算单元满足权益 ≥ 1.5 × 维持要求；任一腿清算加罚金后组合健康度仍 ≥ 1 才考虑对冲抵扣 |

**最后才接双链流动性池。** 先验证两端能互验最终锁款、交付和不可再交付的失败，且交付与退款互斥。再允许目标池用本地库存交付到用户受限智能账户；交付到账和后续入场补仓分开验收，避免把场所退款误当成退回 LP。仅按已交付部分结算费用，不给用户授信。证明路径、压力测试参数或退出机制未通过时，只开放已验证的单场所功能。
