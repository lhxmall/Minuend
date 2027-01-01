# Coalesce 统一账户：从哪开始

> **2026-12-27：开发检查点而非主网验收。** 当前分支为 `dev/usdc-v2-hl-lighter`，基于 6537a502 并整合原设计文档。已经有真实 V2 原生运行入口；模拟仅提供测试事件。下文原始启动步骤保留为阶段一研究基线记录，不是当前分支的最新运行说明。
>
> 从当前分支复现离线测试：
>
> ```sh
> git clone --recurse-submodules --branch dev/usdc-v2-hl-lighter https://github.com/lhxmall/coalesce.git coalesce-v2
> cd coalesce-v2
> cargo test --locked -p minuend-usdc-v2
> node --test tools/ua/*.test.mjs obyte-local/test_usdc_v2.js
> ```
>
> 完整运行参数见 [真实入口与演练](tools/ua/README.md)，实验 AA 的固定依赖见 [离线复现](obyte-local/experimental/README.md)。不得使用真实资金、私钥或部署；最终准入条件见 [当前状态](docs/USDC-V2-STATUS.md)。

[账户设计](UNIFIED-ACCOUNT.md) · 研究基线：[unified-account-phase1](https://github.com/lhxmall/coalesce/tree/unified-account-phase1)（`6537a502`）· 2026-12-20

**第一件事：让一笔 USDC 从用户的智能账户进场，再退回同一个账户，账上始终只有一份钱。** 先改账本，再在 Hyperliquid（HL）和 Lighter 分别做这个实验。能进不能出，就先不做自动开仓；两端都能进出，也不等于能跨链共用保证金。

## 1. 从哪个分支开始

`main` 保留原永续交易所实现。统一账户研究分支已经移除原生订单簿，有签名意图、执行器押金和场所报告，但还有借贷，0 号资产仍是 Obyte 原生币。下面的路径和检查命令均指研究分支，不是 `main`。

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
