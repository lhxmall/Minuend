# Coalesce 文档导航

> **本地开发版**　[当前离线回归](USDC-V2-STATUS.md) `c7eb17f` 通过 381/381 项。先跑[双所资金演练](../tools/ua/README.md#从空目录跑通双场所组合预留和回款)，再按[双历史节点说明](../tools/ua/README.md#同一演练节点的双历史状态)查看各自进度。`node tools/ua/cli.mjs status hl rehearsal DIR --sync CASH_PINS POLICY_PINS --holds` 显示本地资金高度的占用。将 `hl` 换成 `lighter` 可查另一场所。仅限本机回环，策略同步不触发资金操作。

> [JSON 报表](../tools/ua/README.md#导出-json-报表) 使用 reportType 区分 cash-flow 和 pnl，schemaVersion 为 1，USDC 金额按六位微单位整数字符串读取。单页 `--page` 输出一个对象，`--pages 2` 至 `--pages 4` 输出连续页面数组，一次读取只完整回放一次固定目标历史。每页最多 64 条事件。历史版本 fe5ba82 离线全量回归 376/376 通过。另有两所跨批流水、损益和资金费联合验收 2/2 通过，合计 378 项。运行 `node --test tools/ua/reports.test.mjs` 可复现联合验收。

## 只读报表导航

| 核对目标 | 入口 | 范围 |
| --- | --- | --- |
| 期初、期间和期末现金 | [cash-flow](../tools/ua/README.md#区间资金流水) | 单一演练实例，按高度区间分页，每页最多 64 条，一次可读取最多四页，共用一次完整回放 |
| 已实现盈亏与费用 | [pnl](../tools/ua/README.md#历史损益与费用汇总) | 按场所、BTC 和 ETH 列出本地 FIFO、可比费用差额和资金费报告小计 |
| 资金费与历史仓位 | [match-funding 和 status-at](../tools/ua/README.md#永续资金费与指定快照的仓位对照) | 每条报告可指定高度与承诺，外部时间映射未验证 |

本地回放不能证明外部结算。Lighter 交易费、集成方费用和资金费的金额单位仍未核实，保留原值。见[当前验收记录](USDC-V2-STATUS.md)。

> 996bc25 定向通过 15 项（Lighter 适配器 11 项、成交报告和对账 4 项）。[官方 SDK](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/lighter/models/trade.py) 分列交易费与集成方费用。[开发网 ETH 样本](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/recentTrades?market_id=0&limit=10) 未给出费用或已实现盈亏。费用单位、成本法、盈亏扣费与舍入规则仍未核实，不将报告折算入账。
>
> **历史版本 2e36dcf 离线回归 374/374 通过。** Rust 工作区 242 项，Node 114 项，实验 Oscript 18 项。已包含 Lighter 分列交易费与集成方费用的 CLI 用例。 [双历史节点](../tools/ua/README.md#同时跟随演练资金与签名策略)可用 `serve-node` 和 `follow-node` 各启动一个进程。三进程联测中，主来源停止后，接收端按本地资金、策略两份检查点分别切换到备用来源。两边都到目标，`status` 才报告 `caught-up`。跨主机传输、外部独立到账证明、账户归属及链上最终性仍未验证。见[回归记录](USDC-V2-STATUS.md)。

当前开发分支基于统一账户第一阶段，新增独立 USDC V2 账本。以下区分目标、真实实现、模拟验收和历史机制。

| 文档 | 适用范围 |
| --- | --- |
| [USDC V2 当前状态](USDC-V2-STATUS.md) | 开发检查点、验收矩阵、抗量子迁移与安全门槛 |
| [统一账户设计](../UNIFIED-ACCOUNT.md) | V2 目标架构、资金归属、HL/Lighter 优先 |
| [启动与验收](../UNIFIED-ACCOUNT-START.md) | 当前离线启动入口和历史基线步骤 |
| [运行与复现](../tools/ua/README.md) | status、overview、risk、plan-risk、portfolio-risk、plan-portfolio、match-fills、match-transfer 与签名快照 |
| [演练资金历史](../tools/ua/README.md#本机演练资金追赶) | export-history、verify-history、import-history 和 catch-up-history，仅限 rehearsal |
| [双历史节点](../tools/ua/README.md#同时跟随演练资金与签名策略) | serve-node、follow-node、双历史 status 和[三进程来源切换](../tools/ua/README.md#配置备用来源) |
| [单独跟随策略](../tools/ua/README.md#持续跟随本机历史) | serve-local、follow-local、[sync-status 与离线重连](../tools/ua/README.md#查询和判断同步状态) |
| [盈亏来源](../tools/ua/README.md#场所报告与本地计算) | 本地 FIFO、未验证场所报告及费用口径 |
| [外部证据](../tools/ua/EXTERNAL-EVIDENCE.md) | 未接通的独立到账证明 |
| [USDC 授权](USDC-AUTHORIZATION.md) | 签名域、角色区分、部署绑定的实验范围 |
| [实验 AA](../obyte-local/experimental/README.md) | 固定依赖、测试、已知限制；不能部署 |
| [协议原理](PROTOCOL.md)、[机制参考](MECHANISMS.md)、[结算升级](ROLLUP-UPGRADE.md) | 统一账户第一阶段协议，不代表 USDC V2 已完成 |
| [主网缺口旧设计](mainnet/README.md) | 历史记录，对照每项 V2 适用边界 |

当前提交仅供开发与审查；不得使用真实资金，也不得将实验通过视为主网可用。
