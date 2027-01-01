# 外部到账证据审查

[PR 61](https://github.com/lhxmall/coalesce/pull/61) 的 [方案](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT.md) 与 [验收](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT-START.md) 要求争议能独立判定。当前真实入口 crates/minuend-dag/src/v2.rs 不接受外部入金。旧 Obyte 凭证、执行者签名和 API 都不能启用余额。

## 逐笔核对能排除什么

receipt.mjs 按固定网络和资产检查 RPC 同一视图下的区块、交易位置、回执及 [ERC-20 Transfer](https://eips.ethereum.org/EIPS/eip-20) 日志。新增模式要求先给定期望，拒绝同交易替代日志、区块替换、错地址和金额。任何人可以重复查询。它没有验证收据树包含性或区块最终性，RPC 可整体伪造一致视图。重组后日志全局索引会变，不能用不同索引再次兑付。不得把同一次经济转移的 EVM 与 Core 记录分别记账。输出始终保留零授信。

## 还缺哪些事实

* HL 的 [Circle 钱包](https://developers.circle.com/cctp/references/coredepositwallet-contract-interface) 不会因裸转账入账。deposit 归调用方，depositFor 可指定另一受益人。需要验证实际调用、钱包版本、目标账户和 DEX。按 [CoreWriter](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore) 与 [执行时序](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interaction-timings)，入队与执行分开。需证明对应操作最终执行及原生净额。回款另证 Core 扣款与目标 USDC 实收。全仓余额变化不能证明逐仓补仓。
* Lighter 要证明原调用产生的 reqId、资产配置和[收款账户域](https://docs.lighter.xyz/evm/interop/accounts)，以及后续 Core 状态中相同请求的[处理结果](https://docs.lighter.xyz/evm/interop/message-passing/evm-and-core)。状态 0 包括未发行请求，2 是失败，1 仍可能接受零。按[转账规则](https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core)，仅 acceptedAmount × tickSize 是接受的 EVM 最小单位数。差额归 to，EVM 投递或 L1 领取须单独验证。不能凭付款人、请求金额或退款安排认定已收款。

## 争议验证的两条路线

1. 保持独立验证。需要各环境可认证的最终状态承诺及更新规则、原始请求到执行结果的包含证明、账户与本账本权益人的授权映射、可在争议期重放的数据。还要在 AA 验证这些证据或可验证的等价证明，按网络和部署域内唯一来源操作原子去重，核算接受与退款。上述接口未给出完整证明链。obyte-local/experimental/usdc_head.aa 可裁定零余额首步策略结果不一致，无法据此认证外链根。尚需验证 Oscript 计算和数据成本。
2. 改为信任指定见证者报告会降低验证成本，但引入虚报和停服风险。必须另行批准信任变更，定义密钥管理、签名域、来源唯一性、冲突处理、撤销及争议责任。当前协议未授权该信任，也没有启用它。治理投票不能代替外部证明。

## 离线验收

在仓库根目录运行以下命令。测试替换 JSON-RPC 传输，使用构造向量执行真实 CLI，未对外发交易。

    node --test --test-concurrency=1 tools/ua/{receipt,hl,lighter,cli}.test.mjs
    node --test --test-name-pattern='native engine routes' tools/ua/runtime.test.mjs

本次分别通过 26 项和 1 项。没有跑全工作区回归或实际资金往返。
