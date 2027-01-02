# 外部到账证据审查

[PR 61](https://github.com/lhxmall/coalesce/pull/61) 的 [方案](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT.md) 与 [验收](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT-START.md) 要求争议能独立判定。当前真实入口 crates/minuend-dag/src/v2.rs 不接受外部入金。旧 Obyte 凭证、执行者签名和 API 都不能启用余额。

## 逐笔核对能排除什么

receipt.mjs 按固定网络和资产检查 RPC 同一视图下的区块、交易位置、回执及 [ERC-20 Transfer](https://eips.ethereum.org/EIPS/eip-20) 日志。新增模式要求先给定期望，拒绝同交易替代日志、区块替换、错地址和金额。任何人可以重复查询。它没有验证收据树包含性或区块最终性，RPC 可整体伪造一致视图。重组后日志全局索引会变，不能用不同索引再次兑付。不得把同一次经济转移的 EVM 与 Core 记录分别记账。输出始终保留零授信。

## 还缺哪些事实

* HL 的 [Circle 钱包](https://developers.circle.com/cctp/references/coredepositwallet-contract-interface) 不会因裸转账入账。deposit 归调用方，depositFor 可指定另一受益人。需要验证实际调用、钱包版本、目标账户和 DEX。按 [CoreWriter](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore) 与 [执行时序](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interaction-timings)，入队与执行分开。需证明对应操作最终执行及原生净额。回款另证 Core 扣款与目标 USDC 实收。全仓余额变化不能证明逐仓补仓。
* Lighter 要证明原调用产生的 reqId、资产配置和[收款账户域](https://docs.lighter.xyz/evm/interop/accounts)，以及后续 Core 状态中相同请求的[处理结果](https://docs.lighter.xyz/evm/interop/message-passing/evm-and-core)。状态 0 包括未发行请求，2 是失败，1 仍可能接受零。按[转账规则](https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core)，仅 acceptedAmount × tickSize 是接受的 EVM 最小单位数。差额归 to，EVM 投递或 L1 领取须单独验证。不能凭付款人、请求金额或退款安排认定已收款。

## match-transfer 的可见范围

HL 观察向量中的 depositTxHash、queueTxHash 是本地关联字段。现有接口没有随该向量提供可由 Obyte AA 直接验证的 HyperCore 最终状态、动作包含性及净额证明。Lighter 的 READ_CORE 返回值和 event_info 能核对 reqId、接受量和预定交易，但不附带 AA 已认证的源链最终状态及相应包含证明。预定哈希没有投递回执、目标日志和余额增量的含义。两所目前均未接入可独立复核的最终区块及回执证明。这里仅陈述已接入接口的限制，未断言其他协议永远无法提供这些材料。

## 争议验证的两条路线

1. 保持独立验证。需要各环境可认证的最终状态承诺及更新规则、原始请求到执行结果的包含证明、账户与本账本权益人的授权映射、可在争议期重放的数据。还要在 AA 验证这些证据或可验证的等价证明，按网络和部署域内唯一来源操作原子去重，核算接受与退款。上述接口未给出完整证明链。obyte-local/experimental/usdc_head.aa 可裁定零余额首步策略结果不一致，无法据此认证外链根。尚需验证 Oscript 计算和数据成本。
2. 改为信任指定见证者报告会降低验证成本，但引入虚报和停服风险。必须另行批准信任变更，定义密钥管理、签名域、来源唯一性、冲突处理、撤销及争议责任。当前协议未授权该信任，也没有启用它。治理投票不能代替外部证明。

## 离线验收

在仓库根目录运行以下命令。测试替换 JSON-RPC 传输，使用构造向量执行真实 CLI，未对外发交易。

    node --test --test-concurrency=1 tools/ua/{receipt,hl,lighter,cli}.test.mjs
    node --test --test-name-pattern='native engine routes' tools/ua/runtime.test.mjs

本次分别通过 26 项和 1 项。没有跑全工作区回归或实际资金往返。

## 独立证明可行性复核（基线 de6d1a2）

### Lighter 可取得的证据

[架构](https://docs.lighter.xyz/about-lighter/technical-architecture-lighter-core)说明 L1 合约维护规范状态根，blob 支持重建用户状态。[批次生命周期](https://docs.lighter.xyz/evm/technical-architecture.md#batch-lifecycle-and-finalization)区分 Commit、Verify、Execute。前两步仍可回退，只有 Execute 推进规范状态，提款至此可领取。独立验证方仍需认证承载 Execute 的 L1 最终区块。不能用排序器响应或余额差代替逐请求凭证。

1. **EVM 发往 L1 的提款。** [官方 RPC](https://docs.lighter.xyz/evm/json-rpc-api.md) 的 `lighter_getWithdrawalProof(txHash,index)` 使用 EVM 交易哈希和该交易内从零计的第几个 `WithdrawalInitiated`。按[桥接说明](https://docs.lighter.xyz/evm/interop/message-passing/l1-and-evm.md#obtaining-the-proof)，返回 `batchNumber,proof,isLeft,l1CallHash,root,l2Sender,to,value,msgNonce,data`。单笔树可有空路径。验证目标是已执行批次的 EVM 提款消息根，官方验证端是 L1 的 `ZkLighter.fulfillEvmL1Call`。该方法会写链，本次未调用。消息包含性不证明已履行，也不证明 USDC 实收，需独立核对目标调用、代币和最终收款事件。
2. **Core 发往 L1。** [另一条路径](https://docs.lighter.xyz/evm/interop/message-passing/l1-and-core.md)可读 `ZkLighter.l1CallStatus(l1CallHash)`，0 为未就绪或不存在，1 可履行，2 已履行。不能套用 EVM 提款证明。RPC 读数还缺已认证 L1 状态下的对应证明。
3. **EVM 发往 Core。** [WriteToCore](https://docs.lighter.xyz/evm/interop/message-passing/evm-and-core.md#core-transaction-hash) 的 sender、reqId、完整 writeRequest 和 Core 链 ID 可按官方算法关联 Core 交易。READ_CORE 的 0x0000 查询可读结果。未找到将该笔 acceptedAmount、账户及退款与已执行批次根关联的通用公开逐请求证明。需协议方给出版本化叶编码和路径，或能由已认证 blob 重建该笔结果的规范、解码器及公开向量。
4. **网络隔离。** [开发网](https://docs.lighter.xyz/evm/chain-info.md) EVM 19529、私有 L1 19505，Core 300 与普通测试网重号。不可互用锚点。唯一现场查询为普通[测试网最近批次](https://docs.lighter.xyz/api/explorer-api/batches/get-recent-batches.md)，可用 `curl -fsSL https://explorerapi.testnet.lighter.xyz/api/batches` 重查。样本首批号 1594，20 条 batch_details 均为 null。[批次详情](https://docs.lighter.xyz/api/explorer-api/batches/get-batch-by-id.md)定义 commit、verify、execute 交易哈希字段，仅作定位。本次无已知公开开发网提款向量，未取得真实提款路径，未实测 L1 根。

### Hyperliquid 和 Obyte 的边界

[HyperBFT](https://hyperliquid.gitbook.io/hyperliquid-docs) 描述单块最终性。[默认 RPC](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/json-rpc)列出 eth_getBlockByHash、eth_getBlockReceipts 和 eth_getTransactionReceipt，未列 eth_getProof，历史状态查询受限。[节点快照](https://github.com/hyperliquid-dex/node/blob/main/README.md)可供重放。未确认可移植的 HyperCore 最终根及动作结果路径。需官方给出可独立核验的最终头、验证者更新材料、CoreWriter 入队到执行及账户净额的证明或确定性重放向量。

[以太坊收据树](https://ethereum.org/developers/docs/data-structures-and-encoding/patricia-merkle-trie/)按 RLP 编码的交易索引取收据，需核实具体网络的收据编码与根。即使包含性成立也仅证明其中的日志。[EIP-1186](https://eips.ethereum.org/EIPS/eip-1186)定义账户和存储证明，不提供事件证明。

[Oscript](https://developer.obyte.org/autonomous-agents/oscript-language-reference) 的 is_valid_merkle_proof 使用 root、siblings、index。[固定版本实现](https://github.com/byteball/ocore/blob/5e1e240237130a09b1e2a281fcafe5b50460fa26/merkle.js)对 UTF-8 字符串做 SHA-256 并用 Base64 摘要拼接。它不能自动认证源链根或直接验证以太坊收据树。未证明与 Lighter 提款树编码兼容。未采用预言机供根。

下一步先取得同一网络已执行批次的桥合约版本、消息树算法、提款向量和独立认证的最终 L1 头，再离线核对消息包含性与后续收款。仍缺 Obyte 可执行的源链最终性验证及账户权属映射。以上仅限所列公开资料，所有外部授信继续关闭。

### 开发网实测：两条不同类型的 L1 消息

[开发网](https://docs.lighter.xyz/evm/chain-info.md)公开 EVM RPC https://evm-rpc.devnet.lighterevm.axiom.xyz 的 7 次只读请求均返回 HTTP 200。eth_chainId 为 19529。[lighter_syncStatus](https://docs.lighter.xyz/evm/json-rpc-api.md) 报告最近已执行批次 16713，L1 执行高度 815246，覆盖至 L2 高度 821083。该排序器视图未独立认证私有 L1 19505。

eth_getLogs 按 EvmToL1Messenger 地址 0x6600000000000000000000000000000000000004 查询，819084–820083 和 820084–821083 均为空。0–999 有两条 WithdrawalInitiated。按下列交易哈希和交易内序号 0 调用 lighter_getWithdrawalProof 可复查。

| L2 高度 | 返回批次 | nonce | 交易哈希 |
| --- | --- | --- | --- |
| 449 | 25 | 0 | 0xffbf7c259646436b6dc993c17436872635ce93d67638fc188faef195664706eb |
| 574 | 28 | 1 | 0x9f6890d2253b2378d9a3f28a8027c25912a736658b24fc939b694ff86d105030 |

重新读取两笔 eth_getTransactionReceipt，原始事件与归档日志逐条相同。按[事件定义](https://docs.lighter.xyz/evm/interop/message-passing/l1-and-evm.md#token-info-reports)，旧检查脚本硬编码 kind=1 导致第二条误判。两笔发送者、目标、value 和 nonce 与对应响应相符，proof 均为空数组，isLeft 为零，root 与 l1CallHash 相同。这只能描述 RPC 响应，未独立认证根。

- **25**　kind=1（SendTokenInfo），原生币 value 为零。356 字节 data 从零计第 48–67 字节不同。事件中为零，响应为 0xb549befd23821ee430bff455922883aa664e3525。[官方代币关联说明](https://docs.lighter.xyz/evm/interop/tokens/token-linking.md#proving-control-of-an-evm-token)规定代币信息报告使用报告区块末的管理员槽值。对代币 0x53364c499376d259a9c4332255cbfaf3ea14d678 的 TOKEN_ADMIN_SLOT 在区块 0x1c1 调用 eth_getStorageAt，结果与响应第二个参数字完全一致。这个观察与文档相符，保留原始差异，不改写事件。
- **28**　kind=0（User），收据 logIndex=1，交易内 WithdrawalInitiated 序号为 0。100 字节 data 相同，选择器 0x848b040a。User 代表通用调用类别，不能推断为用户资产提款。原生币 value 为零也不能判定代币数量。

归档原始失败记录，另以 `withdrawal-report lighter` 对照事件与消息字段。两笔都未证明 USDC 实收。仍缺真实资产提款向量、已执行批次的独立 L1 最终头与根、实际履行及目标代币收款证明。亦不能据此证明 Core 入账。

### 与 Relay 公开模型的对照

[Relay 公开说明](https://docs.relay.link/references/protocol/security)将存款、成交证明、Hub 余额和提款授权分开。注册 Allocator 是 Depository 的提款授权入口，文档列出 MPC 签名、Oracle 签名及 Hub 余额约束。单一授权角色不等于单人持有密钥。这些资料不能确定事故根因。

Coalesce 继续要求独立核验证据、分场所核算且不共享保证金，不设置能支配所有场所资金的单一授权点。这是设计约束，尚无生产部署验证。上述样本不提供提款权限或授信。
