# Coalesce 跨交易所统一账户

> **2026-12-27 开发检查点（非生产）：** 独立 USDC V2 真实 Rust 执行、签名快照及重放已接入。HL/Lighter 离线测试通过若干账本与授权路径，但外部实际到账、账户归属、完整多节点争议与最终化尚未证明。
> 当前状态与抗量子迁移计划见 [V2 开发状态](docs/USDC-V2-STATUS.md)；以下仍是目标设计。旧链的资产 0 与 V2 USDC 资产 0 不可混用。

> V2 设计草案 · 2026-12-20。以 [unified-account-phase1](https://github.com/lhxmall/coalesce/tree/unified-account-phase1)（`6537a502`）为基线。首批接入 Hyperliquid（HL）和 Lighter。下文是目标与验收条件，不代表已上线。

从这里动手：[启动与验收指南](UNIFIED-ACCOUNT-START.md)给出开发分支、首个代码改动、两端测试环境和逐笔对账方法。

**用户只管一个账户，各交易所保留用户自己的真实仓位。** 用户一次入金，签署交易意图和调仓规则。Coalesce 统一计算风险，在授权范围内分配资金、补保证金或减仓。交易仍由外部交易所执行，Coalesce 不自建订单簿，也不把用户仓位合并成做市商的净头寸。

统一的是资金使用和风险决策。每家交易所仍按自己的规则清算，不会因为用户在另一家有浮盈就推迟强平。

## 1. 用户的钱在哪里

**V2 的 0 号资产（`AssetId(0)`）是 USDC。** 交易盈亏、调仓手续费和清算差额都用 USDC 结算。BTC、ETH 等其他资产只作折价抵押，不产生借贷余额。Obyte 负责确认账本状态根和裁决争议，不用其原生币兑付 USDC。

用户的 USDC 在其链上智能账户或交易所账户中。Coalesce 账本记录资金归属和所在位置，不另发一份可花的余额。每条入金路线必须核对网络、代币合约、精度和收款账户；只按可验证的实际到账净额入账。同名代币、测试币和未经验证的跨链凭证不能按主网 USDC 入账。

以用户存入 10,000 USDC、在两家 DEX 做 BTC 对冲为例。下表是分配完成后的目标状态，忽略费用，不是固定比例。

| 资金位置 | 金额 | 用途 |
| --- | ---: | --- |
| Hyperliquid | 4,000 USDC | BTC 多仓保证金 |
| Lighter | 4,000 USDC | BTC 空仓保证金 |
| 用户的 HyperEVM 智能账户 | 2,000 USDC | 用户备用金，可本地补入 HL；跨链路线通过验证后才可调往 Lighter |

这 2,000 USDC 属于用户，不是流动性提供者（LP）的出资。假设跨链路线已开放，为 Lighter 锁定 1,500 USDC 后，HL 最多还能动用 500 USDC。Lighter 确认入账前，锁定的 1,500 USDC 也不能算作它的本地保证金。

用户可以在一个界面看到总权益、各所仓位、可调资金和在途资金。**展示的总权益不等于可开仓额度。**

## 2. 一个身份，每条链一个资金入口

- **用户**持有主密钥。注册时建立 Coalesce 身份，按需创建链上专属智能账户或绑定已有场所账户。需要原生签名的场所单独授权，不把主密钥交给节点。
- **智能账户**持有用户备用金，校验签名、允许的场所和动作、金额上限、收款地址、有效期及防重放序号。开仓按交易意图执行，自动补仓和减仓须在用户预先授权的范围内。
- **Coalesce 网络**记录资金归属、预留、成交和调仓结果，计算组合风险。质押执行器可竞争提交操作，但不能任意转账或更改收款人。不能只靠执行器自觉遵守限额。
- **Obyte 结算层**承接状态根和争议裁决。执行器签名只能说明谁做了报告，不能证明外部仓位真实。没有可独立验证的证据，就不给该笔外部权益抵押价值。

不依赖 TEE、管理员私钥或单一排序节点。暂停、改费、上币与排序不能由运营方单独控制。执行器离线时，用户应可自行提交撤单、减仓和符合锁款规则的退出请求。Coalesce 继续使用封闭的原生操作集合；链上智能账户部署在外部网络，不要求 Coalesce 引入通用虚拟机。

## 3. 首批接入 Hyperliquid 和 Lighter

先分别验证用户能否用专属智能账户控制两边的真实仓位，再验证跨链调仓。首轮在各自测试环境中预置测试资金，不把两个网络的测试余额合并成一笔可兑付资产。

| 场所 | 首轮验证 | 成功标准 |
| --- | --- | --- |
| [Hyperliquid](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore) | 从 HyperEVM 智能账户向指定的 HyperCore 永续账户[存入 USDC](https://developers.circle.com/cctp/references/coredepositwallet-contract-interface)，按意图开仓、补保证金、减仓和平仓 | 核对 HyperCore 实际入账、成交和剩余仓位，不能只看 HyperEVM 交易回执 |
| [Lighter](https://docs.lighter.xyz/evm/chain-info) | 在公开开发网上，验证 Lighter EVM 合约控制的 Core 账户能否[收款](https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core)、[下单与减仓](https://docs.lighter.xyz/evm/interop/message-passing/evm-and-core) | 分别确认请求结果、实际成交量、到账净额和退款归属；开发网通过不等于主网可用 |

**两边保证金都已占用时怎么办？** 假设 BTC 上涨，HL 多仓浮盈 2,000 USDC，Lighter 空仓浮亏 2,000 USDC。即使组合盈亏接近零，Lighter 仍可能先强平。

1. 优先使用 Lighter 端实际可用的备用金。若需从 HL 调钱，先核对可提额和提取后的本地安全倍数。
2. 只有能安全提取、实际锁定并在风险期限内交付的 USDC 才能走跨链调度。不能直接用 HL 的账面浮盈给 Lighter 补仓。
3. 如果没有可提资金、路线未开放或来不及到账，按预授权优先减掉危险仓位，再按实际成交调整另一条腿。LP 不替用户承担亏损。

### 第二批：Arbitrum 同链调仓

再接入 Arbitrum One 上的 **gTrade、GMX V2、Ostium**。三家都有 BTC/USD 市场，并可使用同一份原生 USDC 合约 `0xaf88d065e77c8cc2239327c5edb3a432268e5831`。用户可以用一个智能账户管理三家的闲置资金，无需为每家各建一个跨链池。

| 场所 | 可利用的能力 | 必须处理的限制 |
| --- | --- | --- |
| [gTrade](https://docs.gains.trade/developer/integrators/delegated-trading) | 调杠杆、部分减仓，V10 支持[不平仓提取可用盈利](https://docs.gains.trade/developer/integrators/guides/v10-migration)，款项回到交易者 | 原生委托权限较宽，不能直接把不受限的交易权交给节点 |
| [GMX V2](https://docs.gmx.io/docs/sdk/v2/examples/#collateral-management) | 针对现有仓位单独增减抵押品，也可部分平仓 | [创建请求与执行分离](https://docs.gmx.io/docs/api/contracts/architecture/)，需跟踪执行、冻结和取消 |
| [Ostium](https://docs.ostium.com/traders/trading/managing-positions) | 追加或移除 USDC，不必改变仓位规模，也可[部分平仓](https://docs.ostium.com/traders/trading/closing-a-trade) | 补仓受待处理触发单、抵押上限和最低杠杆等约束，按实际成功金额记账 |

例如从 gTrade 安全提取 1,200 USDC 给 GMX 补仓，只有智能账户实际收到的净额才可分配，原仓位权益同步更新。还要确认 GMX 的抵押品确实增加。同链不代表提取和补仓一定同时成功。

主网配置来源：[gTrade 抵押品与市场](https://backend-arbitrum.gains.trade/trading-variables) · [GMX 市场](https://arbitrum-api.gmxinfra.io/markets) · [Ostium 合约地址](https://docs.ostium.com/api-reference/orders/one-time-onboarding-gasless) · [Ostium 市场](https://builder.prod.bedrock.ostium.io/v1/pairs)。接入时还须核对实际合约、市场状态和限额。

## 4. 跨链时，流动性池只解决时间差

计划在 HyperEVM 和 Lighter EVM 各部署一个 USDC 流动性池。LP 可只在一条链存入 USDC，持有该池份额，从完成的调度中分取手续费。池子不参与用户交易盈亏，不提供信用额度，不收借款利息。

例如从 HyperEVM 调 1,000 USDC 到 Lighter：

1. 源链先把用户可支配的本金和约定手续费锁进合约。仅有余额截图、执行器报告或一笔尚未完成的提款，都不算锁定。
2. 目标链验证锁款证据后，本地池只向已绑定的用户智能账户交付。源链验证交付证据后，按已交付部分结算本金和费用。池间库存可用反向需求抵消，不足再跨链再平衡。
3. 用户智能账户再向本地交易所补仓。**交付到链上账户不等于补仓成功。** 例如 Lighter 只接收部分入金时，差额退给收款人，未必退给最初付款的池子。由用户账户自行入场，能分清池子应收款、用户退款和场所保证金。

每笔调度使用唯一编号。部分入账只结算一次对应金额；退款归属要能追踪。超时但结果不明时保持锁定，不能一边退款、一边让迟到的交付继续生效。LP 仍承担合约、跨链验证、库存失衡和退出流动性风险，手续费不是保本收益。

**跨链上线条件：** 两端都能独立验证对方的最终锁款、交付或失败，并保证交付与退款互斥。该证明路径尚未打通。节点押金不能代替证明；未满足条件的路线不开放自动垫付。

## 5. 哪些仓位能参与联合风控

- **本地先过关。** 新增风险后，每个有维持保证金要求的清算单元，权益至少为维持要求的 1.5 倍。逐仓按仓位检查，全仓按场所账户检查。在途资金不算本地到账。
- **再做单腿压力测试。** 假设任一腿按该所清算价结算并扣除罚金，剩余组合健康度仍须至少为 1，才考虑对冲抵扣。单腿成交、部分成交时按真实敞口重算。
- **不把浮盈当可用现金。** 外部账户只扣维持保证金短缺，不把盈余直接加到其他场所的购买力。数据过期或无法证明时，正权益按零计，保留已知风险，拒绝增加风险的操作。
- **不产生用户债务。** 非 USDC 抵押品受单人和全局上限约束。清算时只卖出填补缺口所需的量，按实际收到的 USDC 补缺口。预言机估价不能代替卖出回款。

## 6. 新交易所如何接入

每个适配器都要回答六个问题：账户归谁、仓位如何验证、谁能下单、怎样补保证金、怎样把钱提回指定账户、紧急时能否只减仓。按已验证的能力开放功能，不因为接上交易 API 就开放联合抵押。

| 接入顺序 | 场所 | 先验证什么 |
| --- | --- | --- |
| 第一批：跨链 | Hyperliquid、Lighter | 两端分别验证账户控制、实际成交和本地补仓；跨链锁款与交付证明另行验收 |
| 第二批：同链 | gTrade、GMX V2、Ostium | 一次入金、多所独立开仓、共享备用金、提盈补仓和失败减仓 |
| 后续：其他 DEX | [dYdX](https://docs.dydx.xyz/concepts/trading/authenticators)、[Orderly](https://orderly.network/docs/build-on-omnichain/user-flows/delegate-signer)、[Aster](https://docs.asterdex.com/trading/sub-accounts)、[Pacifica](https://docs.pacifica.fi/api-documentation/api/signing/api-agent-keys) | 区分交易、划转和提款权限；不能锁资或验证的账户先隔离使用 |

未来接 CEX 也沿用同一标准。普通用户授权可以用于查询和交易，不足以证明资金已锁定，更不能让同一笔余额支撑另一家交易所的仓位。

## 7. 与现有代码的差距和首轮验收

`unified-account-phase1` 已有签名意图、质押执行器和场所报告。`crates/minuend-state/src/venue.rs` 目前每个用户最多记录 4 个场所账户，同市场只记净数量。要同时使用五家，需重新评估上限和证明开销；还要能区分同市场的多个独立仓位，避免把会分别清算的多空仓当成零风险。

研究分支的 0 号资产仍是 Obyte 原生资产，创世时还给保险账户预记了 10,000 个结算单位。V2 从独立账本开始，不能把旧余额改名为 USDC，也不能沿用原生币的存提款凭证。第一步是移除借贷池，改用 USDC 结算和抵押品折算。现有 F6 只核对报告与意图的一致性，不证明外部成交真实。

首轮验收先查 USDC 账本，再分别验证 HL 和 Lighter，不依赖跨链 LP：

- 一笔有效的 USDC 存款只能入账一次；错链、错币、错收款人和旧版原生币凭证均不得入账。提款只能向授权收款人兑付一次，账本扣款与链上付款可逐笔核对。
- 两边分别完成授权、开仓、本地补仓、减仓、平仓和资金提回。跨链证明未通过时，不得把另一条链上的余额算作本地可用资金。
- 同一笔备用金被两个场所同时申请时，总预留不超过可用余额；重复提交或重复回执不二次扣款。
- 提盈部分到账、补仓被拒或请求超时时，能分别追踪原仓、智能账户和目标仓的资金，不误报成功。
- 一条腿成交、另一条腿失败，或两边都无法提钱时，停止增加风险，按预授权减仓；执行器不能将资金改付自己的地址。
- 从外部成交和资金记录独立复核最终余额、仓位及费用。拿不出证明的部分不进入联合保证金计算。
