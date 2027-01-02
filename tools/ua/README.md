# Coalesce V2 · USDC 独立账本与回款演练

[当前离线验收](../../docs/USDC-V2-STATUS.md) 在 `c7eb17f` 通过 381/381 项。先看[双所完整演练](#从空目录跑通双场所组合预留和回款)和[节点启动](#同时跟随演练资金与签名策略)。[V4 离线用户签名](../../docs/USDC-AUTHORIZATION.md)仅覆盖注册与首步策略，不能执行资金操作。

历史设计基线为 `unified-account-phase1` 的 `6537a502`。设计见 [账户方案](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT.md) 和 [验收指南](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT-START.md)。这是可以独立运行的离线实验，只有 `probe`、`receipt` 和 `observe` 会访问固定的公开测试环境。Node CLI 不生成签名或广播交易。节点传输只使用本机回环。没有生产部署、自动调仓、主网或跨链 LP 路径。

## 在仓库根目录复现

需要 Rust stable、Node.js 20 或以上。首次构建需要取得 Cargo.lock 指定的依赖。以下演练不需要私钥、钱包、测试币、运行中的节点或 npm 安装。

```sh
cargo test --locked -p minuend-usdc-v2
node --test tools/ua/*.test.mjs obyte-local/test_usdc_v2.js
node tools/ua/cli.mjs demo hl
node tools/ua/cli.mjs demo lighter
node tools/ua/cli.mjs journal hl | cargo run --locked -q -p minuend-usdc-v2 -- simulate
node tools/ua/cli.mjs journal lighter | cargo run --locked -q -p minuend-usdc-v2 -- simulate
```

| 内置场景 | 可独立核对的模拟结果 |
| --- | --- |
| HL | 钱包先模拟收到 3 USDC。发送 2、Core 确认 2、排队后扣减 2，最后钱包再收到 2。余额恢复为 3。 |
| Lighter | 发送 1,500 USDC，实收 1,200，待退 300。分别核对退款交易和 1,200 的回款交易。全额交付后恢复为 1,500。 |
| Rust 验收 | 另测 2,000 USDC 中预留 1,500，再预留 1,500 会拒绝。部分入账后 500 可用、1,200 在 Core、300 待退。若退款投递失败，300 进入损失。 |

`sent`、`credited`、`returned` 等是累计流量，不能相加当作余额。模拟结果的外部抵押信用始终为零。脚本仅验证输入是否自洽，无法证明事件真实发生。

### 按请求查未完成资金

从指定账本头核对历史明细时，运行 `node tools/ua/cli.mjs status lighter rehearsal DIR HEAD HEAD_PIN --holds --at HEIGHT PIN`。HL 使用 `hl`。先核验整个头，再从同一历史截取指定高度并验证其承诺。结果中的高度、余额、明细均属于历史时点，不写回当前账本。

```sh
node tools/ua/cli.mjs status lighter rehearsal "$DIR" "$HEIGHT" "$PIN" --holds
```

HL 使用 hl 和该实例自己的检查点。原生命令为 `minuend-watch v2 status-holds rehearsal DIR HEIGHT PIN`。active_holds_v1 按本地 id 排序，显示 action、phase、剩余微 USDC 字符串 amount_e6、请求号 request 和进入当前阶段的记录区块 phase_block。未发送预留的后两项为 null。阶段对应 reserved、queued_to_core、queued_to_wallet、pending_refund、pending_return。各组明细已经计入相应汇总，不可另加到可用现金。取消或结清后不再列出。命令仅读取固定快照，不接收外部回执。不带选项时输出保持不变。

### 原账户回款与延迟退款

以下测试只用固定外部事件和本地许可夹具。每次启动新的 minuend-watch 进程，使用实际 V2 的 rehearsal 账本执行、持久化和回放。金额以六位精度计，表中按 USDC 显示。

```sh
node --test tools/ua/lifecycle.test.mjs
node tools/ua/cli.mjs journal lighter --refund-last | cargo run --locked -q -p minuend-usdc-v2 -- verify dce8bb4ed83d16aacee07bce8bb551de456437bd68a89034240305e015ddf403
```

| 阶段 | HL | Lighter 延迟退款 |
| --- | --- | --- |
| 预留和入队 | 可用 1，锁定 2 | 可用 0，锁定 1,500 |
| Core 确认 | 可用 1，Core 2 | Core 1,200，待退 300 |
| Core 扣减 | 可用 1，回款在途 2 | 回款在途 1,200，待退 300 |
| 原账户收到回款 | 可用 3 | 可用 1,200，待退 300 |
| 退款到账 | 无退款 | 可用 1,500 |

预留和入队的余额行相同，完整历史承诺不同。测试重新核算每一步的余额根及快照承诺，在流程结束后逐个回放全部历史高度。还验证超出可用余额一个微单位、收款地址不匹配、金额不符和重复投递均不能改写快照。仅 Lighter 支持延迟退款场景，模拟的部分接收不表示 HL 支持部分入金。两家均未发生真实交易。guarded 仍拒绝模拟资金。

## 只读探测和离线核对

```sh
node tools/ua/cli.mjs probe hl
node tools/ua/cli.mjs probe lighter
node tools/ua/cli.mjs observe lighter 18446744073709551615 createOrder

# 虚构地址仅用于本地示例。金额使用 USDC 最小单位，2000000 代表 2 USDC。
account=0x1111111111111111111111111111111111111111
node tools/ua/cli.mjs plan hl "$account" 2000000
node tools/ua/cli.mjs plan lighter "$account" 2000000
node tools/ua/cli.mjs fixture hl | node tools/ua/cli.mjs reconcile hl "$account" 2000000
node tools/ua/cli.mjs fixture lighter | node tools/ua/cli.mjs reconcile lighter "$account" 1500000000
```

- `plan` 仅描述限额授权、同地址入场和退出所需参数。先看部署版本、链、合约代码、精度和 BTC 市场探测结果。代码摘要只标识查到的字节码，多个代理可能完全相同。若重置或映射不符，停止复用旧账户、请求和余额，重新审查部署并更新固定测试向量。
- `fixture` 导出虚构的归一化记录，展示所需字段。`reconcile` 从标准输入读一份这样的 JSON，独立指定预期地址和金额。仅支持无仓、无挂单、无其他收支且 USDC 手续费为零的独立往返。金额和请求号为规范十进制字符串，观察区块和日志索引为安全整数。每次从头复算，拒绝冲突记录。不会把外部输入写入 Rust 账本。
- `receipt hl TX_HASH` 或 `receipt lighter TX_HASH` 核对当前区块哈希、交易位置、回执状态和日志索引，只列出固定 USDC 合约的 ERC-20 Transfer。单笔交易可能有多条事件，按索引分开核对。未找到时返回 `found=false`，不可据此解锁。没有最终性证明，也不推断 Core 结果。
- `observe hl ACCOUNT [CLOID]` 读取合约代码、USDC、Core 账户是否存在、账户模式、仓位和挂单。给出 16 字节十六进制 cloid 时也查订单和近期成交。EVM 与 /info 的采样时间不同，近期窗口可能漏单。`observe lighter REQ_ID OPERATION [ACCOUNT]` 接受 sendToCore、sendToEvm 或 createOrder，可选核对 EVM 域主账户。请求类型须另用原始回执绑定，探针无法从状态码反推出授权、发起方和真实成交。
- `order hl` 从标准输入读 `{intent,evidence}`，校验 cloid、限价、成交去重、手续费、逐笔仓位与只减仓方向。`topup hl ACCOUNT MICRO_USDC` 读全仓补入证据。示例结构见 [hl.test.mjs](hl.test.mjs)。两者仅检查单个安静区间，不能证明外部成交。

### HL 测试网

首版只接受显式 `userAbstraction=disabled`、已激活的全仓智能账户。需要单独准备 gas 并核对授权。RPC 不提供创世块，固定历史块 `0x45de406` 的哈希作为部署检查点。按 [Circle 接口](https://developers.circle.com/cctp/references/coredepositwallet-contract-interface) 调用 `deposit(amount,0)`，直接转账有资金损失风险。根据 [CoreWriter 动作 13](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/hyperevm/interacting-with-hypercore) 和 [同地址回款路径](https://developers.circle.com/cctp/howtos/withdraw-usdc-from-hypercore-to-hyperevm) 生成待验证的回款描述。Core USDC wei 为 8 位，EVM 为 6 位。Core 入队、扣减和 EVM 收款必须分开。账户权益受行情影响，补入还要核对真实现金变动。逐仓一律拒绝。

### Lighter 开发网

[1.4.0 重置](https://docs.lighter.xyz/evm/changelog) 后按 [新资产表](https://docs.lighter.xyz/evm/interop/tokens/token-transfers) 和链上 `getAssetConfig(3)` 固定 EVM USDC 为 `0x53364c499376d259a9c4332255cbfaf3ea14d678`，tickSize 为 1，EVM 链 19529、Core 链 300。拒绝旧测试代币。使用 EVM 域主账户，Perps 路由 0。新主账户共享其本场所内的 USDC，不能重复统计现货和永续余额。

[资金流](https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core) 逐请求核对。`READ_CORE` 状态 0 可能未发出或未完成。成功入金仍需按 `acceptedAmount × tickSize` 复算，零接收也能返回成功。对照 event_info.reh 核对退款，对照 event_info.eh 核对回款。投递失败且不再重试才计损失。退出请求失败保留 Core 余额。使用创建订单的 reqId 查询 [READ_CORE 0x000A](https://docs.lighter.xyz/evm/interop/reading-core-from-evm)，不再使用旧 orderIndex。盘口、受理、订单终态都不足以验证成交和只减仓。

## 账本边界与审计

[独立 crate](../../crates/minuend-usdc-v2/src/lib.rs) 仅复用旧 types 的 SHA-256。状态域为 `minuend/usdc/sim/v2`，独立的 AssetId(0) 为 6 位 USDC，每个账本绑定一个部署版本、链、代币、场所和智能账户。没有保险预记、借贷、利息、授信、非 USDC 抵押品、旧操作编号、旧快照或 AA 原生币入金接口。第一阶段执行器、DAG、争议 AA 和发布流程没有迁移，不能用它们兑现本实验的记录。

唯一初始资金来源是显式的 `simulate_funding` 夹具。Permit 模拟动作、账户、收款人、限额、费用上限、有效期与单调 nonce。它不验证真实签名。`reserve` 锁定可用余额，`queue` 核对扣款，后续区块的 `core_result` 再分配实收、费用和待退。只有对应的 `deliver` 才增加可用余额。超时保持锁定。撤销未发送的请求还需模拟不可迟发的确认。已发出请求必须等终局结果。独立的 `paid` 只演练一次性向授权收款人付出。每个事件都检查钱包、Core 与下列总量关系。

```text
deposited = available + core + Σ(locked + refund + return + payout) + fees + lost + paid
```

完整日志是可重放的模拟快照，最多 4,096 条、CLI 输入最多 8 MiB。回放失败不输出中间状态。余额表按 ASCII 键排序，`proof.root` 为紧凑 JSON 数组 `[domain,asset,decimals,venue,chain,token,account,epoch,rows]` 的 SHA-256。独立 [JS 检查器](../../obyte-local/tools/check_usdc_v2.js) 接受余额表和独立可信的 `{venue,chain,token,account,epoch,root}`。余额表不包含消费过的请求号和授权历史。完整 `commitment` 还绑定规范化日志。对照 [固定测试向量](cli.test.mjs) 做一次完整校验：

```sh
node tools/ua/cli.mjs journal lighter | cargo run --locked -q -p minuend-usdc-v2 -- verify 8b30ac5816b91a9526e37bf53e480cdb721010427adfc9178f72600caef9e912
```

输入与可信值若来自同一不可信来源，校验不能认证事实。不同日志可以从同一前缀分叉，当前没有跨进程锁、共识或最终性证明。对顺序错误的记录应先还原观察顺序再回放。切勿合并多个日志的余额。

[风险试算](../../crates/minuend-usdc-v2/src/risk.rs) 按清算单元检查 1.5 倍维持要求和单腿压力测试。过期或未经核实的正权益按零计，保留已知短缺。返回的减仓优先级只供本地评估，压力场景由调用方提供。没有自动交易、对冲信用、抵押品折算或真实清算。外部签名授权、跨域终局证明、链上争议裁决及真实场所验收仍待完成。

## V2 本地执行与回放检查点

本次从 Library 中已校验的第一批补丁恢复源码。原临时目录中的第二批草稿未找回。本版重新接入 minuend-watch、minuend-exec 与 minuend-state，复用 USDC 的 Book 状态转换和守恒校验。原版入口保持隔离。用以下命令复现。

```sh
cargo build --locked -p minuend-watch
cargo test --locked -p minuend-account -p minuend-state -p minuend-types -p minuend-usdc-v2
node --test tools/ua/*.test.mjs obyte-local/test_usdc_v2.js
```

在独立空目录运行 `minuend-watch v2 init rehearsal DIR`，标准输入为 Binding JSON。用 `minuend-watch v2 apply rehearsal DIR HEIGHT PIN` 输入单个 Event。HEIGHT 从 0 开始，PIN 必须来自独立保管的上一步 commitment。每次成功增加一级。用 `minuend-watch v2 replay rehearsal DIR HEIGHT PIN` 独立回放该高度。完整示例见 runtime.test.mjs。每个快照保存完整事件历史，单个文件最多 8 MiB，最多 4096 个事件。历史回放不证明该高度为最新。使用可信本地目录，独立保管最新高度和承诺。

guarded 使用独立目录与哈希域，仅允许零余额创世和回放。所有写入均拒绝，直至实现所有者授权和独立外部证明。rehearsal 允许模拟外部输入，绝不可用于资金结算。签名操作仅限下文的 signed 模式。尚未接入共识、线上 AA 争议和提款。未进行真实交易、成交或逐仓补仓测试。

### 查询已落盘的资金位置

在项目根目录构建 `cargo build --locked -p minuend-watch`，将可信构建目录放在 PATH 最前面。DIR 是账本根目录，HEIGHT 和 PIN 取自此前保存的同一高度与完整 commitment。不能用余额根替代 PIN。以下命令只读，不会创建账本或发出网络请求。

```sh
export PATH="$PWD/target/debug:$PATH"
node tools/ua/cli.mjs status lighter rehearsal "$DIR" "$HEIGHT" "$PIN"
minuend-watch v2 status rehearsal "$DIR" "$HEIGHT" "$PIN"
```

Node 入口要求指定 hl 或 lighter，场所不符时拒绝输出。两个入口均支持 rehearsal 与 guarded，后者当前仅允许空创世。查询指定历史高度不代表它是最新高度。签名策略快照仍用 signed replay。复现测试运行 `node --test tools/ua/lifecycle.test.mjs`。

金额均为十进制整数字符串，1 USDC 等于 1,000,000 个微单位。checkpoint 保留完整回放承诺、余额根、账户绑定、按请求 ID 列出的未结余额及费用、损失、已付等行。

| 字段 | 对账含义 |
| --- | --- |
| available / core_available | 钱包可用备用金与 Core 可用额，各自扣除锁定，不可跨所共用 |
| reserved | 已预留且尚未入队的金额，含待付预留 |
| queued_to_core / queued_to_wallet | 入场已从钱包扣款待 Core 处理，或出场已入队待 Core 扣款 |
| pending_refund / pending_return | 待退的入场差额与 Core 已扣、钱包尚未收到的回款 |
| wallet_balance / core_balance | 回放核对的保管余额，含仍在原处的锁定，不应和以上分项相加 |
| refunded_total / returned_total | 截至该高度已交付的累计退款和回款，不能再次加到余额上 |

例如 Lighter 延迟退款场景的高度 7 有 1,200 USDC 待回款和 300 待退款，钱包可用为零。高度 8 可用增至 1,200，累计回款也为 1,200。高度 9 可用为 1,500，累计退款为 300。这里的到账仅指演练事件经本地账本接受。

### 录入全仓演练成交

仅限本地 rehearsal。命令为 `minuend-watch v2 record-fill rehearsal DIR HEIGHT PIN BTC|ETH ID BLOCK buy|sell regular|reduce-only START_E8 SIZE_E8 PRICE_E6 FEE_E6 < binding.json`。标准输入只接受原场所与账户的绑定对象。START_E8 是该市场成交前带符号净仓位，SIZE_E8 为正数，两者按一亿分之一枚计。单价和报告费用均按微 USDC 计。请为同一实例的每笔成交使用不同 ID。成交仅用于演练记载，不下单，不把报告盈亏或费用记入现金。

以下 Bash 示例需要 jq、Node 和已加入 PATH 的 minuend-watch。在仓库根目录设置 `VENUE=hl` 或 `VENUE=lighter`，使用全新的演练目录。区块取自各自测试夹具。

```bash
set -euo pipefail
DIR=$(mktemp -d)
BLOCK=$(node tools/ua/cli.mjs journal "$VENUE" | jq -er ".events[0].receipt.block")
node tools/ua/cli.mjs journal "$VENUE" | jq '.binding' > "$DIR/binding.json"
v2() { minuend-watch v2 "$1" rehearsal "$DIR" "${@:2}"; }
PIN=$(v2 init < "$DIR/binding.json" | jq -er .commitment)
PIN=$(v2 record-fill 0 "$PIN" BTC btc-open "$BLOCK" buy regular 0 1000 60000000000 10 < "$DIR/binding.json" | jq -er .commitment)
PIN=$(v2 record-fill 1 "$PIN" ETH eth-open "$BLOCK" sell regular 0 20000 3000000000 11 < "$DIR/binding.json" | jq -er .commitment)
PIN=$(v2 record-fill 2 "$PIN" BTC btc-trim "$BLOCK" sell reduce-only 1000 400 62000000000 5 < "$DIR/binding.json" | jq -er .commitment)
v2 replay 3 "$PIN" > "$DIR/replayed.json"
v2 status 3 "$PIN" | jq '{available, reserved, btc_cross_v1, eth_cross_v1}'
```

部分平仓后，BTC 剩余 600，ETH 为 -20000，单位均为 1e-8。报告费用分别是 15 和 11 微 USDC，可用余额和预留仍为 0。该例没有真实成交或资金交付。

### BTC 全仓演练成交记录

使用 `minuend-watch v2 apply rehearsal DIR HEIGHT PIN < fill.json`，再以返回的承诺和下一高度执行 status 或 replay。示例中 binding 替换为该快照的完整绑定对象，block 取不小于上一观察高度的正整数。

~~~json
{"op":"btc_cross_fill_v1","binding":{},"fill_id":"fill-1","block":100000000,"buy":true,"reduce_only":false,"start_e8":"0","size_e8":"1000","price_e6":"60000000000","fee_e6":"10"}
~~~

仅接收从空仓起连续记录的本地演练事件。成交前净仓位及数量按每 BTC 一亿单位，价格和非负费用按微 USDC。fill_id 在该实例内唯一。reduce_only 只可缩小或归零。status 的 btc_cross_v1 显示净仓位、报告费用累计值和笔数。settled 固定为 false，未结算费用或盈亏。没有交易事件的旧快照省略该字段，不能据此判断外部账户空仓。已有记录时 risk 和 plan-risk 必须提供与历史相同的仓位。离线复现用 `node --test tools/ua/lifecycle.test.mjs`。

### 本地成交盈亏归因

status 的 btc_cross_v1.fifo_v1 从完整成交历史重算。这里选择先进先出法作离线对账，未假设两所采用相同成本法。同向分笔记成本，反向按先后匹配，多仓取平仓价减开仓价，空仓相反。反向超过原仓位时只将超出部分按成交价记为新仓。

gross_realized_e6 是累计已平仓毛盈亏，net_after_all_fees_e6 从毛盈亏减去所有已报告成交费用，包括未平仓部分的开仓费。两者均不含浮盈或资金费。结果使用整数字符串，累计后向零截断到微 USDC，另保留 gross_remainder_e14 和 net_remainder_e14。精确值等于对应 E6 整数乘 10⁻⁶ 加有符号 E14 余数乘 10⁻¹⁴ USDC。

上述数据随固定历史回放派生，保留旧承诺格式，不是独立结算证明。settled 为 false，不修改托管余额、可用现金、转账费用行或其他场所的风险额度。

### 场所报告与本地计算

原生 status 在 btc_cross_v1 中标注 attribution_source 为 local_fifo_replay，fee_source 为 unverified_rehearsal_fills。venue_realized_pnl 为 null 表示没有载入场所报告，不可解释为零。settlement_eligible 为 false。

- [HL 入场价与盈亏](https://hyperliquid.gitbook.io/hyperliquid-docs/trading/entry-price-and-pnl) 说明永续前端在加仓时按数量加权，减仓时保持入场价。前端平仓盈亏涉及费用，不能直接等同于本地 FIFO。[HL userFills 示例](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint) 中 fee 已包含 builderFee。order hl 在 venueReport.fills 按 tid 保留 closedPnlRaw 原字符串，未提供时为 null。仅将 feeToken 为 USDC 的 fee 精确转为微 USDC，超六位小数拒绝，不再额外累加 builderFee。没有假设 API 的 closedPnl 与前端费用处理相同。
### 从空目录跑通双场所组合预留和回款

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

### 组合风险预留

在同一场所的演练快照上运行。request.json 包含 scenario、permit 和 block。scenario 沿用 portfolio-risk 的 venue、account、commitment、equity_e6 和 markets。markets 每项为 market、position_e8、maintenance_e6。仅接受回放可核对的非零 BTC 或 ETH 仓位，所有未平市场各列一次，维持保证金须为正。按数组顺序确定优先级，金额用微 USDC 整数字符串。许可须绑定本账户和场所、使用未占用 id 和递增 nonce、to_core、零费用，且限额覆盖此次总额。

```sh
minuend-watch v2 plan-portfolio rehearsal "$DIR" "$HEIGHT" "$PIN" < request.json > plan.json
# 检查分配与总额，确认后用同一请求执行
minuend-watch v2 reserve-portfolio rehearsal "$DIR" "$HEIGHT" "$PIN" "$(jq -er .preview_commitment plan.json)" < request.json
minuend-watch v2 replay rehearsal "$DIR" "$((HEIGHT+1))" "$(jq -r .preview_commitment plan.json)"
```

首条命令仅预览。第二条显式写入一笔预留。allocation.deficit 优先覆盖一次负权益，by_priority 按顺序分配剩余可用现金，total 是唯一锁定总额。例：钱包 3 USDC，ETH 需要 2、BTC 需要 1.5，正权益不抵扣，按此顺序只分配 2 和 1，剩余缺口 0.5 仍需处理。没有可用现金、存在预留或排队资金、承诺过期或分配不符时拒绝。不会自动入队，也不会因后续仓位变化自行释放。status 的 transfer_events_v1 保存原始事件，预留余额看 reserved，不重复相加。

### 拆分组合预留

仅限本地 rehearsal。要拆分尚未入队的组合，先用 `revoke-through` 撤销父许可。以下 HEIGHT 和 PIN 使用撤销后的高度和承诺。准备模拟回执 receipt.json 和新子许可数组 legs.json。BEFORE_E6 与 AFTER_E6 是各自观察到的钱包余额，按微 USDC 计。两者必须相同。仅在已确认演练中的原许可失效时传入该标志。

```bash
set -eo pipefail
jq -n --slurpfile r receipt.json --slurpfile l legs.json '{receipt:$r[0],legs:$l[0]}' > split.json
NEXT=$(minuend-watch v2 split-portfolio rehearsal "$DIR" "$HEIGHT" "$PIN" "$PARENT_ID" --nonce-invalidated "$BEFORE_E6" "$AFTER_E6" < split.json | jq -er .commitment)
minuend-watch v2 replay rehearsal "$DIR" "$((HEIGHT+1))" "$NEXT"
```

标准输入只含 receipt 和 legs。回执沿用 cancel-unsent 的格式。legs 每项含 purpose 和完整新 permit。非零账户缺口以 account_deficit 排在最前，其后按原市场顺序列出所有非零分配，purpose 为 ETH 或 BTC。每个许可使用全新 id、递增 nonce、原账户的零费 to_core 路线，limit 必须恰好等于该用途原始分配额。

拆分时重新核对当前净仓位。若已改变，应取消原预留后重新规划。父许可失效与新预留在同一次回放中核对，任一子项失败都不会发布中间余额。拆分后父项不能再入队。以子许可 id 分别执行 queue、core_result、deliver，或在尚未发送时撤销并 cancel_unsent。revoke_through 会影响不超过指定序号的所有许可，需先处理仍需发出的较早序号。match-transfer 以子 id 对账并返回 portfolioId、localPurpose。市场用途只表示本地资金计划，转入的 USDC 仍属于同一场所的全仓账户。

离线示例见 tools/ua/lifecycle.test.mjs 的 one persisted portfolio hold。运行 `node --test --test-name-pattern='persisted portfolio hold' tools/ua/lifecycle.test.mjs`。部分退款在对应投递前不增加可用现金，下一次计划使用新高度和新承诺。

### 按持久化转账对账

本版 minuend-watch 位于 PATH 时，按同一快照的转账许可 ID 查询。输入 evidence 沿用 reconcile 的单次、零手续费、空仓往返观察格式，可截取符合顺序的前缀。示例仅适用于对应 journal 演练的已入队快照，两个场所分别使用自己的目录、高度和承诺。

```sh
node tools/ua/cli.mjs fixture lighter | jq '{id:"deposit",evidence:.}' | node tools/ua/cli.mjs match-transfer lighter rehearsal "$DIR" "$HEIGHT" "$PIN"
node tools/ua/cli.mjs fixture hl | jq '{id:"withdrawal",evidence:.}' | node tools/ua/cli.mjs match-transfer hl rehearsal "$DIR" "$HEIGHT" "$PIN"
```

先看 `localPhase`，再对照 `reportState`。前者只使用指定高度与承诺下的本地转账事件，后者描述输入报告。两者可以不同。例如入队后本地还没有 Core 结果时，`localPhase` 为 `pending_core`，即使报告显示已执行，也不会释放预留或增加现金。

| 本地阶段 | 含义 |
| --- | --- |
| `reserved` / `cancelled_unsent` | 已预留 / 未发送已撤销 |
| `pending_core` / `core_rejected` | 已入队等待 Core 结果 / 本地记录为最终拒绝 |
| `core_executed` / `pending_delivery` | 已记录 Core 执行且无待投递款 / 仍待退款或回款 |
| `deliver` / `delivery_lost` | 已记录投递 / 已记录投递失败 |

`executorVerified` 固定为 false，未认定任何竞速执行者。即使字段完全相符，`settlementEligible` 仍为 false，`collateralCredit` 为字符串 `"0"`。可在仓库根目录运行 `node --test --test-name-pattern='custody lifecycle survives' tools/ua/lifecycle.test.mjs` 复核两所演练。

local 来自原生回放的 transfer_events_v1。observed 是通过适配器一致性检查的报告。differences 逐项列出差异，包括请求、收款账户、金额、接受量、计划交易与实收交易位置。账户不符或报告内部矛盾直接拒绝。金额单位为微 USDC，due 表示原定退款或回款总额，delivered 为已观察到的投递量。null 表示未观察或不适用。pending_core、pending_delivery、failed、delivery_lost 分别表示未见执行结果、等待投递、请求失败、观察到投递失败。不能以超时推断损失。

HL 使用单笔单动作的交易哈希作本地关联，Core 关联来自观察输入。Lighter 以 reqId 关联，接受量按 tickSize 换算，可同时存在已回款和待退款。上述投递和执行均未认证。详见[独立证明缺口](EXTERNAL-EVIDENCE.md)。

## 历史报表使用顺序

使用同一个本地 rehearsal 目录。先运行 `cargo build --locked -p minuend-watch`，再运行 `export PATH="$PWD/target/debug:$PATH"`。从该账户先前保管的承诺选择查询范围。高度是已执行的事件数，不代表交易所时间。

1. 用 [cash-flow](#区间资金流水) 查可用现金为何变化。FROM 和 TO 各自需要对应的承诺，不能把策略检查点当作资金检查点。
2. 用 [pnl](#历史损益与费用汇总) 查截至 TO 的累计本地成交归因。此处 HEIGHT、PIN 使用 TO、TO_PIN，结果不会随流水分页自动截断。
3. 用 [match-funding](#永续资金费与指定快照的仓位对照) 查资金费原始记录与历史仓位。checkpoints 仅对应资金费数组，与成交数组无关。外部对应关系未经证明。

### 导出 JSON 报表

历史版本 061701e 报表兼容性定向测试 7/7 通过，覆盖 HL、Lighter 的现金流水、损益、未结算费用及 Lighter 分页。2e36dcf 的 374/374 是此前全量回归，本次未重跑或累加。 新增顶层字段，严格限制键集合的旧消费者需先更新。未验证第三方应用。

```sh
node tools/ua/cli.mjs cash-flow hl rehearsal "$DIR" "$FROM" "$FROM_PIN" "$TO" "$TO_PIN" --page > cash-page.json
node tools/ua/cli.mjs pnl hl rehearsal "$DIR" "$TO" "$TO_PIN" < hl-pnl.json > pnl-report.json
```

只在命令退出码为 0 时读取标准输出。默认输出一个 JSON 对象，流水的 `--pages` 选项输出对象数组。两所均使用 schemaVersion 1，reportType 为 cash-flow 或 pnl，asset 为 USDC，decimals 为 6。读取方应检查版本、类型、venue、account、mode 和对应检查点，并允许新增字段。旧输出没有版本号，需要明确区分。

流水金额和损益的 E6 金额是十进制整数字符串，按微 USDC 使用 BigInt 处理，不转浮点数。E14 尾数和 E8 仓位按各自精度处理。null 表示不可比较或缺失。readOnly 为 true、settlementEligible 为 false、collateralCredit 为字符串 0。报告不能直接过账。

### 区间资金流水

```sh
node tools/ua/cli.mjs cash-flow hl rehearsal "$DIR" "$FROM" "$FROM_PIN" "$TO" "$TO_PIN"
```

Lighter 使用 lighter 和该实例自己的目录及承诺。每次查询调用一次同版本的 `minuend-watch v2 cash-window`，从目标快照完整回放一次，逐高度收集本页余额和承诺，验证期初与目标承诺。升级 CLI 时需一并重新编译原生程序。opening 为 FROM 高度执行后的余额，rows 覆盖 (FROM, TO]，closing 为 TO 执行后余额。每行 change 省略零变动，顶层 change 为本页区间的净变动，金额为有符号微 USDC 字符串。默认最多 64 个事件。更长历史在命令末尾追加 `--page`，保持 TO 和 TO_PIN 为独立固定的目标头。每页从同一目标头验证并截取最多 64 条事件，不自动跟随更新。

例如从高度 0 读到 69，第一页覆盖 1 至 64，第二页覆盖 65 至 69。若第一页的 next 为 `["64","<高度64承诺>","69","<高度69承诺>","--page"]`，续页时使用以下参数。PIN64 取自已核对的第一页 endPin，PIN69 始终使用最初固定的值。

```sh
node tools/ua/cli.mjs cash-flow lighter rehearsal "$DIR" 64 "$PIN64" 69 "$PIN69" --page
```

如需连续多页，可用一次原生回放取得最多 2 至 4 页。每个数组元素与单独运行 `--page` 得到的对象一致。即使请求只剩一页，也返回数组。示例读取最多三页。

```sh
node tools/ua/cli.mjs cash-flow lighter rehearsal "$DIR" "$FROM" "$FROM_PIN" "$TO" "$TO_PIN" --pages 3
```

消费完整批后，只取最后一页的 next 数组，逐项作为下一次 DIR 后的参数，直至 next 为 null。next 默认继续一页。要再读一批，可将 next 末尾的 `--page` 换为 `--pages 3`，保留前四个参数。核对每页 target 和 targetPin 未变，前页 to、endPin、closing 必须等于后页 from、startPin、opening。累计各页 change 时不要重复计算重读的页面。分页限制输出事件数，底层仍需回放目标历史。

total 仅合计钱包可用、场所可用、预留、两个方向的排队金额、待退款与待回款。每个高度均核对 total + fees + paid + lost = deposited。wallet_balance、core_balance 与预留等位置有重叠，累计退款和回款也不重复计入 total。unsettled 单列期间成交报告费用，不计入现金扣费 fees。外部资金费和盈亏报告不参与此计算。

### 在同一检查点核对跨批流水、损益和资金费

在仓库根目录运行 `node --test tools/ua/reports.test.mjs`。它从各自的 HL、Lighter 演练目录读取三页，先读两页，再从高度 128 续读末页。两批使用相同的目标高度和目标承诺。用流水的 target、targetPin 分别核对 pnl 和 match-funding 的 height、commitment，并检查 venue、account、mode 一致。

测试在高度 128 记录 ETH 持仓，129 平仓，130 再开 BTC。两笔资金费分别引用 128 和 130 的检查点。外部时间与本地高度的映射仍未经验证。按市场累加 unsettled 中的 reportedFeeE6，与 pnl 的 local.reported_fees_e6 核对。这些金额已参与本地 FIFO 净损益归因，不可从现金再次扣除。Lighter 未知单位的金额保留为未知。

### 历史损益与费用汇总

每次指定一个场所的独立账本和截止检查点。将同一账户的 match-fills 输入中的 reports 改名为 fills，将 match-funding 的 reports 改名为 funding，并保留后者的 user（HL）或 accountIndex（Lighter）以及可选的逐条 checkpoints。两组数组都需要提供，缺少报告时使用空数组。

```sh
node tools/ua/cli.mjs pnl hl rehearsal "$DIR" "$HEIGHT" "$PIN" < hl-pnl.json
node tools/ua/cli.mjs pnl lighter rehearsal "$DIR" "$HEIGHT" "$PIN" < lighter-pnl.json
```

- markets.BTC 和 markets.ETH 各自显示从创世到指定高度的 local 仓位、reported_fees_e6 和 fifo_v1。净归因已扣本地记录的全部成交费用，保留 E14 尾数，不含资金费。回放只能核验本地历史一致性。
- fills 按成交列出匹配、差异和两侧缺失的数量。仅对方向、数量、价格一致且费用可比的配对计算 reportedMinusLocalE6（报告减本地，微 USDC）。matched 只表示可比较字段一致，Lighter 的未知手续费仍计入 unknownFee。不重复叠加 builder 费。
- funding.reportedSubtotalE6 仅累计所给报告中可精确换算的带符号微 USDC，unknownAmount 统计其余记录。没有可加金额时返回 null。references 保留各条对照高度、承诺与报告时间，不能证明当时持仓或报告完整性。逐条原值见 match-funding 与 match-fills。

不把外部盈亏、资金费或手续费差额计入余额、净值或风险额度，不汇总不同场所的可用资金。

### 永续资金费与指定快照的仓位对照

将本版 minuend-watch 放入 PATH。以下命令仅读取本地快照和标准输入。

```sh
node tools/ua/cli.mjs match-funding hl rehearsal "$DIR" "$HEIGHT" "$PIN" < hl-funding.json
node tools/ua/cli.mjs match-funding lighter rehearsal "$DIR" "$HEIGHT" "$PIN" < lighter-funding.json
```

- HL 输入 `{account,user,reports}`。user 为请求中与快照 account 相同的地址，reports 为 [userFunding](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint/perpetuals) 数组。只接收 BTC、ETH 的 funding 记录。保留 usdc 原文，最多六位小数时按符号精确换算微 USDC，更高精度返回 null。szi 按 E8 对照。按[资金费说明](https://hyperliquid.gitbook.io/hyperliquid-docs/trading/funding)，结算使用当期预言机价格，不能拿成交价或当前仓位反推。
- Lighter 输入 `{account,accountIndex,reports}`。account 为本地快照账户，accountIndex 为查询所用十进制字符串，reports 取 [positionFunding](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/lighter/api/account_api.py) 的 position_fundings 数组。[SDK 模型](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/lighter/models/position_funding.py) 规定 long/short，未明确 change、discount、rate 的单位与净额关系。原样保留，不换算金额或仓位数量，仅对照方向。两所的账户上下文都由调用者提供，无法据此证明归属。

可以在输入对象中增加 `checkpoints` 数组，逐条对应 `reports`，例如 `"checkpoints":[{"height":2,"commitment":"<该高度的64位小写十六进制承诺>"}]`。命令行的 HEIGHT 和 PIN 仍固定整段历史。省略数组时每条都使用命令行指定的快照。提供数组时每条必须有检查点，高度不能超过 HEIGHT。单次最多另取 32 个不同历史高度，同一高度重复使用已核验的结果。

原生查询可独立执行 `minuend-watch v2 status-at rehearsal DIR HEIGHT PIN OLD_HEIGHT OLD_PIN`。该命令先验证整段历史，再从同一份事件序列回放前 OLD_HEIGHT 条，核对 OLD_PIN。查询不需要单独的旧快照文件，也不写入账本。每条输出包含 localHeight、localCommitment 和 localPositionE8。timeMappingVerified 始终为 false，交易所时间与本地高度的对应由调用者指定，无法据此确认真实计费时仓位。HL 数量含方向，Lighter 的 sizeMatchesSnapshot 在单位未确认时保留 null。

每批同市场同 HL 时间或 Lighter funding_id 重复时拒绝。方向或数量差异只说明与指定快照不同，不能证明资金费发生时仓位有误。没有仓位记录时比较值为 null。当前没有逐期资金费分录，localFundingUsdcE6 为 null，禁止据此更新现金、抵押额度、成交手续费或 FIFO 盈亏。simulate_funding 仅用于演练入金。

### 按持久化成交对账

先构建并将本版 minuend-watch 放入 PATH。使用同一实例的高度和承诺，命令只读取回放成功的 status.btc_fills_v1 和 status.eth_fills_v1。localPositionsE8 分别显示 BTC 和 ETH 净仓位，未知返回 null。原 localPositionE8 保留 BTC 语义。

```sh
node tools/ua/cli.mjs match-fills hl rehearsal "$DIR" "$HEIGHT" "$PIN" < reports.json
node tools/ua/cli.mjs match-fills lighter rehearsal "$DIR" "$HEIGHT" "$PIN" < lighter-reports.json
```

输入形如 `{"account":"本地绑定地址","reports":[{"fillId":"fill-0","tid":42,"order":{}}]}`。将 order 替换为同场所 order 命令的完整输入。HL 需要 intent 和 evidence，以 tid 选中该订单内的一笔，不能用公开市场成交指认用户。Lighter 省略 tid，使用 order 内的 trade 和 accountIndex，单次只对照一个索引。该索引与本地地址的归属关系未经证明。每行显式提议一个配对，不自动猜测。拒绝重复使用同一本地记录或同一场所成交。

每行的 market 来自经过适配器核对的场所报告，必须与原生事件类型相同。不同市场可以使用同一场所成交号。同一市场按 HL 的时间与 tid 或 Lighter 的 trade_id 去重。原生 fill_id 在实例内仍全局唯一。ETH 数量字段为 sizeEthE8，BTC 仍为 sizeBtcE8。价格均为 priceUsdE6。HL 的 intent.coin 缺省为 BTC，ETH 需明确填写 ETH。单笔订单的观察窗口内另一市场净仓位须保持不变。

公开元数据取自 HL 测试网 [meta](https://api.hyperliquid-testnet.xyz/info)（POST，type 为 meta）和 Lighter 开发网 [orderBookDetails](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/orderBookDetails)。HL 的 BTC、ETH 分别位于 universe 的 3、4，报告按 coin 绑定，szDecimals 分别为 5、4。价格按[永续价格小数位规则](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/tick-and-lot-size)核对。Lighter 永续 BTC 为 1，ETH 为 0。网络重置后须复核配置，不套用到其他网络。

matched_comparable 仅表示方向、数量、价格及可比费用相符。different 列出双方数值。missing_local 表示所指本地记录不存在，missing_report 仅表示本次输入未覆盖该记录。HL 比较含 builderFee 的 USDC 费用。Lighter tradeFeeRaw 单位待核实，不比较费用。净仓位仅取本地历史，不用本次部分样本推算总仓位。盈亏、归属、配对和结算均未认证。不会更新现金或仓位。

### HL 公开成交核对

HL 测试网 `POST https://api.hyperliquid-testnet.xyz/info` 请求体 `{"type":"recentTrades","coin":"BTC"}`。从返回数组选一笔，只保留下面的公开字段。离线运行示例

```sh
echo '{"trade":{"coin":"BTC","side":"B","tid":16429203439684,"time":1798727828459,"px":"50736.0","sz":"0.0003"}}' | node tools/ua/cli.mjs order hl
```

按[官方计量约定](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/notation)，0.0003 BTC × 50736 USD/BTC 得 15.220800 USD。与 Lighter 共用 sizeBtcE8、priceUsdE6、notionalUsdE6 的单位。HL 仅计算乘积，不能独立比对场所名义额。不能精确表示到 E6 的乘积拒绝输出。市场方向不证明任何账户参加交易。

同一命令传入 `{intent,evidence}` 核对全仓账户成交。按 [userFills](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint) 的 USDC fee 汇总，builderFee 属于 fee 内含项，缺失保留 null。closedPnlRaw 原样展示，不推断扣费方式。按[入场价规则](https://hyperliquid.gitbook.io/hyperliquid-docs/trading/entry-price-and-pnl)，只在空仓起步、同向有成交时输出本地数量加权入场价 openingEntryUsdE6Ratio（分子除以分母后单位为 E6）。不以减仓成交均价重写成本。所有输出仅用于对账。

### Lighter 公开成交核对

运行 `node tools/ua/cli.mjs order lighter < report.json`。输入含 market、trade、accountIndex（十进制字符串），可选 account（含 index 与 positions）。从开发网 [市场](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/orderBookDetails) 和 [成交](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/recentTrades?market_id=1&limit=10) 选取字段，见 cli.test.mjs 的 137059 样本。仅投影所需字段，不要把纳秒 transaction_time 等大整数转为 JS Number。身份未验证。

- [官方读取格式](https://github.com/elliottech/lighter-agent-kit/blob/9798b37230d631b4a09a5a28d2436f5405a00992/references/schemas-read.md) 和 [OrderApi](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/docs/OrderApi.md) 区分十进制显示值和市场步数。本次 BTC 永续市场 1 的数量、价格和报价精度分别为 5、1、6，ETH 永续市场 0 对应 4、2、6，两个市场 quote_multiplier 均为 1。0.00017 BTC × 49855.2 USD/BTC = 8.475384 USD。名义金额不计入 USDC。
- [Trade](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/docs/Trade.md) 的 ask_account_pnl 对应减多，bid_account_pnl 对应减空。按账户侧与 is_maker_ask 选取 maker 或 taker 的费用及成交前 entry_quote。单笔整数费、成交前报价成本和盈亏保留原值，缺失用 null。[AccountPosition](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/docs/AccountPosition.md) 的 avg_entry_price 和累计 realized_pnl 单列，平仓后也可能保留。尚未核实精确成本法、费用扣除和舍入口径，不与 FIFO 合并。
- [固定 SDK 源码](https://github.com/elliottech/lighter-python/blob/fc23ddd3aeed2cc10469ac1a2c7b46a63a6d9e8b/lighter/models/trade.py) 分列交易费与 integrator 费用。order lighter 和 match-fills 按角色保留 tradeFeeRaw、integratorFeeRaw，缺失为 null。源码没有说明两者是否重叠、金额比例或成本舍入规则，feeUsdcE6 保持 null，不做加总或结算。[ETH 公开开发网](https://core-api.devnet.lighterevm.axiom.xyz/api/v1/recentTrades?market_id=0&limit=10) 本次 10 笔均有成交前报价成本，未返回费用或盈亏。139388 的名义金额为 13.321884，成交前报价为 13.335332，不能将差值直接当作实现盈亏。
- [READ_CORE](https://docs.lighter.xyz/evm/interop/reading-core-from-evm) 的 position 和 filledBaseAmount 按市场步数，entryQuote 按微 USDC。市场 makerFee、takerFee 是百万分率上限，API order_books 的费率是百分数，都不能直接当作单笔扣款。[转账](https://docs.lighter.xyz/evm/interop/tokens/token-transfers/evm-and-core) 的 acceptedAmount 为 Core 基础单位，退款为 EVM 最小单位金额减 acceptedAmount × tickSize。sendToEvm 成功仅代表已安排。上述链上字段可按区块查询，单次 RPC 或公共 API 报告均不提供独立最终性或入账权限。

### BTC 全仓风险场景

运行 `minuend-watch v2 risk rehearsal DIR HEIGHT PIN < scenario.json`。替换账户和 PIN，必须与指定快照一致。场所可选 hl 或 lighter。用 `node --test tools/ua/lifecycle.test.mjs` 离线复现两所案例。

~~~json
{"venue":"hl","account":"ACCOUNT","commitment":"PIN","position_e8":"1000","equity_e6":"9000000","maintenance_e6":"2000000"}
~~~

position_e8 为带方向 BTC 数量（每 BTC 一亿单位），用于标示场景方向并与已有成交记录核对。权益与维持保证金分别输入微 USDC 整数字符串，未根据仓位估算。三项均必填，缺失时拒绝。ledger 由原生快照重放产生。未验证正权益按零处理，负权益增加缺口。conservative_shortfall_e6 是保守缺口，excess_over_wallet_available_e6 是该缺口超过本账户可用备用金的部分。比较结果为零也不表示已补仓或可增加风险。排队、待退、待回款和其他场所余额均不抵扣。没有逐仓、撮合、强平或下单功能。

### 从风险场景规划演练预留

运行 `minuend-watch v2 plan-risk rehearsal DIR HEIGHT PIN < request.json > plan.json`。request.json 包含 scenario（上节完整场景）、permit（沿用 journal 中 reserve 的本地演练许可结构，使用未占用的 id 和递增 nonce）及 block（演练区块高度）。仅接受原账户、原场所、to_core、max_fee 为字符串 0 的路线。限额须覆盖保守缺口。

已有预留或排队时等待，备用金不足时提示等待到账或评估减仓。无缺口时不预留。仅 reserve_local_cash 返回可供检查的 event 和 preview_commitment。规划在私有状态执行原生预留校验，不写快照。检查金额和许可后，在相同高度用原请求确认预留。已有的 apply 单事件入口继续兼容。

```sh
PREVIEW=$(jq -er 'select(.decision == "reserve_local_cash") | .preview_commitment' plan.json) &&
minuend-watch v2 reserve-risk rehearsal "$DIR" "$HEIGHT" "$PIN" "$PREVIEW" < request.json &&
minuend-watch v2 status-holds rehearsal "$DIR" "$((HEIGHT+1))" "$PREVIEW"
```

reserve-risk 和 reserve-portfolio 都只接受 rehearsal。程序在指定前态上重新规划、比对预览承诺，用相同的快照字节执行推导的事件，再核对执行结果，最后发布下一高度。没有可预留事件、预览不匹配或目标高度已存在时不会覆盖快照。预览承诺标识预计的账本结果，不能代替用户签名或证明场所权益。预留仅锁定演练备用金，未转账、未成交或增加场所信用。复现见 `node --test tools/ua/lifecycle.test.mjs`。

### 取消未发送的演练预留

仅限 rehearsal。先用 status-holds 找到阶段为 reserved 的 ID，确认仍需保留的较早许可都已处理。**revoke-through 影响本实例中所有序号不超过 NONCE 的许可**，不会自动释放任何预留。已有合适的撤销高度时，直接从该高度执行 cancel-unsent，勿重复提高撤销水位。

下面的 HEIGHT 和 PIN 是撤销前的当前高度及承诺，NONCE 是明确选择的撤销上限，BLOCK 是演练观察区块。ID 是要释放的单个本地预留。单独准备演练取消回执 `$DIR/receipt.json`，含原 binding、唯一 tx 与 index 组合、非递减 block。BEFORE_E6 和 AFTER_E6 分别填演练观察到的钱包前后总额，单位为微 USDC，不能用扣除预留后的可用额。只有模拟输入明确确认序号已失效时才使用 --nonce-invalidated。该标志不能证明外部事实。

```sh
minuend-watch v2 revoke-through rehearsal "$DIR" "$HEIGHT" "$PIN" "$NONCE" "$BLOCK" > "$DIR/revoked.json" &&
REVOKED=$(jq -er .commitment "$DIR/revoked.json") &&
minuend-watch v2 status-holds rehearsal "$DIR" "$((HEIGHT+1))" "$REVOKED" > "$DIR/locked.json" &&
minuend-watch v2 cancel-unsent rehearsal "$DIR" "$((HEIGHT+1))" "$REVOKED" "$ID" \
  --nonce-invalidated "$BEFORE_E6" "$AFTER_E6" < "$DIR/receipt.json" > "$DIR/released.json" &&
RELEASED=$(jq -er .commitment "$DIR/released.json") &&
minuend-watch v2 status-holds rehearsal "$DIR" "$((HEIGHT+2))" "$RELEASED"
```

这是两笔独立的本地操作。若取消失败，已发布的撤销仍然生效。保留 revoked.json，在撤销后的高度核对承诺和未发送状态，再单独重试取消。已入队、余额不符或未撤销的预留不能释放。取消只恢复本地可用余额，不生成退款或场所到账。组合拆分后应选择相应子许可 ID。

用 `node --test --test-name-pattern='funded trade|one persisted portfolio hold' tools/ua/lifecycle.test.mjs` 复现单市场与组合操作。

### 成交后预留与回款

已有 BTC 成交记录时，plan-risk 返回的预留事件为 risk_reserve_v1，显式 apply 后会保存场景、许可、金额和观察高度。回放时从同一段历史重算前序承诺、仓位和资金缺口。无成交历史时沿用普通 reserve。场景仅用于离线演练，不能证明交易所权益或授权真实扣款。

运行 `node --test --test-name-pattern="funded trade" tools/ua/lifecycle.test.mjs`。两所分别从演练资金入场，建仓后预留 0.5 USDC，平仓后撤销未发送的预留，再将本金退回原账户。每步独立重启回放，最后再读预留高度。盈亏、报告费用均未实际结算。

### 演练出场预留

在已有 Core 可用余额的 rehearsal 目录中，准备绑定同一账户的完整 to_wallet 演练许可 permit.json。BLOCK 为观察区块，AMOUNT_E6 为微 USDC 正整数字符串。预留会占用 Core 可用余额，不会入队或增加钱包现金。使用原许可 ID 接续下节 queue。

```bash
set -eo pipefail
NEXT=$(minuend-watch v2 reserve-withdrawal rehearsal "$DIR" "$HEIGHT" "$PIN" "$BLOCK" "$AMOUNT_E6" < permit.json | jq -er .commitment)
minuend-watch v2 status-holds rehearsal "$DIR" "$((HEIGHT+1))" "$NEXT"
```

从仓库根目录运行 `node --test --test-name-pattern='one persisted portfolio hold' tools/ua/lifecycle.test.mjs`，复现 HL 提回 2 USDC 和 Lighter 退款 0.8 后提回 1.2 USDC 的演练。

### 演练资金与 Core 结果

仅限 rehearsal。init 仍以零余额创世。用 `minuend-watch v2 simulate-funding rehearsal DIR HEIGHT PIN AMOUNT_E6 BEFORE_E6 AFTER_E6 < receipt.json` 登记演练资金，提供独立的模拟回执和钱包总额变化。不会生成许可或连接交易所。

入队后用 `minuend-watch v2 core-result rehearsal DIR HEIGHT PIN ID REQUEST BLOCK executed|rejected_final ACCEPTED_E6 FEE_E6 CORE_BEFORE_E6 CORE_AFTER_E6 [SCHEDULED_TX]` 登记结果。金额为微 USDC 整数字符串。BLOCK 必须晚于入队区块。只在 Lighter 有待退或待回款时传入模拟调度交易哈希。HL 不允许部分入场。rejected_final 只适用于明确拒绝且实收与费用均为零的提回。待收金额仍需单独 deliver 才可使用。下例使用 journal 已有的演练预留样本。

### 登记演练入队

已有有效预留时运行 `minuend-watch v2 queue rehearsal DIR HEIGHT PIN ID REQUEST BEFORE_E6 AFTER_E6 < receipt.json`。ID 为预留编号，HL 的 REQUEST 为回执交易哈希去掉 0x，Lighter 使用规范十进制请求号。回执仅含 binding、tx、index、block。钱包总额取演练观察的前后值，按微 USDC 计。入场时扣除发送额，提回时钱包暂不变。入队只记录在途，不代表到账，也不会下单或生成许可。

在仓库根目录用 Bash 设置 `VENUE=hl` 或 `VENUE=lighter`，确保 Node、jq、minuend-watch 在 PATH 中。以下示例使用现成夹具中的许可和回执。

```bash
set -euo pipefail
DIR=$(mktemp -d)
node tools/ua/cli.mjs journal "$VENUE" > "$DIR/journal.json"
v2() { minuend-watch v2 "$1" rehearsal "$DIR" "${@:2}"; }
field() { jq -er "$1" "$DIR/journal.json"; }
PIN=$(field .binding | v2 init | jq -er .commitment)
PIN=$(field '.events[0].receipt' | v2 simulate-funding 0 "$PIN" \
  "$(field '.events[0].amount')" "$(field '.events[0].wallet.before')" "$(field '.events[0].wallet.after')" | jq -er .commitment)
PIN=$(field '.events[1]' | v2 apply 1 "$PIN" | jq -er .commitment)
NEXT=$(field '.events[2].receipt' | v2 queue 2 "$PIN" \
  "$(field '.events[2].id')" "$(field '.events[2].request')" \
  "$(field '.events[2].wallet.before')" "$(field '.events[2].wallet.after')" | jq -er .commitment)
v2 replay 3 "$NEXT" > "$DIR/replayed.json"
v2 status-holds 3 "$NEXT" | jq '{available,reserved,queued_to_core,active_holds_v1}'
result() { field ".events[3].$1"; }
scheduled=()
if [[ "$VENUE" == lighter ]]; then scheduled=("$(result scheduled_tx)"); fi
END=$(v2 core-result 3 "$NEXT" "$(result id)" "$(result request)" "$(result block)" \
  "$(result outcome)" "$(result accepted)" "$(result fee)" "$(result core.before)" \
  "$(result core.after)" "${scheduled[@]}" | jq -er .commitment)
v2 replay 4 "$END" > "$DIR/core-replayed.json"
v2 status 4 "$END" | jq '{available,core_balance,pending_refund,queued_to_core}'
```

入队时 HL 可用 1 USDC、在途 2，Lighter 可用 0、在途 1500。两者未发送预留均为零。登记结果后两所在途均为零，HL 的 Core 余额为 2 USDC，Lighter 为 1200，另有 300 待退款。入场与提回的完整离线验收可运行 `node --test --test-name-pattern='one persisted portfolio hold|custody lifecycle' tools/ua/lifecycle.test.mjs`。

### 登记演练回款和退款

先用 status-holds 找到 pending_return 或 pending_refund。ID 是本地预留编号，REQUEST 是对应场所请求号。AMOUNT_E6 和钱包总额 BEFORE_E6、AFTER_E6 都取自独立的演练观察，使用十进制微 USDC 整数字符串。receipt.json 只含 binding、tx、index、block。不得将外部 API 回执当作真实结算证明。

```sh
minuend-watch v2 deliver rehearsal "$DIR" "$HEIGHT" "$PIN" "$ID" "$REQUEST" "$AMOUNT_E6" "$BEFORE_E6" "$AFTER_E6" < receipt.json > delivered.json &&
minuend-watch v2 status-holds rehearsal "$DIR" "$((HEIGHT+1))" "$(jq -er .commitment delivered.json)"
```

每次核销一笔完整待收金额，原生执行器按既有阶段区分回款和退款。部分交付产生的待退款可以核销，不支持把同一笔待收任意拆小。分批提回使用不同请求。金额不符、回执重复或请求不匹配时不发布新快照。复现用例见下节。

### 分批回款与待退资金

`minuend-watch v2 status rehearsal DIR HEIGHT PIN` 的 unsent_risk_hold 显示未发送的风险预留。其 amount_e6 已包含在 reserved 中。scenario_at_reservation 是当时的离线输入，reserved_at_height 可用来定位原快照。position_matches 仅比较净仓位数量，不能证明风险数据仍有效。revoked 和 expired_at_observed_block 按账本撤销记录及最后观察区块判断，均不会自行释放现金。入队或明确取消后不再显示此字段。

运行 `node --test --test-name-pattern="splits withdrawals" tools/ua/lifecycle.test.mjs` 复现 Lighter 离线场景。1,500 USDC 中 1,200 进入 Core、300 待退。首次提回 700 后 Core 仍有 500。预留 700 时可用现金为零，退回 300 后仅这 300 可用。平仓、撤销并确认未发送后释放 700，再以独立请求提回余下的 500。最终本金 1,500，累计回款 1,200、退款 300。演练 FIFO 盈亏和报告费用未进入现金。

### 双场所只读对账

需要按请求核对占用时，用同一份输入运行 `node tools/ua/cli.mjs overview --holds < refs.json`。分别读取 `venues.hl.active_holds_v1` 和 `venues.lighter.active_holds_v1`。字段含义见[按请求查未完成资金](#按请求查未完成资金)。每个场所的明细与汇总取自同一次原生回放。相同的本地 id 可能出现在两边，必须按场所和账户分别处理。不要把明细再加到汇总余额中。不加选项时维持原有输出。

先确保 minuend-watch 已编译且在 PATH 中。运行 `node tools/ua/cli.mjs overview < refs.json`。输入模板如下，请替换目录、账户和各自独立留存的承诺。

~~~json
{
  "hl": {"mode":"rehearsal","dir":"./hl","height":3,"pin":"HL_CURRENT","previous":"HL_PREVIOUS","account":"HL_ACCOUNT"},
  "lighter": {"mode":"guarded","dir":"./lighter","height":0,"pin":"LIGHTER_GENESIS","previous":null,"account":"LIGHTER_ACCOUNT"}
}
~~~

pin 为该高度的 64 位小写十六进制承诺，previous 为上一高度的承诺，创世用 null。账户取对应 binding.account。Rust 从指定历史重算当前及前序承诺。任何一侧校验失败都不输出报告。

venues 下各自显示来源、模式、账户、检查点和微 USDC 字符串。available 是可用备用金，queued_total 是两个方向排队金额之和，方向见 queued_to_core 和 queued_to_wallet。awaiting_wallet 为待回款和待退款之和，不含尚在排队的金额。汇总字段与其分项不可重复相加。两个高度独立选择，读取不保证同时性，不证明账户归属、外部到账或最终性，不跨所合并保证金。rehearsal 是演练，guarded 仍限零余额创世。

## 同时跟随演练资金与签名策略

### 复现长历史重启

在仓库根目录执行以下可选测试。它会在两个临时目录各自写入数百个快照，使用本机回环端口和临时测试密钥，结束时清理目录。默认测试不包含这项计时。

```sh
UA_LONG_HISTORY=1 node --test --test-name-pattern="long rehearsal node" tools/ua/runtime.test.mjs
```

Lighter 演练在 9 条资金往返事件中插入 300 条成对开平仓的成交报告。第一轮追至高度 304，保留 300 USDC 待退款。双方停止后，从同一目录重启并追至 309。serveMs 计到两条历史都已监听，followMs 从启动接收进程计到两条历史都追平。cashBytes 只含资金历史响应体。另测目标头 309 上的历史高度 304、两批五页现金流水和双历史状态面板。计时没有通过阈值，验收以回放结果为准。

### 启动两个本机节点

先在来源终端运行一个进程，同时提供两条历史。确保 minuend-watch 在 PATH 中。SOURCE 和 DIR 是两个不同节点的目录，各自已初始化同一场所、账户和资产范围的 rehearsal 与 signed 历史。四个文件均为各端独立留存的测试承诺数组。

```sh
node tools/ua/cli.mjs serve-node SOURCE source-funds.json source-policy.json 43125 43126
```

来源须已具备两个目标高度。看到 custody 和 policy 各自的 listening 事件后，在另一个终端启动接收进程。也可以在来源命令中同时省略两个端口，按 listening 事件里的实际端口填入下方命令，资金在前、策略在后。

```sh
node tools/ua/cli.mjs follow-node DIR funds.json policy.json 43125 43126
```

- 启动时回放两侧已有历史并核对账户范围。不要对同一目录再启动其他跟随器。各端按对应历史独立追加承诺并原子替换文件。
- 每条进度事件用 history 标出 custody 或 policy。来源暂离线会使对应循环重试，另一条继续运行。单条 synced 仅代表该历史追到本轮目标。查看整体进度请使用下方 status。
- 分别按 Ctrl+C 或发送 SIGTERM。来源两条循环各输出 server-stopped，接收端各输出 follower-stopped，两个进程各自输出 stopped 后退出。重启时保留数据目录和承诺前缀，按相同顺序运行上述命令，只补齐缺段。若检查点文件损坏或已有承诺被改写，请先核对本地文件。
- 仅限离线演练。两个测试目标独立选择，不能据此认定真实到账或链上最终性。

### 配置备用来源

在三个终端分别执行，两个来源使用不同的独立目录和各自的承诺文件。接收端只运行一个 follow-node。

```sh
node tools/ua/cli.mjs serve-node PRIMARY primary-funds.json primary-policy.json 43125 43126
node tools/ua/cli.mjs serve-node BACKUP backup-funds.json backup-policy.json 43127 43128
node tools/ua/cli.mjs follow-node DIR funds.json policy.json 43125 43126 43127 43128
```

每个来源依次提供资金和策略端口，所有回环端点必须互异。资金按 43125、43127 重试，策略按 43126、43128 独立重试。查看 failover 事件中的 history、sourcePort 和 nextPort。每轮从首选来源开始。仅跟随资金时可用 follow-rehearsal DIR funds.json 43125 43127。来源不能改变接收端目标，也不参与投票或结算。

## 同一演练节点的双历史状态

先用 follow-node 同步同一 DIR 下的资金与策略目录，也可分别使用 follow-rehearsal 和 follow-local。两者须各自初始化，使用独立留存的承诺文件。将 hl 换为 lighter 可查询另一场所自己的节点。

```sh
node tools/ua/cli.mjs status hl rehearsal DIR --sync funds.json policy.json
```

输出 account-panel/v2。custody_sync 和 policy_sync 各自列出本地已验证的连续高度 localHeight、目标 targetHeight、对应承诺和 remaining。两边分别以本次读取的承诺文件末尾为上限。只有两边 remaining 都为 0，node_sync.status 才显示 caught-up。任一侧落后时显示 behind。若任一已回放承诺不符或两侧场所与账户范围不一致，命令失败且不输出组合状态。

custody 和 markets 来自资金本地高度的原生事件回放。查询不写入账本，两条历史分开读取，没有共同的原子高度。只表示追到指定本地目标，不代表外部到账、链上最终性或实时远端进度。

## 账户与策略同步联查

在 PATH 中准备好 minuend-watch。原 status 命令可追加两个策略同步参数，以下示例使用 HL，Lighter 将 hl 换成 lighter 并提供该场所自己的目录和承诺。

```sh
node tools/ua/cli.mjs status hl rehearsal DIR HEIGHT PIN --sync SIGNED_DIR pins.json
```

custody 取自指定高度的资金回放，金额以微 USDC 字符串表示。available 为可用备用金，pending_refund 和 pending_return 尚未到账，refunded_total 和 returned_total 是累计流量。markets 按 BTC、ETH 列出 position_e8 及本地 FIFO 归因，缺少成交记录时返回 null。盈亏和报告费用不调整现金。

policy_sync 独立重放 signed 历史，核对场所、账户、链、代币、epoch、资产与精度。匹配仅表示两份数据的这些字段一致，不证明归属。策略追平只针对 pins.json，不能证明资金同步、到账或最终性。两次读取没有共同原子高度。任一失败都不输出组合报告。

### 接收端能复现哪些结果

policy_sync 中的 operations、limit_e6 与 policy_root 来自接收端原生 signed 回放。limit_e6 是单笔操作上限，不是余额。includes_custody_history 固定为 false。见 crates/minuend-dag/src/v2.rs 的 Op、crates/minuend-usdc-v2/src/signed.rs 的 Policy 和 crates/minuend-watch/src/v2_cli.rs 的导入分支。签名操作只有设置上限、撤销和本地预留。signed 从零余额开始，无法用 rehearsal 余额预留，也无法导入成交、组合预留、执行结果或退款交付。

仅执行 catch-up 后，空接收端没有 rehearsal 快照，联查会失败。联测另行导出 rehearsal 事件，接收端用独立留存的演练承诺逐高度重算，未复制资金快照。演练资金事件可通过 follow-rehearsal 单独同步，生产资金事件仍缺外部独立证明。现有策略承诺不覆盖这些事件。

```sh
node --test --test-concurrency=1 --test-name-pattern='account panel|one persisted portfolio hold|catch-up discovers' tools/ua/runtime.test.mjs tools/ua/lifecycle.test.mjs
```

### 只读核对资金历史

在两个已经分别初始化的 rehearsal 目录上执行。源端使用独立留存的高度和承诺。接收端准备自己的 custody-pins.json，其中按高度 0 至目标排列每一步预期资金承诺。不要从收到的事件包生成预期值，也不能使用 signed 策略承诺。

```sh
minuend-watch v2 export-history rehearsal SOURCE HEIGHT PIN > events.json
minuend-watch v2 verify-history rehearsal DEST 0 custody-pins.json < events.json
```

导出器先回放指定快照，输出 minuend/usdc/rehearsal-events/v1 域和有序事件。核对器只读取本地创世快照，调用原生执行器逐步检查前后承诺。全部相符才输出与 status 同结构的报告，不发布快照。只适合短历史，逐步重算前缀的成本随事件数平方增长。文件上限各 8 MiB。核对不能证明承诺来源、签名授权、所内到账或最终性，未接入自动同步。

### 离线补写演练资金历史

需要持久化时，使用同一份完整事件文件和独立留存的全高度测试承诺。接收端必须已初始化同一 rehearsal 创世，目标目录只用一个写进程。

```sh
minuend-watch v2 import-history rehearsal DEST 0 custody-pins.json < events.json
minuend-watch v2 replay rehearsal DEST HEIGHT PIN
```

参数 0 指从创世校验。先在内存中检查全部转换、每步承诺及目标范围内所有现存快照。发现缺口后又有更高快照、现存内容冲突或承诺不匹配，均在写入前停止。通过后再次执行同一批事件，只逐高度发布缺失后缀。完整重试不写快照。磁盘或进程中断可能留下已完成的连续前缀，重跑原命令续接。只用于短历史，未实现整批文件事务。输出对应目标高度的 status，不能证明测试承诺来源、外部到账或最终性。不会向 signed 或 guarded 写入。

### 本机演练资金追赶

```sh
minuend-watch v2 catch-up-history rehearsal DEST SOURCE custody-pins.json
```

两目录分别初始化同一演练创世。使用接收端独立留存的完整资金承诺数组，末项指定目标。命令从源端该高度的快照提取原生事件，复用导入校验及逐高度发布。已齐时仅复核本地。输出 start、end、written 和目标 commitment。写入按缺失高度递增，仍需完整回放，适合短历史、单写进程。与 signed 策略追赶分别运行，不共用承诺文件，不连接网络。

## Signed V2 本地检查点

本节更新上一节的授权进度。新增独立的 signed 模式。原 guarded 与 rehearsal 快照无法转换为 signed 状态。首次使用须从独立可信来源固定创世配置、所有者公钥、唯一实例标识和初始承诺。此处的所有者是本地账本管理员，不能据此证明对交易所账户或链上地址的控制权。

- `minuend-watch v2 init-bound signed DIR` 仅创建全新零余额双公钥实例。标准输入为 `{"genesis":{"binding":…,"owner":…,"instance":…},"owner_spki":…}`，owner_spki 为规范的非压缩 secp256k1 SPKI DER 标准 Base64。实际测试配置见 obyte-local/experimental/batch_vectors.json，使用其中 config 作 genesis，params.owner_spki 作 owner_spki。不要把测试密钥用于真实账户。两种初始化均要求 usdc-v2/signed 目录尚不存在。保管初始 commitment，后续 replay、apply-dag 和 stage-next 仍用 signed 模式和独立固定的前后承诺。
- `minuend-watch v2 init signed DIR` 从标准输入读取包含 binding、owner、instance 的 JSON。owner 是 32 字节 Ed25519 公钥，instance 是独立的非零 32 字节标识，两者均为小写十六进制。创世余额和单笔上限为零。
- `minuend-watch v2 draft signed DIR HEIGHT PIN` 读取操作并返回 body 和 message_hex，无签名或持久化动作。message_hex 表示带域的原始消息字节。创世哈希覆盖版本、USDC 资产和精度、所有者、实例及交易所绑定。第一笔的父引用等于创世哈希。后续父引用覆盖上一个单元及其签名。nonce 从 1 开始连续递增。
- `minuend-watch v2 apply signed DIR HEIGHT PIN` 只接收 body 和 signature 两个字段。signature 为 64 字节小写十六进制 Ed25519 签名。验签、权限与守恒检查全部通过才发布下一高度。
- `minuend-watch v2 replay signed DIR HEIGHT PIN` 从创世重验全部单元。PIN 是独立保管的 commitment，覆盖创世、单元链、策略和余额证明根。单独的余额根不能代替 PIN。

操作仅包含 set_limit、revoke_through 和 reserve。上限与金额使用六位微单位的规范十进制字符串。撤销水位只增不减，作用于指定序号及之前的预留授权，不释放已有锁定。预留只能锁定本地可用余额，不能向外发送。未实现外部入金操作，任何正额预留均无法从空创世成功。单笔和策略批次共用同一份 signed 历史。多人共识、外部证明、真实提款和 AA 发布均未开放。

新增验证命令如下，另请运行上一节的 Rust 和 Node 回归。Rust 验签正例来自 RFC 8032 第 7.1 节公开向量，Node 测试使用仅存在于内存的临时 Ed25519 测试密钥，独立编码测试消息并签名。HL 和 Lighter 均经过限额更新、撤销、重启、回放和快照篡改测试。拒绝后核对目录内容、所有快照字节和回放结果，另用两个有效写入竞争同一高度。策略正例仅在单测用模拟回执注入余额，不向 signed 入口开放。

```sh
cargo test --locked -p minuend-dag --lib v2::
cargo test --locked --workspace --no-run
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

### 双父批次只读预演

`minuend-watch v2 review-dag signed DIR HEIGHT PIN` 重验已固定的 signed 快照，再在内存里对完整候选批次验签、排序和执行策略。输入包含 anchor、nodes、signature，anchor 必须等于 PIN。每个节点含 parents 和 op，仅支持 set_limit、revoke_through。单批 1 至 256 个节点。根节点只引用 anchor，其他节点引用一或两个批内节点，父标识严格递增。缺父、重复、环和部分有效的批次均整体拒绝。

节点标识为紧凑 JSON 数组 `["minuend/usdc/review-node/v2",anchor,node]` 的 SHA-256 小写十六进制。所有者对紧凑 JSON 数组 `["minuend/usdc/review-batch/v2",anchor,sortedIds]` 的 UTF-8 字节作一次 Ed25519 签名。字段顺序与独立测试向量见 runtime.test.mjs。验签覆盖整组节点，输入顺序不影响结果。预演按研究分支的 MAX_PARENTS 和 ready_linearized 规则进行 Kahn 拓扑排序，每步选择就绪集中标识最小的节点。

PR #61 要求隔离签名域、状态和回放。上述批次编码是本地约定，未定义网络共识。只输出顺序及预期限额和撤销水位，不返回可提交的新状态承诺。预演不受理余额操作，不能用批次签名执行 apply。尚未解决多方授权、跨批分叉选择、网络数据可用性和最终性。按历史 PIN 回放不能证明它是最新状态。

### 双父批次提交与恢复

`minuend-watch v2 apply-dag signed DIR HEIGHT PIN` 在既有 signed 账本写入一个完整的策略批次。输入仍是 anchor、nodes、signature，沿用预演的节点标识与排序。提交时，所有者必须单独签署紧凑 JSON 数组 `["minuend/usdc/commit-batch/v2",anchor,sortedIds]` 的 UTF-8 字节。预演签名无法授权写入，提交签名也不能替代单笔签名。所有测试只使用离线临时密钥。

1. anchor 等于当前独立保存的 commitment，是唯一允许的批外前驱。缺失前驱直接拒绝。候选图必须在本批内闭合，不缓存孤儿节点。
2. 批次只允许 set_limit 和 revoke_through。系统在内存中按拓扑顺序执行所有节点，任一步校验失败都不会发布。提交后，同一目录里只新增一个按规范顺序保存的快照。若多个写入竞争同一高度，只有一个能创建该文件。
3. height 统计已发布的单笔和批次数量。operations 统计累计的操作数，最多 4096。一个四节点批次使 height 增加 1，operations 增加 4。后续单笔的 nonce 是 operations 加 1。不得按快照高度推算 nonce。
4. 快照中单笔沿用原格式，批次记录为 `{"batch":{...}}`。批次后的 parent 为紧凑 JSON 数组 `["minuend/usdc/committed-batch-id/v2",operations,batch]` 的 SHA-256 小写十六进制，其中 batch 按 anchor、nodes、signature 排列，nodes 采用规范拓扑顺序。
5. `minuend-watch v2 replay signed DIR HEIGHT PIN` 从创世逐项重建。遇到批次时依据先前已验证的记录独立重算 anchor，复核签名、节点顺序和策略，再对照最终 PIN。历史文件不能提供最新性保证。发布时若遇到存储故障，应先核对目标高度与完整回放结果再决定是否重试。

此入口仅提供单机、单所有者的原子批次提交。尚无跨批任意父引用、不同所有者联合授权、分叉选择或网络最终性。批次不能预留余额、接收外部入金、执行跨链划转或发起提款。HL 与 Lighter 的测试只验证各自隔离的本地状态，不代表场所成交或资金到账。

### 执行器恢复与旧版发布隔离

旧 Obyte 研究链的 CHAIN_ID 也是 minuend-v2。不能根据这个字符串决定是否开启 USDC。Rust 调用方通过 minuend_exec::Engine::open_versioned 选择 Recovery::LegacyObyte 或 Recovery::SignedUsdcV2。签名模式必须传入独立保管的高度和承诺。快照缺失、损坏或承诺错误时返回错误，只有显式 SignedStore::initialize 才创建创世。现有 signed CLI 使用同一执行器恢复、提交单笔与批次。guarded 和 rehearsal 继续隔离。

使用独立、可信、非共享的存储根目录。旧执行器拒绝将 usdc-v2 目录识别成旧创世。V2 根目录如含旧版快照或 nonce 日志则拒绝使用。不要同时用两种版本初始化同一空目录。这些检查不提供跨进程版本协商。

旧 watcher 和结算器要求 Obyte 链 ID、断言版本 1 以及旧格式帧。旧发布脚本在加载 testkit 前拒绝 V2 文件。旧脚本没有接入 V2 资金证明、争议或发布功能。禁止把本机验签结果解释为外部到账或者多方共识。

```sh
cargo test --offline --locked --workspace --no-fail-fast
CARGO_NET_OFFLINE=true node --test --test-concurrency=1 tools/ua/*.test.mjs obyte-local/test_usdc_v2.js
node obyte-local/test_batch_frames.js
```

### 只读后继验证

`minuend-watch v2 verify-next signed DIR HEIGHT PIN NEXT_PIN < candidate.json` 使用原生执行器打开本地可信高度，再校验来自另一个副本的完整 signed 快照。候选必须采用规范快照字节，只增加一个高度。先重放候选并核对 NEXT_PIN，再重放其前缀并核对本地 PIN。两个承诺都应从独立可信来源获取。命令不写入快照、不投票，不证明网络最终性或任何外部资金到账。

```sh
node --test --test-name-pattern=verify-next tools/ua/runtime.test.mjs
```

若本机已保存下一高度，verify-next 还要求候选与该高度的快照逐字节一致。即使两者由同一所有者合法签署，冲突也会被拒绝。差异可能源于本地文件损坏，不能单凭拒绝判定签署方作恶。本机尚未保存后继时只验证候选，不锁定分支。检查仅反映读取时的本地状态，不保证之后没有并发发布。

按 docs/PROTOCOL.md 第 1、5 节，研究分支使用乐观 DAG 和 Obyte 争议结算。gossip 只负责同步，PERP 投票只用于治理。V2 尚未实现可验证的链上提交、挑战后重提或最终化。不能用所有者签名或先收到的本地副本选择最终分支。

### 两个独立数据目录的离线追赶

从仓库根目录运行以下命令。测试会构建锁定依赖的 minuend-watch，每次调用都启动新进程。

```sh
node --test --test-concurrency=1 --test-name-pattern='independent stores' tools/ua/runtime.test.mjs
```

HL 与 Lighter 各自运行一组。两个目录分别执行 signed init，共用公开创世配置。源端写入单操作、四步双父 DAG、再一笔单操作。追赶端先用 verify-next 核对每个候选，确认没有写入下一高度，再用原签名输入执行 apply 或 apply-dag。DAG 节点按相反顺序输入。两端逐字节比较高度 0 至 3 的快照和高度 2 的 stage-next 记录，核对逐步 trace，并从每个历史高度重启回放。

测试程序负责传递候选、原始操作和预期承诺。没有复制存储目录或向追赶端传递私钥。尚需验证网络传输、缺失历史获取、权威检查点选择及链上争议结算。该场景只覆盖 signed 策略操作，不验证 V4 用户部署流程或任何外部资金。

### 将争议声明与本地回放对照

在 PATH 中优先使用本机可信的 minuend-watch。分别独立固定前后状态承诺，运行下列只读检查。HEIGHT 是前驱高度，SNAPSHOT 是下一高度的规范签名快照，CLAIM 是原始执行器输出的完整 Head，允许末尾带一个换行符。不要经浮点 JSON 工具重写声明。

```sh
node obyte-local/tools/check_usdc_v2.js --signed DIR HEIGHT PRE_PIN POST_PIN SNAPSHOT CLAIM
```

工具调用 verify-next 校验版本、签名、前驱和后继，并逐字节核对声明。检查器从同一候选快照复算创世承诺、累计操作数，按创世绑定核验余额行、供应守恒和余额根，并用原始 u64 撤销水位复算 signed-head/v2 承诺。相同余额根不能替代前后承诺。检查依赖可信的本机执行器，不等同于独立实现全部状态转换。未建立链上争议谓词、外部回款证明或网络最终性。后续需审查 AA 可验证的见证编码、复杂度预算和提交权限。

### 从已提交的签名状态提取本地争议材料

此处的提交指 signed 目录已落盘的单笔或 DAG 批次。下例核对高度 1 到 2 的变化。先独立取得两个可信承诺 PRE_PIN、POST_PIN，并将本机构建的 minuend-watch 放在 PATH 首位。DIR 使用已有的可信独立账本目录。CLAIM 指向原始 apply 或 apply-dag 输出的完整 Head 文件。可用下列 replay 命令在新的工作目录生成该文件。

```sh
SNAPSHOT="$DIR/usdc-v2/signed/2.json"
RECORD="$DIR/usdc-v2/staged/2.json"
minuend-watch v2 replay signed "$DIR" 2 "$POST_PIN" > "$CLAIM"
minuend-watch v2 stage-next signed "$DIR" 1 "$PRE_PIN" "$POST_PIN" < "$SNAPSHOT"
node obyte-local/tools/check_usdc_v2.js --staged "$DIR" 1 "$PRE_PIN" "$POST_PIN" "$SNAPSHOT" "$CLAIM" "$RECORD"
```

- stage-next 复用 verify-next，另要求本机下一高度的文件存在并与候选逐字节相同。只允许签名域内余额行全部为零且前后不变的策略操作。模拟回执、API 观察和旧凭证都不能用于暂存。
- 记录使用本地格式 minuend/usdc/local-stage/v2 和 ledger_version 2。previous_commitment、commitment 是完整的前后状态承诺。余额根单列，不足以识别分支。entry_id 取自执行器的后态 parent，绑定签名单元或规范 DAG 批次。operation_count 取操作数增量，snapshot_sha256 绑定原始规范文件。需要同时保留快照和两个独立固定的承诺。--staged 从真实回放结果重建记录，逐字节比较。不接受多余字段或结尾换行，应使用磁盘上的 RECORD。
- 写入用同步后的临时文件和独占硬链接。同一存储根的同一高度只有一个槽位，重试或并发竞争不会覆盖已有记录。遇到错误先检查落盘状态。记录按高度独立归档，不保证连续或最新，不构成全网防重放。验证其他副本提供的材料不证明其已落盘。
- 旧版 minuend_rollup.aa 要求 assertion_version 1、旧见证和森林根，旧发布器会拒绝本地记录。没有接入钱包、AA 提交或挑战。未来需单独绑定 V2 创世与首个前根，提供可用的批次数据和 AA 可验证的逐步授权与余额见证。只有能验证绑定争议 AA 的裁决及前根时才能处理失败高度重提，后代须重新核对父根。当前不自动覆盖、重提或判定最终性。

```sh
CARGO_NET_OFFLINE=true node --test --test-name-pattern=stage-next tools/ua/runtime.test.mjs
```

### 单笔 EVM 事件核对

`node tools/ua/cli.mjs receipt hl TX_HASH BLOCK_HASH LOG_INDEX FROM TO MICRO_USDC`。Lighter 把 hl 换成 lighter。只读请求使用相应测试环境的网络、部署检查点和 USDC 地址。提供事先记录的区块哈希、区块内全局日志索引和 Transfer 两端地址，哈希及地址使用小写 0x 十六进制，索引与正数微 USDC 使用无前导零的十进制，金额限 u64。适用于非零且不同地址间的转账。匹配返回单条 transfer，未找到、回滚、区块变化、金额或任一端不符都会退出失败。原单参数查询仍列出全部事件。

即使匹配也不能据此解锁或记账，详见[外部到账证据审查](EXTERNAL-EVIDENCE.md)。

### 暂存时导出最后一批 DAG 的本地执行轨迹

在首次暂存时选用下列命令。普通 stage-next 与此命令共用同一个不可覆盖的暂存槽。

    minuend-watch v2 stage-next signed "$DIR" 1 "$PRE_PIN" "$POST_PIN" --trace < "$SNAPSHOT"

标准输出为 minuend/usdc/local-dag-trace/v1，包含原 record 和 steps。磁盘仍只写原 11 字段记录。只接受实际已提交且通过原验签及零余额门槛的 DAG。单笔、错根或重复暂存会失败。每步沿用 review-node/v2 的 ID 和执行器拓扑顺序，在真实策略更新后计算以下紧凑 JSON 数组的 SHA-256。

    ["minuend/usdc/local-dag-step/v1",genesis,previous_commitment,height,index,operations,prior,operation_id,limit,revoked,balance_root]

index 从零开始，operations 为全历史累计次数，二者和 height 是整数。limit、revoked 是十进制字符串。首步 prior 等于前头，此后等于上一条 step_commitment。末步策略与余额可结合 record.entry_id 复算原 signed-head/v2，复算时 revoked 按原始 u64 数字编码。轨迹哈希不能直接作为签名头。现有 AA 未承诺此轨迹或验证多节点成员证明，不能据此推断逐操作授权、数据可用性或最终性。

### 在独立副本重算轨迹与导出相邻步骤

首次暂存将 stage-next 的 --trace 标准输出原样保存到 TRACE。副本至少需要前驱快照。前后承诺必须从轨迹之外独立固定。下列示例验证高度 1 到 2 的 DAG，第二条命令导出索引 0 和 1 的相邻状态。

    minuend-watch v2 verify-next signed "$REPLICA" 1 "$PRE_PIN" "$POST_PIN" --trace "$TRACE" < "$SNAPSHOT"
    minuend-watch v2 verify-next signed "$REPLICA" 1 "$PRE_PIN" "$POST_PIN" --trace "$TRACE" --step 1 < "$SNAPSHOT"

只读核验先检查候选的规范字节、签名、前后头、本地冲突和零余额条件，随后用 Rust 对最后一批完整重放。只接受与重算结果逐字节相同的轨迹，可有一个结尾 LF。核验通过后默认输出完整后头。指定 --step 时，索引必须是从零开始的规范十进制整数。输出 local-dag-opening/v1 包括完整前后头、暂存记录、按 Rust 字段顺序编码的节点、索引、上一步与当前步。索引 0 的 previous_step 为 null，前态来自 before。只要任意一步不匹配，即使请求其他索引也拒绝且无标准输出。复核时保留 u64 原始数字，避免 JavaScript 浮点舍入。

这些材料只用于定位差异。接收者必须取得完整签名快照和独立前后承诺再重放。相邻片段没有独立的 AA 成员证明、用户逐操作签名或数据可用性保证，也不会发布或确认任何候选。

### 本地增量同步

```sh
minuend-watch v2 sync-local signed DEST BASE_HEIGHT BASE_PIN SOURCE END_HEIGHT END_PIN
node --test --test-concurrency=1 --test-name-pattern='sync-local|independent stores' tools/ua/runtime.test.mjs
```

DEST 必须已独立初始化。两组高度和承诺分别固定本地起点和来源目标。命令先重放 SOURCE 的目标快照，比较完整起点前缀，再将后续单操作和 DAG 批次交给原生执行器逐高度持久化。目标快照包含完整操作历史，仍需读取整个目标文件。成功返回目标头，不代表当前最高头。

每个高度单独落盘。中断后可从最后已知检查点或原起点重试，已存在的相同高度只重放比对，遇到冲突会停止，先前完成的高度保留。只支持离线 signed 的单操作与 DAG 分支，不支持 V4 用户、网络发现、分叉选择、资金同步或 AA 最终性。调用方需另行确定预期承诺。

### 离线历史分段传输

```sh
minuend-watch v2 export-segment signed SOURCE BASE_HEIGHT BASE_PIN END_HEIGHT END_PIN > range.json
minuend-watch v2 import-segment signed DEST BASE_HEIGHT BASE_PIN END_HEIGHT END_PIN < range.json
node --test --test-name-pattern='segment transfer|sync-local' tools/ua/runtime.test.mjs
```

替换目录及独立确定的高度、承诺。两端均需已有起点，来源还需目标快照。文件按原始字节传递，不重排 JSON、不附加换行。每段最多 8 MiB，含格式名、起点承诺、终点高度与承诺，以及起点之后至终点的签名单操作和 DAG 批次。导出仍需读取来源完整快照。

导入先重放整段核对终点，再沿用 sync-local 逐高度持久化。输入中途截断时重传当前整段，已完成的前段无需重传。落盘中断可从原起点重试，逐高度比对已有记录。仅限离线 signed 策略，不含 V4 用户、资产或网络共识。

### Linux 导入进程中断恢复

```sh
node --test --test-concurrency=1 --test-name-pattern='segment recovery|segment transfer|sync-local' tools/ua/runtime.test.mjs
```

只对测试自行启动的 import-segment 子进程发送 SIGKILL。测试观察第一个正式高度文件出现，确认进程因信号退出，按实际留下的中间高度和已知承诺执行 replay，再从该高度重新导出剩余操作。重启导入后重传完整段，检查各高度文件 inode 保持不变、快照逐字节匹配来源、每个历史高度可独立回放。非 Linux 系统跳过强杀用例。进程退出不模拟机器断电或磁盘损坏。

### 本机 TCP 回环断连与重传

```sh
node --test --test-concurrency=1 --test-name-pattern='loopback reconnect|segment transfer|segment recovery' tools/ua/runtime.test.mjs
```

测试用临时端口绑定 127.0.0.1，将 export-segment 的原始字节通过 TCP 送入另一个目录的 import-segment 标准输入，每次传输后关闭连接和监听。首段从高度 0 到 1。第二段包含多父 DAG 与后一笔单操作，第一次传到一半便提前关闭发送端。接收端必须拒绝残段且仍可回放高度 1。测试随后新建连接，从高度 1 完整重传第二段，检查原文件未被替换，并逐高度核对快照和回放。

该测试使用离线生成的公开测试材料，私钥不经过连接。重试单位是整段。预期承诺由测试程序另行提供，本用例不启动常驻进程。持续跟随请见下方说明。

### 自动识别缺失段

`node tools/ua/cli.mjs catch-up DEST SOURCE < pins.json` 要求 PATH 中有 minuend-watch。输入为从创世起按高度排列的独立预期承诺 JSON 字符串数组，末项指定追赶目标。DEST 已初始化。命令检查连续本地历史，核对各高度承诺，在本机调用原生 export-segment 和 import-segment 补齐后缀。transferred 统计交给导入器的段字节，已齐时为零。逐高度检查会重复回放，适合短历史。仅支持离线 signed 策略，不发现远端、不选择最终分支。

### 双进程回环同步

在同一台机器的两个终端运行。两端都需要已构建的 minuend-watch 位于 PATH 中。SOURCE 和 DEST 为分别初始化的离线 signed 目录，使用相同的公开创世配置。两端分别准备 pins.json，包含从高度 0 起到目标高度的有序承诺数组，来源需自行确认。发送端只接受一次请求，等待连接最多 30 秒。

```sh
# 终端 A，读取首行 JSON 中的 port
node tools/ua/cli.mjs serve-once SOURCE < pins.json
# 终端 B，把 PORT 换成上面的数字
node tools/ua/cli.mjs pull-local DEST PORT < pins.json
```

接收端验证本地连续历史，若已到达目标则不连接，返回 transferred 为 0。否则默认通过 127.0.0.1 发送一条带有起点和终点承诺的请求，随后半关闭写端。独立请求格式名为 minuend/usdc/loopback-segments/v1，其中 v1 是这条 V2 回环消息的首版，与旧 DAG 的 WantUnits/HaveUnits 无关。服务端按高度逐个导出原生紧凑 JSON 段，以换行分隔。接收端逐条调用 import-segment，再 replay 目标头。transferred 只计算段字节，不含换行。发送端的字节计数不能证明接收端完成落盘。

中断后重新启动两条命令，接收端会重新确定起点。仅使用本机离线测试数据，不提供对等节点身份认证、自动选择分支、跨主机连接或最终性。重放成本随历史增长，当前面向短历史联测。

```sh
node --test --test-concurrency=1 --test-name-pattern='two CLI processes|catch-up discovers|loopback reconnect|sync-local|segment transfer' tools/ua/runtime.test.mjs
```

### 持续跟随本机历史

使用同一公开创世配置分别初始化两个离线 signed 目录。将 SOURCE、DEST 换为实际目录，各端使用自己独立确认的承诺文件。先在仓库根目录运行 `cargo build --locked -p minuend-watch`，每个终端执行 `export PATH="$PWD/target/debug:$PATH"`。在两个终端分别运行以下命令。示例端口可替换，发送端省略端口时会在 listening 事件中报告系统分配的端口。

```sh
node tools/ua/cli.mjs serve-local SOURCE source-pins.json 43121
node tools/ua/cli.mjs follow-local DEST dest-pins.json 43121
```

两端各自维护 JSON 数组，按高度排列从创世到目标的预期承诺。写入新历史后，在各自目录先写临时文件再原子替换对应的承诺文件。数组只能在尾部追加。发送端启动时重放目标，之后按请求重读文件。接收端每 250 毫秒检查一次本地目标，未变化时不发起新请求。停止更新目标文件不会自动采信对端新增的高度。

发送端默认监听 127.0.0.1，仅支持 IPv4 回环地址，一次处理一个连接。跟随进程串行调用原生检查、导入和回放。所有来源均失败后报告 retry 并退避 0.5 至 8 秒，恢复后按实际保留的连续高度继续。发送端重启要使用原端口。接收端重启后会验证原有快照，已追平时无需发送端在线。

用 Ctrl+C 或 SIGTERM 关闭。发送端停止接收新连接，等待当前请求完成，跟随进程结束当前轮次，退出时打印 stopped。仅供本机离线短历史，未接入 V1 gossip，无跨主机传输、自动发现权威承诺或最终性判定。

```sh
node --test --test-concurrency=1 --test-name-pattern='continuous local|three local nodes' tools/ua/runtime.test.mjs
```

### 多来源续接

两个独立来源和一个接收端分别启动，三个目录已用同一配置初始化，各自持有独立提供的承诺文件。

```sh
node tools/ua/cli.mjs serve-local SOURCE_A a-pins.json 43121
node tools/ua/cli.mjs serve-local SOURCE_B b-pins.json 127.0.0.2:43121
node tools/ua/cli.mjs follow-local DEST dest-pins.json 43121 127.0.0.2:43121
```

端点按优先级排列。serve-local、follow-local 和 pull-local 均支持端口或显式的 IPv4 回环地址加端口。单写 43121 等价于 127.0.0.1:43121，不能将两者重复列入同一来源列表。示例要求本机可绑定 127.0.0.2，否则可在两条命令中把该端点都换成 43122。通配地址、主机名和非回环地址均不接受。

每轮固定接收端目标，当前来源失败时重放本地前缀，输出 failover 及两端的 sourceHost、sourcePort、nextHost 和 nextPort，从已保存高度向下一来源续接。若本地前缀校验失败则停止。追平后下一次目标增加时从第一个端点开始。来源无权改变目标，切换无需重建目录或重启接收端。

### 查询和判断同步状态

服务和跟随进程运行期间，在第三个终端执行下列命令。即使进程已停止，也可以查询本地进度。

```sh
node tools/ua/cli.mjs sync-status DEST dest-pins.json
```

该命令只读本地数据，不连接服务。它从创世核对连续快照及相邻承诺，调用原生 replay 验证本地头。localHeight 是承诺文件范围内已验证的连续高度，targetHeight 是文件末项的高度，remaining 是两者之差。localCommitment 和 targetCommitment 分别给出对应承诺。未提供承诺的更高文件不计入结果，校验失败时命令以非零状态退出。

| 来源 | status | 含义及操作 |
|---|---|---|
| sync-status | behind | 尚有缺段。检查跟随进程的实时事件 |
| follow-local 的 progress | syncing | 已连接，开始请求或已成功导入一个中间高度 |
| follow-local 的 retry | offline | 指定回环端口拒绝连接。按原端口重启服务，跟随进程会自动重试 |
| follow-local 的 retry | retrying | 其他拉取失败。查看 reason 与 retryMs，核对两端的目标承诺及源端历史 |
| 两者 | caught-up | 本地已重放至此次指定目标。此时无需连接，不能据此判断对端在线 |

例如本地高度 2、目标 4 时，静态查询显示 behind 和 remaining=2。服务恢复后可在跟随日志中观察到高度 2、3 的 syncing，随后是高度 4 的 caught-up。只有追加新的独立承诺才会推进目标。关闭请对各自进程使用 Ctrl+C 或 SIGTERM，并确认 stopped。

### 演练资金历史的单次回环追赶

两端使用各自独立提供的资金承诺 JSON 数组，按高度从创世到同一目标排列。接收端须已初始化相同的 rehearsal 创世。将已编译的 minuend-watch 放在 PATH，在两个终端依次运行，PORT 取第一条命令输出的临时端口。

```sh
node tools/ua/cli.mjs serve-rehearsal SOURCE source-cash-pins.json
node tools/ua/cli.mjs pull-rehearsal DEST dest-cash-pins.json PORT
```

服务只绑定 127.0.0.1，单次请求后退出。请求包含起止高度与承诺，原生 export-tail 只返回缺失事件（单次上限 8 MiB）。import-tail 用接收端保留的历史重建前缀，逐高度核对本地承诺和已有快照后才补写。已追上时无需连接。策略同步使用独立命令和检查点，不能混用。测试承诺不证明外部到账或最终性。

### 演练资金历史连续追赶

两个终端各使用一个独立数据目录和各自的资金承诺文件，创世和文件格式与单次追赶相同。以下示例使用本机端口 43125。

```sh
node tools/ua/cli.mjs serve-rehearsal-local SOURCE source-cash-pins.json 43125
node tools/ua/cli.mjs follow-rehearsal DEST dest-cash-pins.json 43125
```

- 来源先写完本地历史，再原子替换来源承诺文件。接收端独立取得新的测试承诺后，原子替换自己的文件，仅允许在原数组末尾追加。来源即使有更新高度也不能推进接收端目标。
- 接收端按本地承诺请求缺失资金事件。每轮开始传输时输出 progress，原生导入核对并补写后输出 synced，包含实际高度、承诺、written 和 transferred。目标不变时不再请求。单轮超过 8 MiB 时分批追加目标。
- 来源暂离线且有缺段时，接收端输出 retry 和 offline；来源用原端口重启后自动补齐。任一端可用 Ctrl+C 或 SIGTERM 正常退出，确认 stopped。
- 仅支持回环演练。策略承诺和资金承诺分别维护，接收端不从来源取得目标承诺。settlement_eligible 始终为 false。

### 离线核对 Lighter EVM 到 L1 的公开消息

`reportedNetwork` 标示输入声称的 Lighter EVM 开发网（链 ID 19529），来源为未经独立认证的 RPC 记录。`verificationLevel=field_comparison_only` 表示只比较字段。批次 25 的 `SendTokenInfo` 是代币信息报告，批次 28 的 `User` 是通用调用类别。两者都不能证明用户提款或 USDC 到账。即使 `differences=[]`，仍为 `paymentVerified=false`、`settlementEligible=false`、`collateralCredit="0"`。

在仓库根目录运行以下命令，无需网络、钱包或账本目录。

    node tools/ua/cli.mjs withdrawal-report lighter < tools/ua/examples/lighter-message-25.json
    node tools/ua/cli.mjs withdrawal-report lighter < tools/ua/examples/lighter-message-28.json

输入为数字 chainId、eth_getTransactionReceipt 的 receipt 结果、lighter_getWithdrawalProof 的 request 与 response 原始 RPC 对象。序号按交易内 WithdrawalInitiated 计数。报告仅比较发送者、目标、原生币 value、nonce 和 data。differences 为空仅表示这些字段一致。报告不验证路径、根、最终性或实收金额，不能用于入账。见[实测记录](EXTERNAL-EVIDENCE.md#开发网实测两条不同类型的-l1-消息)。

### 接收节点的资金占用

    node tools/ua/cli.mjs status hl rehearsal DIR --sync CASH_PINS POLICY_PINS --holds

将 hl 换为 lighter 可查询另一场所。参数文件沿用 follow-node 的独立检查点。可选的 --holds 让 custody.active_holds_v1 显示本地已回放资金高度的逐请求占用。同步落后时仍按本地承诺读取，不能将目标高度的资金视为已到账。不加此选项时保持原输出。

### 给 UI 的本地执行对照

在原有 match-transfer 命令末尾加 `--local-evm`，仅支持 rehearsal。标准输入包含原 id、evidence 和 localEvm。localEvm 取自 [EVM 报告](../../contracts/README.md#复现锁款与提交关联报告) 中对应链的一行。未指定选项时输出保持原样。

    node tools/ua/cli.mjs match-transfer hl rehearsal "$DIR" "$HEIGHT" "$PIN" --local-evm < input.json

输出为 reportType 为 transfer-execution、schemaVersion 为 1 的 JSON 对象。界面应分别展示以下两栏。

- transfer 完整保留原生回放的许可 ID、区块高度、承诺、本地阶段与外部报告差异。transfer.local.request 是账本记录的场所请求。
- localEvm 只展示输入材料中的本地测试记录，按 chainId、vault、adapter、owner、id 区分。amountE6 和 lockedAfterE6 是六位微 USDC 整数字符串。firstSubmitter 表示该内存 EVM 记录的提交地址，不能据此支付奖励。

association 固定为 unlinked。链号仅用于选择展示环境，不能证明请求或账户相同。不得合并两侧金额。executorVerified、coreVerified、deliveryVerified、obyteFinalityVerified、settlementEligible 均为 false，collateralCredit 固定为字符串 0。输入只做格式与一致性检查。

复现双所样例需完成 contracts 依赖安装。仓库根目录运行以下命令，输出两个独立面板组成的数组。

    cargo build --locked -p minuend-watch
    PATH="$PWD/target/debug:$PATH" node contracts/test/panel.mjs > panels.json

示例故意保留独立夹具。Lighter 的场所报告和组合预留账本在 amount、accepted、due、delivered、deliveryIndex 上存在差异。保留这些差异便于界面展示，不能推断已核销。

### transfer-execution v1 的请求编号

| 输出字段 | 取值来源与用途 |
| --- | --- |
| `transfer.id` | [原生账本](../../crates/minuend-usdc-v2/src/lib.rs)中本次预留的 Permit.id，按实例和账本高度查询。 |
| `transfer.local.request` | Queue 时另行记录。HL 要求与回执交易哈希去掉 0x 后相同，Lighter 按 Units 解析。保留原始字符串。 |
| `localEvm.id` | [SourceVault](../../contracts/src/SourceVault.sol) 的 bytes32 编号，锁款者为 msg.sender。[本地适配器](../../contracts/src/LocalExecutionAdapter.sol)由该所有者直接指定操作，记录首位有效提交者。 |

演练 Permit 没有用户签名。[V4 用户操作](../../crates/minuend-usdc-v2/src/signed/user.rs)仅覆盖 SetLimit 和 RevokeThrough。当前没有同一份用户授权同时绑定原生预留与目标链、金库、所有者、操作及精确金额。消费端应独立展示两个来源，禁止通过补零、哈希转换或同名同额自动配对。

上面的 panel 命令在两个独立内存 EVM 复用同一 bytes32 编号。两份原生记录的金额都是 `2000000` 微 USDC，链 998 和 19529 上的锁款分别为 `3000001` 和 `7200003` 微 USDC。每条链各记录一次执行，锁款保持原值。两个面板都返回 `unlinked`。

### 未签名资金意图预览

    node tools/ua/cli.mjs status hl rehearsal "$DIR" "$HEIGHT" "$PIN" --preview deposit

将 hl 换为 lighter 可查询另一独立账本。末尾参数为预留 ID。仅接受指定检查点仍处于 reserved 的 to_core 预留，入队后拒绝。输出 funding-intent-preview v1，保留账户、epoch、检查点、目标演练链号、代币与微 USDC 字符串 amountE6。资金划转不含订单限价和数量。

原生占用查询未返回演练许可的到期区块，也未绑定金库。vault 和 deadline 均为 null，pendingBindings 还列出钱包授权。预览不证明许可有效或账户归属，不可用作签名载荷或交易指令，保持 unlinked、零信用。历史检查点只说明当时状态。
