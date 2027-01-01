# Coalesce V2 · USDC 独立账本与回款演练

基线为 `unified-account-phase1` 的 `6537a502`。设计见 [账户方案](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT.md) 和 [验收指南](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT-START.md)。这是可以独立运行的离线实验，只有 `probe`、`receipt` 和 `observe` 会访问固定的公开测试环境。没有签名、提交、部署、自动调仓、主网或跨链 LP 路径。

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
