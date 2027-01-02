# Coalesce 机制详解（Mechanism Reference）

> **适用范围：** 以下机制主要对应统一账户第一阶段（Obyte 原生结算资产、借贷池、旧 Ed25519 DAG 和旧 AA）。真实 USDC V2 已另设资产、执行和快照域，不是简单替换资产名称。V2 的实现、未完成机制及外部证据要求统一见 [最新状态](USDC-V2-STATUS.md) 和 [授权说明](USDC-AUTHORIZATION.md)。不得把下述旧风控、借贷、外部报告或 AA 谓词视为 V2 已实现能力。

本文是 Coalesce 统一账户链各层机制的参考，面向需要理解或复现内部行为的
读者。概览见 [README](../README.zh-CN.md)；设计动机见
[PROTOCOL.md](PROTOCOL.md)。数字都能在 `crates/minuend-types/src/lib.rs`
和各模块（`minuend-state/src/{lending,venue,trigger,issue,liquidation}.rs`）
找到对应常量。原生订单簿、逐仓保证金、资金费率已在统一账户改造中删除。

---

## 目录

1. [定值与标识](#1-定值与标识)
2. [DAG 与单元](#2-dag-与单元)
3. [资产、账户与存取款](#3-资产账户与存取款)
4. [健康度与预言机](#4-健康度与预言机)
5. [借贷池](#5-借贷池)
6. [执行器、意图与场所上报](#6-执行器意图与场所上报)
7. [清算与触发器](#7-清算与触发器)
8. [批次与结算验证](#8-批次与结算验证)
9. [两棵 Merkle 树](#9-两棵-merkle-树)
10. [结算 AA 状态机](#10-结算-aa-状态机chain_idminuend-v2)
11. [见证树、描述串与谓词](#11-见证树描述串与谓词)
12. [多 operator 手续费竞速](#12-多-operator-手续费竞速)
13. [Optimistic / Final 状态提升](#13-optimistic--final-状态提升)
14. [威胁模型对照表](#14-威胁模型对照表)
15. [明确的已知边界](#15-明确的已知边界)
16. [PERP 治理](#16-perp-治理)

---

## 1. 定值与标识

| 类型 | 底层 | 缩放 | 用途 |
|---|---|---|---|
| 资产金额 | i128 | 资产自己的精度 | 余额、借款、转账（0 号资产 = 6 位，USD_SCALE） |
| `Price` | i64 | 1e8（PRICE_SCALE） | 预言机价格：每个整币多少 USD |
| `Qty` | u64 | 1e8（QTY_SCALE） | 场所意图和仓位的数量 |
| 利率 | u64 | 1e12（RATE_SCALE） | 借贷池每高度利率，上限 1e-6 |

全程整数运算。标识：`AccountId = sha256(ed25519 公钥)`；`UnitId =
sha256(canonical_bytes)`（canonical 前缀 `ODX1`，`UpdateExternalPrice` 用
`ODX2`）；`AssetId(u32)` 按登记顺序分配（`nai:` 叶记下一个可用号）。

---

## 2. DAG 与单元

### 2.1 单元结构

```rust
Unit {
    parents: Vec<UnitId>,   // 1..=2 个，升序、去重
    op: Op,                 // 业务操作
    pubkey: [u8; 32],       // ed25519 公钥
    sig: [u8; 64],          // 对 UnitId 的签名
}
```

操作与 canonical tag（字段按定义顺序小端编码，见 `minuend-dag`）：

| tag | op | tag | op |
|---|---|---|---|
| 12 | Vote | 27 | Borrow |
| 13 | FinalizeProposal | 28 | Repay |
| 14 | StakeOracle | 29 | BondExecutor |
| 15 | UnstakeOracle | 30 | UnbondExecutor |
| 18 | AssetDeposit | 31 | SubmitIntent |
| 19 | AssetWithdraw | 32 | CancelIntent |
| 20 | ReportPrice | 33 | VenueReport |
| 21 | SlashOracle | 34 | Liquidate |
| 22 | UpdateExternalPrice | 35 | CreateProposal |
| 23 | CreatePool | 36 | SetTrigger |
| 24 | SetCreditLimit | 37 | CancelTrigger |
| 25 | PoolDeposit | 38 | IssueAsset |
| 26 | PoolWithdraw | 39 | Mint |
|  |  | 40 | Transfer |

旧的 Place/Cancel/Deposit/Withdraw/GovDeposit/GovWithdraw/CreateMarket/
Commit/Reveal 已删除，它们的 tag 不再复用。签名验证用 ed25519
**verify_strict**。

### 2.2 身份绑定

每个 op 的关键字段必须与签名者一致：

- 账户类操作（AssetDeposit/AssetWithdraw/Transfer 的 from/借贷/意图/触发器）：
  account == sha256(pubkey)
- Liquidate：caller == sha256(pubkey)，caller == target → BadAccount
- VenueReport：executor == sha256(pubkey)（执行器签名）
- ReportPrice/SlashOracle/UpdateExternalPrice/CreateProposal/Vote/
  FinalizeProposal/CreatePool/SetCreditLimit/IssueAsset/Mint：首字段
  （oracle/challenger/source/creator/voter/caller/manager/issuer）== sha256(pubkey)

### 2.3 插入与乱序恢复

```
insert(unit):
  EmptyParents / TooManyParents(>2) / BadParents(未排序或重复) → 拒绝
  UnitId 已存在            → Duplicate
  存在未知父单元:
    首次见到               → 写入 orphan 缓冲，返回 MissingParent
    已在缓冲中             → 返回 Ok(id)（幂等）
  全部父母已知             → link 进 DAG，进 pending 集
```

orphan 缓冲容量 4096。驱逐按**盐化序**执行：对缓冲单元取
`argmin(sha256(salt ‖ unit_id))`，其中
`salt = sha256(ORDERING_SALT_DOMAIN ‖ 最后最终化根 ‖ epoch_le)`，
`epoch = height / ORDERING_EPOCH_UNITS(512)`——引擎在 `note_finalized`
时轮换盐（`Dag::set_eviction_salt`），同 epoch 内稳定、跨 epoch 轮换。
同一 id 的重复重试若携带不同 canonical 字节，返回
`DagError::RetryMismatch`；AssetDeposit 的 Obyte 地址超过
`MAX_ADDR_LEN = 128` 字符时，在任何缓冲/验签之前即拒绝
（`DagError::AddrTooLong`）。mark_executed 时做不动点扫描：所有"父母已
全部已知"的孤儿链式解锁。残余边界：各副本观测 finalize 的时刻不同，
收敛前可能驱逐不同的孤儿——DA 层自愈：temp_data 全量重放可确定性重建
缺失单元，WantUnits gossip（`crates/minuend-gossip`，§2.6）可按需向同伴
索取。

### 2.4 确定性线性化（去盐）

`Dag::ready_linearized()`：收集 pending 中父母均已执行的单元，按
`unit_id` 字典序升序返回（审计修复后已**去盐**——盐不再参与执行序，
仅用于 §2.3 的孤儿驱逐；原因：观测 finalize 时刻不同的副本会派生不同
排序盐而互不认同执行序，盐化执行序待 finalize 批内确定性设计落地后
回归）。这是唯一公开全序——任何副本对同一 pending 集算出同一执行
顺序，无需通信。

### 2.6 WantUnits gossip（纯 P2P 层）

`crates/minuend-gossip` 实现 doc 04 §2.4 的按需孤儿同步：节点观测到缺失
父单元后以 `WANT_FANOUT` 扇出 WantUnits（每 (peer, id) 去抖
`WANT_DEBOUNCE_MS = 500`，单请求 ≤ 64 个 id）；收到请求的一方从 DAG 与
orphan 缓冲两侧服务，单响应 ≤ 64 个单元且限频。本层不进共识、不影响
执行确定性，传输载体按 doc OQ5 留待接线。

---

---

## 3. 资产、账户与存取款

### 3.1 资产登记表

`AssetInfo{symbol[16], decimals, issuer, max_supply, mintable, haircut_bps,
collateral, origin}`，origin ∈ `ObyteBase`（0 号）/ `ObyteAsset(id)`（1 号
PERP）/ `Native`。每个资产一片 `ast:{id}:{decimals}:{weight}` 叶进状态根。
`IssueAsset`（上限 ≤ `MAX_NATIVE_SUPPLY` = 26 位，`initial` 记给发行方）、
`Mint`（只有发行方、只对可增发资产、不超上限）维护 `sup:{id}:{supply}:
{max}:{mintable}:{issuer}`；原生资产默认 100% 折扣、不能当抵押。

### 3.2 账户

每个账户最多 16 种资产，每行一片 `bal:{账户}:{资产}:{余额}:{累计提现}`
叶。非抵押资产余额清零时删除这一行；`W` 由提现账本单独保存，不随行删除。
`Transfer` 两边都在副本上记账，发送方必须仍然健康。

### 3.3 存款与凭证

`AssetDeposit{account, asset, addr, amount, aa_unit}`：

1. 资产已登记；`aa_unit` 没被消费过（永久 `dep` 叶）；
2. `(aa_unit, asset)` 在本批 `deposits_allowed` 里——批次必须带凭证，
   `verify_all` 逐条核验：joint 哈希 = aa_unit；首作者 = payer = 侧链 addr；
   joint 的**第一条 data 消息**会把 vault 路由到存款分支且资产号相同
   （`deposit` 为 1/"1"/true，`asset` 缺省为 0）；付给 vault 的金额按
   ocore `trigger.output` 的口径对所有输出求和（base 要等于金额 + 10000
   手续费；资产要正好等于金额，且 base 不能超过 10000——否则 vault 判
   'mixed deposit' 退款）；原生资产的 joint 付的是 vault 镜像，凭证里的
   `mirror_def` 必须是 vault 自己写的定义单元、data 为 `{mirror: 资产号}`，
   它的单元哈希就是镜像资产号；
3. 首次存款绑定 Obyte 地址（之后不能换）；先在副本上记账，成功才写状态。

### 3.4 提现

`AssetWithdraw{account, asset, amount, nonce}`：nonce 严格递增（所有资产
共用；验证重放用自己的水位）；在副本上扣款后必须健康；成功后 `W += amount`，
vault 按 `amount + wd_<资产>_<地址> ≤ W` 付款。任何资产的 `W` 不能超过
26 位（`MAX_VAULT_W`），否则 vault 永远付不出来；超过 15 位的 `W` 以
`"q<数字>"` 传给 vault，vault 用 13 位一段的字符串运算精确比较，`wd_` 也存成
`"q<数字>"`（每笔付款仍受 Obyte 单个输出 9e15 的限制，大额分几次提）。

### 3.5 原生资产镜像（vault）

`{define_mirror: id}`（id ≥ 2 的数字、至少 20000 base、这个号还没有镜像）
让 vault 发一条 `asset` 消息定义镜像（不设上限、只有 vault 能发行、
auto_destroy），记 `mir_<id> = response_unit`，同一单元带 data
`{mirror: id}`。提现付这个镜像（vault 余额不够时自动发行）；镜像存回来
（`{deposit:1, asset:id}`）记 `dep_<id>_<地址>`，币被销毁。没有镜像的号
一律 'unknown asset'。

---

## 4. 健康度与预言机

### 4.1 健康度

```
health = Σ_{bal>0} bal × px × weight / 10_000      （weight = 抵押标志 ? 10_000 − haircut : 0）
       − Σ_{bal<0} |bal| × px
       − Σ_loans (debt + 应计利息) × px
       − Σ_venues max(0, mm − equity)
```

数值换算按资产精度与 PRICE_SCALE 统一到 USD_SCALE。没有价格的资产不计
价值；没有价格的借款判为不健康。健康比率（bps）= 抵押价值 / 负债，给
用户触发器用。

### 4.2 预言机

- `StakeOracle` 押 `ORACLE_BOND_PERP` = 50 000 PERP；`UnstakeOracle` 256
  个高度后在高度结束钩子里退还。
- `ReportPrice{asset, price}` 只能给登记过的资产报价；有效价格 = 带区间的
  中位数；mark 每个高度最多朝中位数走 10%，被 TWAP 往回拉但不越过这一步。
- `SlashOracle`：连续 3 个高度偏离 TWAP 超过 500 bps 可罚没；被罚报价人
  所有资产的报价一起清掉。
- `UpdateExternalPrice`：allowlist keeper 的外部价格环，治理切换后生效。
- 价格进 meta 叶，并以 `px:{资产}:{价格}` 见证叶给风险谓词用。

---

## 5. 借贷池

- `CreatePool{asset, rate}`：每资产一个池（最多 `MAX_POOLS` = 64），创建者
  是管理人；`rate ≤ MAX_POOL_RATE`（1e6 / 1e12 每高度）。
- `SetCreditLimit`：管理人给借款人设授信（默认 0，不能借）。
- `PoolDeposit`/`PoolWithdraw`：份额价值 = (cash + lent) / shares；存入池子
  要保持健康。
- `Borrow`/`Repay`：每账户最多 4 笔借款；借款在高度 h 执行时
  `state.height = h − 1`，利息 = floor(debt × rate × (h−1 − since) / 1e12)，
  动到借款时并入本金；`lent` 恒等于各笔借款之和。
- 见证叶：`pool:{asset}:{cash}:{lent}:{shares}:{rate}:{manager}`、
  `loan:{acct}:{asset}:{debt}:{since}`、`lp:`、`cl:`。

---

## 6. 执行器、意图与场所上报

- `BondExecutor`：押 0 号资产，至少 `EXECUTOR_MIN_BOND` = 1000 USD；
  `UnbondExecutor` 后 256 个高度退还。
- `SubmitIntent{id, executor, venue, market, buy, qty, limit}` /
  `CancelIntent`：每账户最多 32 个意图；`int:{acct}:{id}:{exec}:{venue}:
  {market}:{buy}:{qty}:{limit}:{filled}`。
- `VenueReport{executor, account, venue, intent, fill_qty, fill_px, equity,
  mm}`：执行器签名；必须引用这个用户给这个执行器、这个场所的意图；
  `fill_qty ≤ qty − filled`，价格不越过限价；同时更新场所权益和维持
  保证金。每个（账户, 场所）一个场所账户（最多 4 个场所、16 个仓位），
  换执行器只能在原执行器不再活跃时。

---

## 7. 清算与触发器

- `Liquidate{caller, target, debt_asset, seize_asset, max_repay}`：只在目标
  不健康时允许。debt == seize 时用目标自己的余额净额还池，清算人拿
  `LIQ_REWARD_BPS`（1%）；否则清算人代还，按预言机价拿等值抵押品加
  `LIQ_BONUS_BPS`（5%）；清算人自己也必须健康。
- 高度结束钩子分两段：`run_user_triggers` 在 `commit_height` 最前面（解押
  之前，看到的正是最后一个单元之后的状态），`run_netting` 在最后。有借款或
  场所账户的账户在风险集合里；每个高度查**全部**风险账户的用户触发器（H14，
  不再有 256 个的轮转窗口，游标恒为空），同一账户先算一次健康比率，阈值高于
  它的触发器按号依次执行；工作量和净额清算一样受借款人/场所账户数 × 每账户
  4 个触发器约束。净额清算不设上限、不轮转：每个高度把每个借款人（不健康时）的借款和它
  自己的同资产余额相抵（工作量受借款人数 × 每账户 4 笔借款约束，借款人
  要有池子管理人的授信、借款时必须健康）。统计写在
  `trg:{cursor}:{at_risk}:{checked}:{liquidations}:{fired}`，只供参考，
  没有谓词读它。
- `SetTrigger`/`CancelTrigger`：每账户最多 4 个；健康比率低于阈值时执行
  一次（kind 0 用自己余额还款，kind 1 给执行器发减仓意图），`tg:` 叶。

---

## 8. 批次与结算验证

### 8.1 批次切分

operator 从线性化执行流中切出前缀（≤ BATCH_MAX_UNITS=200000 units），
调用 `Batch::from_applied(prev_state, engine, applied)`：

```
applied 为空                    → Empty
applied.len() > 200000           → TooManyUnits
checkpoint.height               = prev.height + 1
prev_state_hash                 = prev.state_root()
engine.state.height ← height    （先推进再取根，meta_leaf 绑定高度）
state_root                      = engine.state.state_root()
aa_root                         = aa_forest_hash(aa_sharded_roots)
wit_root / trace_root / units_root / units_set_root /
ops_root / counts_root = obyte_merkle（见 §11）
unit_count / wit_count          = applied.len() / wit_leaves.len()
```

高度进入 meta_leaf ⇒ state_root 跨批次成链：`prev_state_hash` 断链
即重组可见。

### 8.2 temp_data 帧披露

header 只带标量（`chain_id`、height、各根计数、`aa_shard_roots`、
`perp_burned`、`validity_proof_hash`）外加 `frames_blob` XOR
（`packages`+`data_root`）；逐单元数组不再进 header。每个 frame 是一单元
JSON（`u,t,o,c,l?,e?`）：`u` 为该单元 JSON（含签名），`t`/`o`/`c` 为
trace/ops/counts 条目，`e` 仅 AssetDeposit 携带
（按 `aa_unit` 匹配证据），`l` 为该单元叶集（print-only 可省略）。
每包内部的多帧以 LF 分隔；第一个包不加前缀，之后每个包在 gunzip 后以一个
LF 开头；新包都不以 LF 结尾。直接拼接新格式 package 字节后，得到无尾 LF 的
JSON 行流（兼容旧 watcher 的 `split("\\n")`）。cap 按含包前缀的
`get_json_source({"package_blob": b64}).len() <= PACK_SOURCE_CAP` 核算。
`data_root` = hex(sha256(按序拼接**原样 gunzip 后** blob 字节))，gzip wrapper
不计入；JS `zlib.gunzipSync` + 原始 concat 与 Rust 同义。watcher 先校验这个
原始 root，再只在解析副本中为旧 writer 缺失的包间 LF 补分隔符。解析修复不得
改写 root 输入。新 reader 支持旧单包、旧多包及尾 LF 历史包；新 writer 可由旧
`split("\\n")` reader 解析。无需 framing-version 或强制升级次序。
非法 gzip → BindingMismatch；单包 inline 的 `data_root` 同样按原始字节校验。
`l` 保留在线上——`prove.rs` 的 `deposit_proof` 要拿 liar 贴过的叶子对
committed `trace[k]` 开证明，省 `l` 会让一枪谓词开不了。多包时 `packages`
记 package 单元的真实 Obyte unit hash 列表（poster 先发包、拿到 unit 后填，
Rust 打包时只留占位），watcher 按条目 `get_joint` 取包、gunzip 后拼接；
承载该对象的 Obyte 单元之规范 `data_hash`
仍为 `hex(sha256(getJsonSource(header或package对象)))`。充值证据在 frame
`e` 内，复原即拼接各 `e` 字段（无 header `deposit_evidences`）。
空帧集合不是有效批次。不可拆分的单帧仍可能独自超 cap：Rust 在去 `l` 重打后
仍超限时只供 print-only、不可提交；JS `post_batch.js` 在发包前执行同一 source
cap 检查并拒绝超限输入。watcher 在缺失 joints 上 backoff 放弃，绝不误挑战。

意义：

- 数据可用性：任何观察者可在 1 天保留窗口内下载并本地重放
- 重放可定位本地 checkpoint 不一致；不等于每类不一致都有链上谓词可证
- 可链上揭发的范围依赖 §10 谓词覆盖；P-omit 当前恒 bounce，生产自动提交脚本亦未接通

`data_hash`/`data_length` 采用与 ocore 一致的**单一规范形**：
`source = getJsonSource(data)`（递归字典序排序对象键的 minified JSON；
Rust 侧移植于 `minuend_settle::obyte_hash::get_json_source`），
`data_hash = hex(sha256(source))`，`data_length = source 的 UTF-8 字节长`。
数字走**失败即拒**的规范形（`canonical_number`）：可精确表示的整数照印
十进制，但**绝对值 > 2^53 的裸整数直接 Err** —— JS 侧 `JSON.parse` 会把它
舍到最近 f64，Rust 却保留全部比特，两边 hash 输入必分歧；`1.0`（JS 印
`"1"`）、`-0.0`、|x| > 2^53 的非整数、|x| ≥ 1e21（指数形）、|x| < 1e-6 的
非零小数同理。Rust `temp_data_payload` 与 JS 工具链（post_batch.js 的
`obyteDataHash`/`obyteDataLength`）使用同一定义，黄金向量测试对拍同一
嵌套对象得到相同 hash/length。注意区分：**链上 OIP-0007 信封**仍须满足
ocore 校验器（base64 `getBase64Hash(data, true)` / `object_length`），
post_batch.js 把信封两字段直接委托给 ocore，不手写副本。

### 8.3 validate_against（任何人可审计）

```
chain_id ≠ CHAIN_ID                          → ChainMismatch
header 计数字段 > u32::MAX（unit_count/wit_count/   → RootMismatch（拒绝截断）
  assertion_version；原 `as u32` 会静默回绕）
replay 初始 root ≠ prev_root                 → PrevMismatch
批次含 AssetDeposit → 独立验证充值证据（不再自证，见 §3.3）：
  verify_all 以 (expected_vault, 资产登记表) 为绑定逐条复算
  unit_hash(joint)，核对 payer、data 路由、金额（按 vault 的求和口径）、
  资产（原生资产核对镜像定义单元）      → 失败 DepositEvidence
注入 deposits_allowed ← batch 内 AssetDeposit 的 (aa_unit, 资产)
逐 unit ingest（BadSig 等）                  → Replay
重放得到的 trace/ops/counts 等承诺不符       → RootMismatch
checkpoint.height ≠ replay.height + 1        → RootMismatch（高度绑定）
engine.state.height 推进至 checkpoint.height 后按窗口剪枝
(withdrawals / seen_aa_units / deposits_allowed，以及高度结束钩子：
 解押返还、触发器与自动清算 —— 全部经 `Engine::commit_height`，与
 `from_applied` 同一 height 同一次序)
last_unit 不符 ∨ state_root 不符 ∨ 承诺根不符  → RootMismatch
```

---


---

## 9. 两棵 Merkle 树

### 9.1 字节域树（state_root）

叶子 = 每个账户一片（各资产行）∥ meta 叶（height、seq、last_unit、预言机、
治理、触发统计、提现账本等全部共识元数据）∥ 每个资产的 `ast` 叶 ∥ 借贷池、
借款、LP、授信等账本的见证字符串（和见证树完全同一串）∥ 每个已消费存款
锚点一片 `dep` 叶（永久保留）。排序后两两合并，奇数复制末位。meta 叶含
高度，`prev_state_hash` 链因此防重组。

### 9.2 hex 字符串域森林（aa_forest，16 分片）

```
leaf = sha256_hex("bal:" + 地址 + ":" + 资产号 + ":" + 余额 + ":" + W)
node = sha256_hex(left + right)
aa_forest = shard0_root ‖ … ‖ shard15_root     # 恰好 1024 hex
```

只有绑定了 Obyte 地址的账户进森林；按地址分到 16 个 shard；空 shard 提交
`hex(sha256("empty:<shard>"))`；单成员 shard 用 PAD 诱饵补到 ≥2（ocore 不接受
空数组）。证明深度上限 16。

### 9.3 为什么提款用字符串域森林

Oscript 的 `sha256()` 对 UTF-8 文本做哈希，字节域树在 AA 里复算不了；
字符串域森林让 vault 只用字符串拼接和 `sha256(x, 'hex')` 就能折叠证明。
余额和 W 超过 15 位时以 `"q<数字>"` 传给 vault，因为 ocore 会把 trigger.data
里的数字串读成 15 位精度的数。

---

## 10. 结算 AA 状态机（CHAIN_ID=minuend-v2）

28 个 AA：`minuend_rollup.aa`（主张链）、`minuend_dispute.aa`（第一 dispute
槽：存取款、reject）、`minuend_dispute_risk.aa`（第二 dispute 槽：F1，
并转发子 AA 的判决）和它的子 AA（supply、borrow、repay、lpin、lpout、
venue、vpost、vpos（F6）、frame、fend（frame 规则）、eval、eint（高度结束的数）、pflow、pfchain、pfsum（高度结束的池子总数）、liq、liqx、liqp、liqs（清算金额）、bond（保证金金额）、liqm（买入清算按价格拿走的数量，读 liqv 存的行）、health；health 又有行 AA hbal、hloan）、`minuend_vault.aa`（托管）。地址和
部署顺序由 `obyte-local/aa_plan.js` 统一算出，`deploy_mainnet.js` /
`deploy_testnet.js` 全部部署并给两个 dispute 槽各发一次 `{bind:1, rollup}`。
vault 没有 owner key，claim 在 rollup。

rollup 状态变量（`<h>` 为高度后缀）：

```
last_submitted, last_finalized, dispute_aa, dispute2_aa
submitted_at_h, state_root_h, aa_forest_h(1024 hex), aa_root_h, prev_h
wit_root_h, trace_root_h, units_root_h, units_set_root_h
ops_root_h, unit_count_h, wit_count_h
da_unit_h, active_bond_h, fee_winner_h
frozen_h ∈ {∅/0=live, 2=failed}
inbox_<unit_id_hex>, inbox_upto_h
pool_<addr>（常备池；提交门 pool>=1e12）
sbond_<addr>, reward_<addr>, slash_reward_<addr>（sbond 仅遗留 claim 路径）
```

时钟：

| 门 | 原点 | 时长 |
|---|---|---|
| 谓词揭发 / finalize | `submitted_at_h` | 3600 s（CHALLENGE_SECS） |
| escape_finalize | `submitted_at_h` | 604800 s |

### 10.1 submit(h) — rollup

前置：`chain_id=='minuend-v2'` ∧ `assertion_version==1`
∧（h == last_submitted+1 全新提交 ∨ frozen_h==2 原位重提）
∧ 全新提交时 prev == `state_root_{h-1}`（前序高度 fraud-failed 时拒绝，
  不再豁免——失败高度之上的新链必须走重提分支）；重提时 prev 必须等于
  `state_root_{h-1}` 的**当前值**（前序同样失败则 fail-closed，先修低高度）
∧ state_root/prev 64 hex ∧ aa_forest 1024 hex
∧ `aa_root` 64 hex 且 `sha256(aa_forest,'hex') == aa_root`（散列绑定，
  错配 bounce 'bad submit'）
∧ 承诺根 44 b64
∧ 组合单元（temp_data 在同一 unit，`da_unit_h=trigger.unit`）
∧ 输出 ≥ 10000（仅 bounce 费）∧ `pool_<sender> >= 1e12`
∧ `last_submitted-last_finalized < 50`（在途占用）
→ 写全部 <h> 键（含 `aa_root_<h>`）+ `inbox_upto_h = timestamp` + last_submitted=h；
  活高度重发（h ≤ last_submitted 且 frozen≠2）→ bounce('height taken')；
  frozen==2 高度原位重提复位 frozen=0。无 lock。


### 10.2 谓词揭发

| 谓词 | AA | 证明什么 |
|---|---|---|
| deposit / withdraw | dispute | `d:`/`w:` 前后 `bal:` 叶：余额和 `W` 的算术（26 位以内按字符串分段） |
| reject | dispute | `R:` 单元前后 wit 不同 |
| omit | dispute | 禁用：force 只记时间戳，恒 bounce `no fraud` |
| F1 转账 | risk | `t:` 两边前后 `bal:` 叶（没有叶子 = 0，用不存在证明） |
| F2 超发 | supply | `ia:`/`mi:` 对照 `nai:`、前后 `sup:`：超上限、不可增发却增发 |
| F3 借贷池记账 | borrow / repay / lpin / lpout | `b:`/`r:`/`pd:`/`pw:` 对照 `pool:`、`loan:`、`lp:`、`bal:`；利息 7 位分段 56 位精确乘法 |
| F4 健康度 / 折扣率 | health（+ hbal、hloan） | applied 的提现/借款/转账/存入池子之后健康度 < 0；多次触发逐行遍历，连续证明下标保证每行都数到，见证树末尾 `zz:end` 哨兵 |
| H14 用户触发器 | health（`trig` 模式） | 遍历账户在最后一个单元后状态（trace n−1）上的行（计息到 h）；账户在风险集合里（有 `loan:` 或 `ven:` 行）且（有没价格的债务，或负债 > 0 且 抵押 × 1e4 < 阈值 × 负债）时这个触发器应当触发；`wit_root_h` 里该 `tg:` 行还在（该触发没触发）或已删除（不该触发却触发）与之不符就是欺诈 |
| F5 该清算没清算 | health | 高度结束树里账户不健康、又持有所欠资产的正余额（每高度净额覆盖全部借款人，不读 `trg:` 统计） |
| F6 场所上报 | venue | `vr:` 对照前状态 `int:`：意图不存在、执行器或场所不符、mm 为负、成交量超过 qty−filled、价格 ≤0 或越过限价 |
| F6 上报后状态 | vpost | 前状态 `vex:` 执行器在押；后状态 `int:` 的 filled = 前 + fill_qty；后状态 `ven:` 以 `{exec}:{equity}:{mm}:` 开头 |
| frame 规则（op 步） | frame | 前后两棵树里某个行键（`bal:{acct}:{asset}:`、`nai:` 等，族名 + 键字段，各带 `:`）的行不同，且不在这个描述串允许的键里（每种描述串列出自己能改的键：`t:` 只能改两边的 `bal:`，`L:` 两个账户的两种资产、`loan:`、`pool:`……；`ia:` 读前状态 `nai:`，`vr:` 读前状态意图的市场；`cp:` 只能新建 `gp:{npi}:`（内容必须是描述串里的资产、参数、值）并把 `npi:` 加 1；`fp:` 只能删掉 `gp:{id}:` 并改这条提案指定资产的 `ast:`（精度不变，权重不变或改成提案设定的值：参数 0 → 10000 − v，参数 1 值 0 → 0，参数 1 值 1 且原权重 0 → 0..10000 任意）；其余一律不能改）。空行变成 `bal:{acct}:0:0:0`（新账户对象的空抵押行）不算 |
| frame 规则（高度结束） | fend | 最后一个单元的后状态 → `wit_root_h` 之间某行变了，且不是：`trg:`、`pool:`；原来就有的 `loan:`；被删掉的 `tg:`；解押到期（unlock ≤ h）被删掉的 `vex:`/`ob:`；新建的减仓意图 `int:{acct}:{2^63 + h×256 + 触发器号}:`；有对应 `loan:` 的 `bal:`，或执行器（0 号）/预言机（1 号）保证金到期退回的 `bal:` |
| 高度结束的数（账户/资产） | eval | `bal:{a}:{x}:` 和 `loan:{a}:{x}:`：W 变了；或者（bond = 到期退回的执行器（x=0，`vex:`）/预言机（x=1，`ob:`）保证金，否则 0）之前没借款：之后有借款或余额 ≠ 前 + bond；借款行没变：余额 ≠ 前 + bond；借款行变了：owed = debt + floor(debt×rate×(h−since)/1e12)，后借款必须没有或是 `{debt'}:{h}` 且 0 < debt' < owed，并且 前 + bond = 后 + (owed − debt')。后状态的数不是规范十进制（≤26 位）也算欺诈 |
| 高度结束的池子总数（H15） | pflow / pfchain / pfsum | 高度结束这一步给每笔被它改动的借款写一行 `pf:{x}:{a}:{d0}:{d1}:{paid}:{S0}:{S1}:{SP}`（S = 这个资产的行按叶子顺序的累加和）。pflow：六个数不规范；前状态没有 `loan:{a}:{x}:` 或 d0 ≠ 它的 debt；后借款行不是「没有（d1=0）」或 `{d1}:{h}`；d1 > owed 或 paid ≠ owed − d1（owed 按前状态池子利率计息到 h）。pfchain：前一片叶子是同资产的 pf 行时，它的账户必须严格更小且 S = S(前) + (d0, d1, paid)，否则 S = (d0, d1, paid)。pfsum：last——下一片叶子不是同资产 pf 行的那一行，后池子现金 ≠ 前现金 + SP 或 后 lent + S0 ≠ 前 lent + S1；none——没有这个资产的 pf 行而 `pool:{x}:` 变了；miss——`loan:{a}:{x}:` 变了却没有 `pf:{x}:{a}:` 行 |
| H16 清算金额（`L:`） | liq / liqx / liqp / liqs | op 在 h−1 执行。liq：目标没有前状态 `loan:{t}:{D}:`；或（owed = debt 计息到 h−1）后借款不是「没有」或 `{d1}:{h−1}`（d1 > 0）、d1 ≥ owed、r = owed − d1 > max、后池子不是 `{cash + r}:{lent + owed − debt − r}:…`（份额、利率、管理人不变）。liqx/liqp/liqs 的 r = 后池子现金 − 前现金：caller = target、碰到的余额行 W 变了或后值不规范都是欺诈；净额（D = S）：r > have、r × 10100 > have × 10000、r ≠ max 且借款还在且 have × 10000 ≥ (r + 1) × 10100、目标 D ≠ have − r − 奖励、清算人 D ≠ 前 + 奖励（奖励 = min(floor(r/100), have − r)）；买入（D ≠ S）：目标 D 变了、清算人 D ≠ 前 − r、目标 S 没减少、清算人 S 增加的不等于目标 S 减少的、r ≠ max 且借款还在且目标 S 没清零。按价格该拿多少 S 见 H20（目标是否可清算见 H18） |
| H20 买入清算按价格拿走的数量 | liqv → liqm（两步） | 买入（D ≠ S）的 `L:`，op 在 h−1：want = min(max, d1 + r)（d1 = 后借款，r = 池子现金增加，都由 liq 钉死）；前状态 `px:`/`ast:` 给出价格 pd、ps 和精度 dd、ds；v0 = floor(want×pd/10^(dd+2))，v = floor(v0×21/20)（5% 奖励），F = floor(v×10^(ds+2)/ps)；F ≤ have（目标前 S）时拿走 F、还 want，否则拿走 have、还 floor(want×have/F)。价格行没有或不是正数、精度 > 18、算出来是 0（引擎都会拒绝），或（目标 S 减少的，r）≠（拿走的，还的）都是欺诈。两步提交（同一地址）：第一步 liqv 证明 8 行（池子前后、后借款、目标 S 前后、两个价格、S 的精度）并存进自己的状态；第二步 liqm 读出来、再证明 D 的精度行，用 7 位分段直线乘法精确算 v，F 和缩减后的还款作为提示（`q` 前缀）连同余数一起核对：v×10^(ds+2) = F×ps + m1（m1 < ps）；F > have 时 want×have = q2×F + m2（m2 < F）。提示不对就弹回 |
| H19 保证金金额 | bond | `eb:{a}:{amt}`：前状态 `vex:` 不在解押、后 `vex:{a}:{bond0+amt}:0` 且 ≥ 最低保证金、`bal:{a}:0:` 的 D 少 amt、W 不变；`eu:`/`ou:`：前行在且未解押，后行 `{bond0}:{h−1+256}`；`os:`：前无 `ob:`，后 `ob:{a}:50000:0`、`bal:{a}:1:` 的 D 少 50000；`ox:{c}:{t}:{x}`：前 `ob:{t}:` 在、后删除、挑战者 `bal:{c}:1:` 的 D 多 B − floor(B/2)。不符就是欺诈（举报是否满足 TWAP 偏离条件不判：报价历史不在树里） |
| H18 被清算目标健康 | health（`liq` 模式，+ hbal、hloan） | applied 的 `L:{caller}:{target}:…`：在 k 的**前状态**上遍历 target（计息到 h−1，和 F4 同一套逐行遍历）；没有没价格的债务且 抵押 ≥ 负债（健康）就是欺诈——引擎只清算不健康的账户 |
| 高度结束的数（池子、减仓意图） | eint | `pool:{x}:` 新建或删除、份额/利率/管理人变了、lent 不规范、现金比前少（总数见 H15）；新建的 `int:{a}:{id}:` 不等于触发器 t = id − 2^63 − h×256 生成的减仓意图（前状态 `tg:{a}:{t}:` kind 1 且之后被删，执行器取前状态 `ven:`，数量 min(qty, |仓位|)，仓位为负就买、限价 2^63−1，否则卖、限价 1，filled 0） |
| F6 换执行器 / 仓位 | vpos | 前状态 `ven:` 是别的执行器时它必须已不活跃（`vex:` 不存在或在解押）；后状态 `vpos:{acct}:{venue}:{market}:` = 前 ± fill（买加卖减，0 时没有行，i64 以内）；上限：前状态没有这个场所账户而账户已有 4 个（两片 `ven:{acct}:` 叶子下标差 3），或新开仓位而这个场所账户已有 16 个（两片 `vpos:{acct}:{venue}:` 叶子下标差 15），都是欺诈 |

公共门：高度活着、在窗口内、成员证明的 `.root` 等于 rollup 存的对应根。
挑战者至少付 20000 bytes；验不过 bounce('no fraud')；验过 → 转发
`{verdict:'fraud', height, challenger}` 给 rollup。风险子 AA 先把判决交给
risk AA，risk AA 只接受它写死的子 AA 地址。

### 10.3 verdict(h) — rollup

`trigger.address ∈ {dispute_aa, dispute2_aa}`（第二槽 = 风险 AA） ∧ verdict=='fraud'
∧ 高度 live ∧ 窗内 ∧ challenger 是合法 32 字符地址
→ frozen_h=2、清 state_root/aa_forest/aa_root/active_bond/fee_winner、
  last_submitted **保持为 h**（失败高度钉住，不再回退 h-1——回退会让
  `last_submitted==last_finalized` 误判空闲、池子被提走）、
  `pool_<operator>` 扣 min(5e11, pool)（债务上界=实际罚没额，不再固定记 5e11）、
  slash_reward_<challenger> += 实际扣款。
### 10.4 finalize / escape_finalize(h) — rollup

`{finalize}`：!frozen ∧ root 在 ∧ h == last_finalized+1
∧ prev_<h> == state_root_{h-1}（stale 高度拒绝 'stale height'：失败高度之上
已提交的旧根在重提/清零后不再能 finalize）
∧ now ≥ submitted_at_h + 3600 → finalize 前复核
`sha256(aa_forest_h,'hex') == aa_root_h`（错配 bounce 'forest hash mismatch'），
然后 last_finalized=h、reward_<fee_winner> += 20000（无 sbond 记账）。
`{escape_finalize}` 同门，窗口阈值 604800，


### 10.5 withdraw / define_mirror — vault

`$lf = var[ROLLUP]['last_finalized']`；`$src = var[ROLLUP]['aa_forest_'||$lf]`，
先复核 `sha256($src,'hex') == var[ROLLUP]['aa_root_'||$lf]`。资产表
`{0: base, 1: PERP}` 写死在定义里，其他号查 `mir_<id>`。叶子
`bal:addr:asset:balance:W`，16 深折叠，`amount + wd_<asset>_<addr> ≤ W`
（W 是侧链已扣款的累计提现，唯一的付款依据）；`withdrawn` ≤ 26 位（13 位
一段精确比较，`wd_` 存成 `"q<数字>"`），`balance` ≤ 26 位（只参与哈希）。`define_mirror` 见 §3.5。

### 10.6 pool / force / claim — rollup

`{pool:1}` 净流入（减 10000 bounce 费）累加 `pool_<sender>`，不足 10000
bounce `need pool`。`{force, unit_id 64hex}` ≥10000 bytes →
`inbox_<id>=timestamp`（重复 bounce `already forced`）。
claim 四态：`reward|sbond|slash` 按旧键支付；`pool` 仅链空闲
（`last_submitted==last_finalized` **且** frozen_<last_submitted>≠2，
否则 bounce `pool busy`）可取，全额支付并清零。


---

## 11. 见证树、描述串与谓词

每批 checkpoint 带 `wit_root`、`trace_root`（每单元执行后 wit_root，按批序）、
`units_root` / `units_set_root`（unit_id 批序/排序）、`ops_root`（描述串）、
`counts_root`（每单元叶数）、`unit_count` / `wit_count`。

见证叶（排序后 Obyte 原生 Merkle，`is_valid_merkle_proof` 可直接验）：

```
bal:{acct}:{asset}:{balance}:{W}
ast:{asset}:{decimals}:{weight}          px:{asset}:{price}
sup:{asset}:{supply}:{max}:{mintable}:{issuer}       nai:{next_id}
pool:{asset}:{cash}:{lent}:{shares}:{rate}:{manager}
loan:{acct}:{asset}:{debt}:{since}       lp:…  cl:…
vex:…  int:{acct}:{id}:{exec}:{venue}:{market}:{buy}:{qty}:{limit}:{filled}
ven:…  vpos:…  tg:…  trg:{cursor}:{at_risk}:{checked}:{liquidations}:{fired}
ob:{acct}:{bond}:{unlock}                 （预言机保证金，unlock 0 = 没在解押）
zz:end                                    （哨兵，健康度遍历用）
```

描述串（`ops_element`）：`d:{acct}:{asset}:{amount}`、
`w:{acct}:{asset}:{amount}:{nonce}`、`t:{from}:{to}:{asset}:{amount}`、
`ia:{issuer}:{decimals}:{max}:{mintable}:{initial}`、`mi:{issuer}:{asset}:{amount}`、
`pc:`、`pd:`、`pw:`、`b:`、`r:`、`vr:{exec}:{acct}:{venue}:{intent}:{fill_qty}:
{fill_px}:{equity}:{mm}`、`L:`、`rp:{oracle}:{asset}:{price}`、`os:`/`ou:{acct}`、
`ox:{challenger}:{target}:{asset}`、`fp:{caller}:{id}`…；**被拒操作一律 `R:{unit}`**，所以 F 谓词只需
判断 applied 的操作。单元在高度 h 执行时 `state.height = h − 1`；高度结束
钩子的结果是下一高度第一个单元的前状态。

Oscript 实现约定：数字只有 15 位有效数字，`split()`、数组元素和
`trigger.data` 会把像数字的字符串变成数字——大数字段一律用
`index_of`/`substring` 切成字符串，按 13 位（加减）或 7 位（乘法）分段；
跨 `trigger.data` 的数加字母前缀（`q…`、`ct`/`lt`），并且要写成
`"{'q' || $x}"`（只有整段 `"{...}"` 才求值）。getter 在每个调用点内联，
整个 AA 累计 ≤ 2000 ops（`tools/check_aa_complexity.js` 调 ocore 的整 AA
校验器）。

---

## 12. Multi-operator 手续费竞速


多个 operator 并行观察侧链、各自向 AA 提交组合单元（temp_data + submit
同一 unit）。赢家判定利用 Obyte 原生性质：**AA 只被稳定单元触发，触发按
稳定序生效**。因此"最先稳定"天然等价于"AA 最先处理"——height 归属 =
第一笔被 AA 处理的该 height 组合单元；未冻结的后续提交一律
bounce('height taken')（占位门），不产生安慰金（现状无补贴；输家的
60000 bytes 原样退回，仅损失 bounce 费）：

```
submit(h) 竞速:
  if (!active_bond_h): 处理（首交者胜）
  else: bounce('height taken')            # 单候选, 占用窗内无替换
  da_unit_h ← trigger.unit                # 根↔数据绑定
  if (!fee_winner_h): fee_winner_h ← trigger.address   # 首个稳定者赢
```

- 同批一起稳定的平局由 ocore 内建单元排序裁决；Rust 侧
  `pick_stable_winner`（minuend-settle, mci→unit_id 双键）语义一致
- 赢家奖励在 finalize 成功路径累加（失败高度不发放），{claim:"reward"} 提取
- "交易按第一个稳定的填充下一个"由 prev_state_hash 链保证：
  h+1 必须引用赢家的 root_h
- 高度失败回滚后重新竞速（verdict 清空 active_bond_h，组合单元可重新首占；
  fee_winner_h 保持首个处理者不变）

---



---

## 13. Optimistic / Final 状态提升
引擎事件生命周期：

```
ingest → Applied{status: Optimistic}     # 立即执行、立即成交
   │
   ├─ 批次切出（settle 层）                # 数据准备提交
   ├─ temp_data 上链 + submit             # 数据可用 + 进竞速
   ├─ 谓词揭发（窗内可选）                 # 假账被杀、高度重开
   ├─ finalize（submitted_at+3600 后）     # 根成为提款依据
   └─ 操作者观测到 finalize 事件后调用
      Engine::promote_finalized(unit_ids)
      → 该高度所有 Applied 状态翻转为 ExecStatus::Final
```

- `promote_finalized` 幂等：重复调用返回 0
- 日志状态**不是** state_root 的一部分——提升只影响本地节点视图，
  重放确定性无损。每个节点依据自己观测到的 AA finalize 事件独立推进
- 客户端职责：同时展示 Optimistic（可挑战推翻）与 Final（已成定局）

---


---

## 14. 威胁模型对照表

| 攻击 | 防线 |
|---|---|
| 假根 / 算错的状态转换 | validate_against 全量重放 + 一枪谓词（存取款、reject、F1–F6） |
| 偷 vault 资金 | 只认 finalized 分片森林的证明；叶子绑定提款人地址；`wd_` 水位按 W 封顶 |
| 存款凭空铸造 / 双花 | 凭证带完整 joint，按 vault 路由与求和口径核验；锚点永久消费 |
| 付钱杀根 | 不存在：没有 challenge case；假证明 bounce `no fraud` |
| 超发原生资产 | F2；总量 26 位以内 |
| 执行器乱报 | 押保证金 + F6（与签名意图一致、后状态、换执行器规则、仓位行） |
| 审查用户单元 | inbox `{force}` 只钉时间戳；P-omit 禁用 |

## 15. 明确的已知边界

- 外部场所仓位是否真实，Obyte 上证明不了（以后在 HyperEVM 锁仓合约一侧罚）。
- 预言机价格本身对不对证明不了，只核对用的是不是那个签名价；质押多数
  合谋可以在两次罚没之间偏置中位数。
- 存款凭证不证明 joint 已进入 Obyte DAG 或已稳定。
- `temp_data` 正文 24 小时后被剥除——揭发必须自带那一笔与证明。
- 没有第三方审计；每个 AA 要在 2000 ops 里留 150 余量（复杂度脚本强制）。
- 高度结束的数按账户/资产（eval）、池子/减仓意图（eint）判，用户触发器该不该
  触发按健康度遍历（trig）判；池子现金和 lent 的总数由 `pf:` 行的累加和一行一行
  判（pflow/pfchain/pfsum）；同一笔借款里还款触发器和净额清算各挪了多少不分开判。治理 finalize 只能改它
  的提案指定资产的 `ast:` 行，但投票是否通过（票数不是叶子）不判。

---

## 16. PERP 治理

PERP（1 号资产）是 Obyte 原生治理资产，不计抵押价值。用途：预言机质押
（§4.2）和链上提案。`CreateProposal{asset, key, value}`（key 0 = 折扣率
bps，1 = 能否当抵押）需要提案人持有至少 `PROPOSAL_MIN_STAKE_PERP`；
`Vote` 权重 = 投票执行时的 PERP 余额，quorum 分母用创建时的供应快照；
`FinalizeProposal` 过期后任何人可调，通过则改资产参数。提案表最多 64 个。
PERP 资产号在发币前未知：Oscript/JS 侧用占位 `'PERP_ASSET_ID_HERE'`，部署
脚本替换成真实资产号。
