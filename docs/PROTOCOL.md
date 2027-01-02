# Coalesce 协议原理

> **适用范围：** 本文描述统一账户第一阶段协议。USDC V2 保留乐观 DAG 思路，但独立资产域、版本化账户授权、持久化重放及实验 AA 验证具有不同准入条件。最新实施范围见 [V2 状态](USDC-V2-STATUS.md)，多节点独立裁决及外部到账最终性仍未完成。旧 CHAIN_ID、签名和状态根不得跨版本复用。

> 本文是设计动机的叙事版。逐条规则的参考（常量、边界情况、威胁模型）见
> [MECHANISMS.md](MECHANISMS.md)；概览见 [README](../README.zh-CN.md)。

Coalesce 是一条**统一账户链**：乐观 DAG 侧链，账户是多资产资产负债表
（存进来的资产、链上发行的资产、借款、外部场所仓位），一个健康度决定账户
能做什么；状态根结算到 Obyte，错误的状态转换可以用一枪谓词在 Obyte 上证明。
原生订单簿已在统一账户改造中删除。

术语：

| 符号 | 含义 |
|---|---|
| unit | 用户操作的最小单元：`{parents, op, pubkey, sig}`，id = sha256(canonical bytes) |
| height | 批次序号；每个批次把侧链推进一个高度 |
| operator | 把批次提交到 Obyte rollup AA 的角色（任何有常备池的人） |
| executor | 押了保证金、替用户在外部场所（HL/Lighter）执行意图并上报结果的账户 |
| 一枪谓词 | 挑战者一次提交的证明：AA 用 Merkle 证明打开相关叶子并重算这一步，算出不一致即欺诈 |

---

## 1. 共识层：乐观 DAG + 确定性全序

侧链不跑 BFT 共识。用户把操作签成 unit，引用最多 2 个父单元。引擎对父单元
都已执行的单元按 `unit_id` 字典序执行——任何副本拿到同一批单元都能重放出
完全相同的状态。

- **签名即准入**：ed25519 `verify_strict`；每个 op 的关键字段必须等于签名者的
  `sha256(公钥)`（账户本人、执行器、清算人、预言机、发行方）。
- **乱序容忍**：父单元未知的单元进孤儿缓冲（4096，盐化驱逐），父单元到齐后
  链接；缺失单元靠 WantUnits gossip 补。
- **拒绝是显式的**：每个被拒操作都有枚举原因（`UnbackedDeposit`、
  `DuplicateNonce`、`Risk`、`NotFound`…），被拒操作不改状态，在 ops 树里
  写成 `R:<unit>`。

## 2. 账户层：资产、健康度

### 2.1 资产登记表

`AssetId(u32) → AssetInfo{符号, 精度, 发行方, 上限, 能否增发, 折扣率,
能否当抵押, 来源}`。来源三种：`ObyteBase`（0 号，抵押品）、`ObyteAsset`
（1 号 PERP，由 vault 托管）、`Native`（`IssueAsset` 发行）。原生资产默认
100% 折扣、不能当抵押：没有外部价格和流动性前，它的价格可以被操纵。

### 2.2 账户

每个账户最多 16 种资产，每种资产一行 `(余额, 累计提现 W)`。余额清零的
非抵押资产行自动删除，腾出位置。所有资产共用一个严格递增的提现 nonce。

### 2.3 健康度

```
健康度 = Σ 正余额 × 价格 × (1 − 折扣率)·抵押标志
       − Σ 负余额 × 价格
       − Σ 借款（本金 + 应计利息）× 价格
       − Σ max(0, 场所维持保证金 − 场所权益)
```

没有价格的资产不计价值；没有价格的借款直接判为不健康。提现、借款、
存入池子、转账都先在副本上执行，副本健康才写入。

### 2.4 价格

押 50 000 PERP 的报价人按资产报价；有效价格是带区间的中位数，mark 每个
高度最多朝中位数走 10%，再被 TWAP 往回拉但不越过这一步（所以一定收敛）；
连续 3 个高度偏离 TWAP 超过 500 bps 可被罚没。外部价格源（allowlist keeper）
由治理开启。

## 3. 功能层

- **存取款**（`AssetDeposit`/`AssetWithdraw`）：存款必须引用 Obyte 上真实
  付给 vault 的单元，批次带着完整 joint 作为凭证；凭证要和 vault 自己的路由
  一致（第一条 data 消息 `{deposit, asset}`、资产存款不能夹带多余 base），
  否则 vault 会退款，侧链也不能入账。原生资产以 vault 发行的 Obyte 镜像
  进出，镜像资产号由 vault 的定义单元绑定。
- **发行与转账**（`IssueAsset`/`Mint`/`Transfer`）：发行总量上限 26 位，
  保证 AA 能精确核对。
- **借贷池**（`CreatePool`/`SetCreditLimit`/`PoolDeposit`/`PoolWithdraw`/
  `Borrow`/`Repay`）：每资产一个池，固定每高度利率（RATE_SCALE = 1e12），
  利息 = floor(本金 × 利率 × 经过高度 / 1e12)，动到借款时并入本金；
  份额价值 = (现金 + 借出) / 份额。
- **执行器与场所**（`BondExecutor`/`UnbondExecutor`/`SubmitIntent`/
  `CancelIntent`/`VenueReport`）：用户签意图，执行器上报成交和场所账户
  的权益、维持保证金；上报必须引用这个用户给这个执行器、这个场所的有效
  意图，成交量不超过未成交量，价格不越过限价。
- **清算与触发器**（`Liquidate`/`SetTrigger`/`CancelTrigger`）：不健康账户
  任何人可清算；每个高度结束时自动扫描风险集合、净额清算；用户触发器在
  健康比率低于阈值时还款或减仓。
- **治理**（`CreateProposal`/`Vote`/`FinalizeProposal`）：PERP 持有者按资产
  调折扣率和能否当抵押。

## 4. 结算层：状态根与承诺

每个高度产出 Checkpoint：

```text
{ height, prev_state_hash, state_root, aa_shard_roots[16], aa_root,
  last_unit, seq, unit_ids, assertion_version,
  wit_root, trace_root, units_root, units_set_root, ops_root, counts_root,
  unit_count, wit_count, validity_proof_hash?, perp_burned? }
```

### 4.1 state_root（字节域）

叶子 = 每个账户的叶子（各资产行）∥ meta 叶（高度、seq、预言机、治理、
触发统计等全部共识元数据）∥ 每个资产的 `ast` 叶 ∥ 借贷、场所等账本的见证
字符串 ∥ 每个已消费存款锚点的永久 `dep` 叶。meta 叶包含高度，所以
`prev_state_hash` 链真正防重组。

### 4.2 aa_forest（字符串域，给 vault 用）

Oscript 的 `sha256()` 对 UTF-8 文本做哈希，所以另建一片字符串键的森林：

```
leaf = sha256_hex("bal:" + 地址 + ":" + 资产号 + ":" + 余额 + ":" + W)
node = sha256_hex(left + right)
aa_forest = shard0_root ‖ … ‖ shard15_root     # 恰好 1024 hex
```

每个（绑定了 Obyte 地址的账户, 资产）一片叶子。vault 在声明的 shard 里
折叠证明，`substring(shard*64, 64)` 取 shard 根比较；空 shard 提交哨兵根
`hex(sha256("empty:<shard>"))`。超过 15 位的余额和累计提现 W 以 `"q<数字>"` 传给 vault
（ocore 会把 trigger.data 里的数字串读成 15 位精度的数）。

### 4.3 见证树与描述串

- `wit_root`：每个单元执行前后的相关叶子（`bal:`、`sup:`、`nai:`、`pool:`、
  `loan:`、`lp:`、`cl:`、`int:`、`ven:`、`vpos:`、`vex:`、`px:`、`ast:`、`tg:`、
  `trg:`、`ob:`），以及末尾哨兵 `zz:end`；高度结束钩子（解押、触发、自动清算）的
  结果在高度的最后状态里，是下一高度第一个单元的前状态。
- `ops_root`：每个单元一个描述串，例如 `d:{账户}:{资产}:{金额}`、
  `w:{账户}:{资产}:{金额}:{nonce}`、`t:{from}:{to}:{资产}:{金额}`、
  `ia:{发行方}:{精度}:{上限}:{能否增发}:{初始量}`、`b:`/`r:`/`pd:`/`pw:`、
  `vr:{执行器}:{账户}:{场所}:{意图}:{成交量}:{成交价}:{权益}:{mm}`；被拒的
  一律 `R:{unit}`。预言机和治理也有描述串（`rp:`、`os:`、`ou:`、`ox:`、`cp:`、`fp:`），
  其余（投票、外部价格）是 `x:{unit}`，不能改任何见证行。
- frame 规则（`crates/minuend-settle/src/frame.rs`，AA：frame、fend）：每种描述串
  只能改它点名的行键，高度结束这一步只能改钩子能改的行；debug 构建下
  `Batch::from_applied` 对每个诚实步骤自检。
- 高度结束的数（`crates/minuend-settle/src/endval.rs`，AA：eval、eint）：允许改的
  行里，每个账户/资产的余额和借款、池子条款和现金、减仓意图的内容都按规则核对；
  debug 构建下同样自检。
- 高度结束的池子总数（`crates/minuend-settle/src/poolflow.rs`，AA：pflow、pfchain、
  pfsum）：每笔被高度结束改动的借款一行 `pf:`，带按叶子顺序的累加和，最后一行的
  和必须等于池子现金和 lent 的变化；debug 构建下同样自检。
- `trace_root`、`units_root`、`units_set_root`、`counts_root` 把描述串、
  单元和见证叶子数逐个钉到位置上。

`Batch::validate_against` 用新引擎重放全部单元：核对 chain id、前一个根、
存款凭证、每一个根；任何副本都能审计 operator。

## 5. 结算层：Obyte 上的 AA（CHAIN_ID=minuend-v2）

部署顺序和地址由 `obyte-local/aa_plan.js` 统一算出（每个地址只依赖源码）：
hbal、hloan → health → supply、borrow、repay、lpin、lpout、venue、vpost、vpos、frame、fend、eval、eint、pflow、pfchain、pfsum、liq、liqx、liqp、liqs、bond、liqv → liqm → risk → dispute
→ rollup（写死 dispute 和 risk）→ vault（写死 rollup 和 PERP）。部署后
dispute 和 risk 各发一次 `{bind:1, rollup}`。

### 生命周期（高度 h）

```
pool       {pool:1} → pool_<地址> += 输出 − 10000

submit(h)  h == last_submitted+1 ∧ 常备池 ≥ 1e12 ∧ 在途 < 50 个高度
           组合单元 = temp_data（帧）+ submit（各个根）
           活着的高度重发 → bounce('height taken')

fraud(h)   3600 秒窗口内任何人打谓词：
           dispute：deposit / withdraw（余额与 W）/ reject
           risk：F1 转账 / F2 超发 / F3 借贷池记账 / F4 健康度与折扣率 /
                 F5 该清算没清算 / F6 场所上报与意图不符
           验不过 → bounce('no fraud')，高度不动；
           验过 → {verdict:'fraud'} → rollup 冻结 h、清根、
                  pool_<operator> 扣 min(5e11, pool) 给挑战者

finalize(h) 未冻结 ∧ h == last_finalized+1 ∧ prev 链接上 ∧ 超过 3600 秒
           （escape_finalize 604800 秒）→ last_finalized = h，竞速奖励 20000

withdraw   vault：leaf_account == trigger.address；finalized 森林折叠到
           aa_root；amount + wd_<资产>_<地址> ≤ W；证明折叠到 shard 根
           → 付这个资产（原生资产付它的镜像）

define_mirror  vault：给原生资产号定义一次 Obyte 镜像资产（auto_destroy、
           只有 vault 能发行），记 mir_<id>，定义单元带 {mirror:id}
```

**没有 lock，没有付费否决，没有应诉。** 揭发必须算对那一步；诚实的根杀不掉。

### Oscript 的坑

- `sha256()` 默认输出 base64，要显式写 `'hex'`；
- 数字只有 15 位有效数字；`split()`、数组元素、`trigger.data` 会把像数字的
  字符串变成数字。大数一律按字符串切、分段加减乘；跨 trigger.data 的大数
  加字母前缀；
- 只有整段 `"{...}"` 才求值，`"q{$x}"` 不会；
- getter 在每个调用点内联，整个 AA 累计不能超过 2000 ops；
- `reduce` 的次数必须是字面量，所以证明深度上限 16。

## 6. 威胁模型小结

| 攻击 | 防线 |
|---|---|
| 假根 / 算错的状态转换 | validate_against 重放 + 一枪谓词（存取款、拒绝、F1–F6） |
| 偷 vault 资金 | 只认 finalized 森林的证明；叶子绑定地址；wd_ 水位按 W 封顶 |
| 存款自铸 / 双花 | 凭证带完整 joint，按 vault 路由核验；锚点永久消费 |
| 付钱杀根 | 不存在：没有 challenge case，假证明 bounce |
| 超发原生资产 | F2；总量 26 位以内 |
| 执行器乱报 | 押保证金 + F6（只核对与签名意图一致；外部仓位真假见局限） |
| 审查 | inbox `{force}` 只记时间戳，P-omit 关闭（未解决） |

## 7. 已知局限

- 外部场所仓位真假在 Obyte 上证明不了，以后在 HyperEVM 锁仓合约一侧处理。
- 预言机价格本身对不对证明不了，只能核对用的是不是那个签名价。
- F6 不检查执行器是否仍在押、场所账户换执行器、上报后的仓位和已成交量。
- 存款凭证不证明 Obyte 上的 inclusion/stability；`temp_data` 24 小时后消失。
- 执行序是 UnitId 字典序；没有正式 Oscript 审计，没有生产 watcher。
- 升级路径见 [ROLLUP-UPGRADE.md](ROLLUP-UPGRADE.md)。
