[English](README.md) | 简体中文

> **USDC V2 开发检查点（非生产）：** [最新实现范围和验收门槛](docs/USDC-V2-STATUS.md) · [文档目录](docs/README.md) · [统一账户方案](UNIFIED-ACCOUNT.md)。旧第一阶段协议与 USDC V2 隔离，实验路径禁止真实入账和最终化。

# Coalesce — 结算到 Obyte 的统一账户链

Coalesce 原名 Minuend。命令、Rust 包名和协议标识保持不变，例如 `minuend-watch` 和 `minuend-v2`。

> [HL 与 Lighter 演练](tools/ua/README.md#从空目录跑通双场所组合预留和回款)在独立的 V2 持久化账本上从零余额启动，使用模拟输入。[本机节点](tools/ua/README.md#同时跟随演练资金与签名策略)分别回放资金与签名策略历史，策略同步不能调动资金。下文的第一阶段链仍使用 Obyte 原生币，并保留借贷。

> **主仓库：[lhxmall/coalesce](https://github.com/lhxmall/coalesce)**。请在 GitHub 提交 issue、发起 PR 和查看 CI；历史 Radicle 镜像仅保留供参考。
> 克隆：`git clone --recurse-submodules https://github.com/lhxmall/coalesce.git`

Coalesce 是一条**统一账户链**的研究实现：一条乐观 DAG 侧链，每个账户在
同一张资产负债表里持有多种资产——从 Obyte 存进来的资产、链上自己发行的
资产、从借贷池借的钱，以及由押了保证金的执行器上报的外部场所
（Hyperliquid、Lighter）仓位——由一个健康度决定账户能做什么。状态根定期
通过自治代理（AA）结算到 [Obyte](https://obyte.org)；提现必须拿出对已
最终化根的 Merkle 证明；任何错误的状态转换都可以在 Obyte 上用**一枪谓词**
证明，证明成立就罚没 operator 并重开这个高度。

链上不再有原生订单簿（统一账户改造时删掉了）：交易通过用户签名的意图在
外部场所完成；以后需要订单簿，可以作为合约部署回来。

> **状态：研究代码，未部署。** 工作区测试全绿；devnet E2E 覆盖每一类
> 谓词的 提交 → 欺诈谓词 → finalize → 证明提现。AA 审计和独立 watcher
> 之前不要放任何资金。

```
cargo test --workspace                           # 全部通过
cd obyte-local && node aa_plan.js --check        # 解析全部 AA 地址（需要 vendor/aa-testkit）
cd obyte-local && node test_settlement_aa.js     # rollup + dispute 生命周期（Linux）
cd obyte-local && node test_vault_withdraw_aa.js # vault：多资产、原生资产镜像
cd obyte-local && node test_dispute_risk_aa.js   # 风险谓词 F1–F6
cd obyte-local && node deploy_mainnet.js         # 部署全部 28 个 AA（需要 MINUEND_DEPLOY_MNEMONIC、PERP_ASSET_ID）
```

## 架构

```
                    ┌──────────────────────────────────────────────────┐
 用户 (ed25519)     │              侧链 (Rust)                         │
 ── AssetDeposit ──►│  DAG（单元，≤2 个父单元）→ 确定性全序            │
 ── AssetWithdraw ─►│   ├─ 资产登记表（Obyte base、PERP、原生资产）    │
 ── Transfer ──────►│   ├─ 多资产账户（每个最多 16 种资产）            │
 ── Borrow/Repay ──►│   ├─ 借贷池（固定利率、授信额度）                │
 ── SubmitIntent ──►│   ├─ 执行器 + 场所上报（HL / Lighter）           │
 ── IssueAsset ────►│   ├─ 健康度 = Σ余额·价格·权重 − 负债 − 场所缺口  │
 执行器 ───────────►│   ├─ 清算 + 每个高度结束时的触发器              │
 预言机 ───────────►│   └─ 押保证金的按资产预言机、治理               │
                    │  每个高度：checkpoint {state_root, aa_forest,    │
                    │   wit/trace/units/ops/counts 根}                 │
                    └──────────────────┬───────────────────────────────┘
                                       │ temp_data（帧）+ submit
                                       ▼
                    ┌──────────────────────────────────────────────────┐
                    │ OBYTE 结算层（Oscript，CHAIN_ID=minuend-v2）     │
                    │ rollup   submit / finalize / verdict / pool      │
                    │ dispute  存款、提现、reject 谓词                 │
                    │ risk     F1–F6 + frame 规则（子 AA：supply、     │
                    │          borrow、repay、lpin、lpout、venue、     │
                    │          vpost、vpos、frame、fend、eval、eint、  │
                    │          pflow、pfchain、pfsum、liq、liqx、      │
                    │          liqp、liqs、bond、liqv、liqm、          │
                    │          health、hbal、hloan）                   │
                    │ vault    托管：存款 / 证明提现 / 原生资产镜像    │
                    └──────────────────────────────────────────────────┘
```

### 工作区 crate

| Crate | 作用 |
|---|---|
| `minuend-types` | 常量、标识（`AccountId = sha256(公钥)`）、定点数学、`AssetId` 和资产登记表类型 |
| `minuend-account` | 多资产账户：按资产记余额（≤16 种）、按资产记累计提现 |
| `minuend-state` | `ChainState`：账户、登记表、预言机、借贷、场所、触发器、发行；字节域 Merkle `state_root`、hex 域 `aa_forest`、见证树 |
| `minuend-dag` | 单元 DAG、严格 ed25519 验签、带盐驱逐的孤儿缓冲、确定性线性化；`Op` 枚举和它的 canonical 编码 |
| `minuend-exec` | 引擎：ingest → apply → events；每个 op 的入口校验；高度结束钩子 |
| `minuend-settle` | 批次与 checkpoint、`validate_against` 重放、存款凭证核验、ops 描述串、temp_data 分帧 |
| `minuend-gossip` | operator 之间的 WantUnits/HaveUnits 孤儿同步（纯 P2P，不进共识） |
| `minuend-watch` | 独立 watcher：重放已提交高度并生成谓词证明（`prove.rs`、`prove_risk.rs`、`prove_health.rs`） |

## 工作原理

### 1. 一个 DAG，一个全序

每个动作都是一个签名**单元**，最多 2 个父单元。引擎按 `unit_id` 升序执行
就绪单元——任何副本不用通信就能算出同一个全序。父单元未知的单元进孤儿
缓冲（上限 4096，按轮换盐驱逐），靠 WantUnits gossip 补齐。签名用 ed25519
`verify_strict`；每个 op 都绑定所有者的公钥（场所上报由执行器签名，清算由
清算人签名）。

### 2. 资产与账户

**资产登记表**（`AssetInfo`：符号、精度、发行方、上限、能否增发、折扣率、
能否当抵押、来源）创世时有 `0` = Obyte base（抵押品）和 `1` = PERP（治理币，
不计抵押价值）。任何人都可以 `IssueAsset` 发行**原生资产**（上限 ≤26 位，
可选能否增发），也可以 `Transfer` 在账户之间转任何资产。原生资产在治理
给它设折扣率之前不计抵押价值（还没有外部价格和深度）。

每个账户最多 16 种资产。`AssetDeposit` 记入由 Obyte 付款支撑的 vault 托管
资产（批次里带着完整的 Obyte joint 作为凭证，每个 watcher 都会重新核验）；
`AssetWithdraw` 扣余额并抬高这个资产的累计提现 `W`，vault 按 `W` 付款。
原生资产以**镜像**形式去到 Obyte：vault 给每个原生资产号定义一个 Obyte
资产，提现时发行；镜像存回来时记账并销毁。

### 3. 健康度

```
健康度 = Σ 正余额 × 价格 × 抵押权重
       − Σ 负余额（全价）
       − Σ 借款（本金 + 应计利息，全价）
       − Σ 场所缺口 max(0, 维持保证金 − 场所权益)
```

价格来自**押保证金的按资产预言机**（质押 50 000 PERP、带区间的中位数、
TWAP、mark 每个高度最多朝中位数走 10%、连续偏离罚没）。没价格的借款直接
算不健康。提现、借款、存入池子、转账之后账户都必须仍然健康。

### 4. 借贷、场所、触发器、清算

- **借贷池**（每种资产一个）：管理人按固定的每高度利率开池并设授信；LP
  存入换份额；借款人在授信内借款（每账户最多 4 笔）；每次动到借款时把
  利息计进本金。
- **执行器与场所**：执行器押至少 1000 USD 的 0 号资产，用户签意图（场所、
  市场、方向、数量、限价、执行器），执行器上报成交以及场所账户的权益和
  维持保证金。上报必须引用有效意图、不超过未成交量、不越过限价。
- **触发器**：每个高度结束时把每个不健康借款人的借款和它自己的余额净额
  相抵（每个高度覆盖全部借款人，所以 F5 不依赖任何自报统计）；在这之前先查
  每个风险账户（有借款或场所账户）的用户触发器，同一账户的触发器都按最后一个
  单元之后状态下的健康比率判断，所以「该触发没触发 / 不该触发却触发」是一次
  健康度遍历（`health` 的 `trig` 模式）。用户可以
  登记最多 4 个触发器（健康比率低于阈值时还款或减仓）。
- **Liquidate**：任何人都可以清算不健康账户；先净额相抵（1% 奖励），否则
  清算人代还、按预言机价拿抵押品再加 5%。

### 5. 结算：根与承诺

每个高度产出一个 `Checkpoint`：`state_root`（覆盖全部共识状态的字节域
Merkle 树）、vault 用来核对提现证明的 16 分片 hex 域 `aa_forest`
（`叶子 = sha256("bal:" + 地址 + ":" + 资产 + ":" + 余额 + ":" + W)`），以及
谓词承诺：`wit_root`（每个单元前后叶子的见证树——`bal:`、`sup:`、`pool:`、
`loan:`、`lp:`、`int:`、`ven:`、`px:`、`ast:`、`trg:` 等）、`trace_root`、
`units_root`、`ops_root`（每个单元一个描述串：`d:`、`w:`、`t:`、`ia:`、`mi:`、
`b:`、`r:`、`pd:`、`pw:`、`vr:` 等；被拒绝的操作一律是 `R:<unit>`）和
`counts_root`。`Batch::validate_against` 用新引擎重放已提交的单元、重新
核验存款凭证并比较每一个根——任何副本都能审计 operator。

### 6. 结算 AA

28 个 AA，全部由 `obyte-local/aa_plan.js` 解析地址并按顺序部署：

1. **rollup**——常备池（≥1000 GBYTE）；`submit` 提交 `h == last_submitted + 1`
   和它的各个根；活着的高度不能重复提交；3600 秒内没有判决，任何人都可以
   `finalize`（竞速奖励）；停摆 7 天可走 `escape_finalize`。证明成立的欺诈
   从 operator 的常备池罚没 5e11 字节并重开这个高度。
2. **dispute**（第一槽）——存款、提现（余额和 `W`）和 `reject` 谓词。
   P-omit 关闭。
3. **risk**（第二槽）和子 AA——F1 转账、F2 超发（`supply`）、F3 借贷池记账
   （`borrow`、`repay`、`lpin`、`lpout`）、F4 健康度/折扣率和 F5 该清算没清算
   （`health`，多次触发逐行遍历账户，行估值交给 `hbal`/`hloan`）、F6 场所
   上报与签名意图不符，以及 frame 规则：一步操作改了描述串没点名的行
   （`frame`）、高度结束这一步改了钩子不该改的行（`fend`）都算欺诈；高度结束
   允许改的行里的数也判：每个账户/资产的余额和借款（`eval`：W 不变，借款减少的
   每一分（计息到 h）都来自自己这个资产的余额，保证金退回正好是保证金），池子
   （`eint`：份额、利率、管理人不变，现金不减少）和减仓意图（`eint`：正好是对应
   触发器生成的那条）。所有大数都按字符串分段比较（13 位或 7 位一段；
   Oscript 数字只有 15 位有效数字）。
4. **vault**——只做托管，没有 owner key：登记表资产存款（`{deposit:1, asset}`）、
   证明提现（`amount + wd_ ≤ W`）、给原生资产 `define_mirror`。

没有原地升级：换新部署就是按已最终化的根提出来，再存进新部署。

## 仓库结构

```
crates/                         Rust 工作区（8 个 crate，见上表）
obyte-local/
  agents/minuend_rollup.aa      断言链、常备池、finalize、判决
  agents/minuend_dispute.aa     存款 / 提现 / reject 谓词
  agents/minuend_dispute_risk.aa  F1 + 风险子 AA 的路由
  agents/minuend_dispute_*.aa   supply、borrow、repay、lpin、lpout、venue、vpost、vpos、frame、fend、eval、eint、pflow、pfchain、pfsum、liq、liqx、liqp、liqs、bond、liqv、liqm、health、hbal、hloan
  agents/minuend_vault.aa       托管 + 原生资产镜像
  aa_plan.js                    哪个 AA 写死哪个地址
  deploy_mainnet.js / deploy_testnet.js  部署全部 AA 并绑定两个 dispute 槽
  test_*.js                     devnet E2E（aa-testkit）
  post_batch.js / post_challenge.js  本地提交 / 挑战演练
docs/PROTOCOL.md / MECHANISMS.md / ROLLUP-UPGRADE.md
```

## 构建前提

- Rust ≥ 1.85（`rustup`），`obyte-local` 需要 Node.js ≥ 20。
- vendored aa-testkit 需要原生 `rocksdb`/`sqlite3`（Windows 上装 Visual
  Studio Build Tools 的「使用 C++ 的桌面开发」）。

## 已知局限

1. **外部场所的仓位在 Obyte 上证明不了。** 和签名意图矛盾的上报是欺诈
   （F6），但仓位是否真实存在 Obyte 看不到；这要交给以后的 HyperEVM 锁仓合约。
2. **预言机价格是可信输入。** 谓词只核对用的是不是那个签名价，不核对价格
   本身；串通的质押多数可以在两次罚没之间带偏中位数。
3. **F6 里的执行器状态。** F6 拿上报对照它的意图（`venue`），并核对这一步
   的后状态（`vpost`：执行器仍在押、意图 filled 增加、场所行权益和维持保证金）
   以及换执行器规则和仓位行（`vpos`，同时判上限：第 5 个场所账户、第 17 个
   仓位）。
4. **AA 预算。** 每个 AA 都要在 2000 ops 里留出 150 的余量
   （`tools/check_aa_complexity.js` 不够就以 3 退出）。
5. **执行序是 UnitId 字典序**，可以被刷；孤儿驱逐在 DA 重放收敛之前可能
   在副本之间短暂不同。
6. **没有审计，没有生产 watcher。** `post_challenge.js` 是本地 aa-testkit
   命令行；`temp_data` 内容 24 小时后消失。
7. **frame 规则只判「哪些行能改」，不判每个数。** 一步里改了 op 没点名的行
   （第三个账户的余额、别的资产的价格）是欺诈（`frame`、`fend`）；高度结束的
   数按账户/资产（`eval`）和按池子/减仓意图（`eint`）判。池子现金和借出的
   **总数**拆成一串一枪检查：高度结束这一步给每笔被它改动的借款写一行
   `pf:{x}:{a}:{d0}:{d1}:{paid}:{S0}:{S1}:{SP}`，按叶子顺序带累加和（`pflow`：
   这一行就是这笔借款的真实变化；`pfchain`：累加和对得上；`pfsum`：最后一行
   和池子对得上、没有被改动却没写行的借款）。同一笔借款里还款触发器和净额清算
   各挪了多少不分开判（用户触发器该不该触发可以判：`health` 的 `trig` 模式）。
   op 步的清算（`L:`）判借款和池子账（`liq`）、净额清算的扣款和奖励（`liqx`、
   `liqp`）、买入式清算的付款和抵押品 1:1 转移（`liqp`、`liqs`）、买入时按预言机
   价格精确该拿多少抵押品（`liqv` + `liqm`，H20）、目标在清算前是否不健康（`health` 的
   `liq` 模式，H18）。治理提案是见证行
   （`gp:{id}:{asset}:{key}:{value}`、`npi:`）：finalize 只能改它的提案指定的
   那个资产的 `ast:` 行，并且只能改成提案设定的权重；投票是否通过（票数不是
   叶子）不判。

## 许可证

MIT
