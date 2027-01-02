# USDC V2 首步策略挑战实验

**实验 AA 仅限离线，禁止生产使用。** 提交必须附独立用户部署签名。offline-A 是固定实验标签，不能证明实际网络。Rust 的 verify_offline_user_deployment 可只读验签，要求独立提供创世与 ocore 推导的地址。它仅检查地址格式及签名匹配，不能证明地址权威性。首步持久化和重启已强制离线验签，单独的 Rust 快照不能登记。

本目录不在部署计划中。测试用 ocore 解析并执行同一份 usdc_head.aa，模拟触发单元、时间与空存储。Rust 执行、单元签名、快照、暂存、哈希和公式按实际代码运行。无支付、罚没、外部入金或最终化能力。

## 参数化实例

使用 Obyte 参数化 AA 定义，base_aa 指向公式地址，params 恰含 venue、account、owner、instance。定义及参数共同确定实例地址，不同账户得到不同地址。公式从参数复算 Rust 的 genesis、空余额根及第一个前态。提交人不能设置配置或指定可信后根。测试中的地址仅用于隔离实例。谁有权选择正式实例地址、怎样验证账户归属，仍需协议明确。未参数化时仅保留此前的独立向量检查，两种地址不共享状态。

限定高度 1、nonce 1、父为创世、单个 set_limit 或 revoke_through。触发数据都含 domain 为 minuend/usdc/local-stage/v2 和 ledger_version 为数字 2。参数化模式执行以下动作。

1. submit 还需要 action、head、kind、value_text、signature。head 来自下述导出命令，value_text 为 n 加规范十进制。公式从操作和签名重构 Rust 单元 ID，校验声明承诺，再从创世策略独立计算应有承诺。仅保存一个待审提交，包括触发单元、两个承诺和时间。签名字节参与承诺，未通过 AA 验签。
2. challenge 还需要 action、unit 与 commitment，必须指向当前提交。沿用旧 rollup 的 3600 秒窗口，截止前仅当声明与实际策略结果不相等才成立。公式自身裁定，不接受外部 verdict。rejected_ 加候选承诺记录挑战者地址，失败提交从待审槽移除，原承诺不可重提，允许改正后重新提交。没有奖励支付。拒绝高度 2 及后继。
3. expire 同样绑定 unit 与 commitment。仅在截止时或之后清槽，旧触发单元无法挑战下一次提交。无人挑战不能证明授权，finalize 始终拒绝。超时清槽是实验的安全处理，不代表旧协议中的最终化。任何人都可能占用未授权的单槽，实验无抗垃圾提交保证。

## 授权边界与验收

真实 Rust 使用 Ed25519 verify_strict。test_ed25519.cjs 用 RFC 8032 §7.1 第二个公开向量先验证 Node 成功，再通过固定版 Oscript is_valid_sig 实测拒绝 wrong identifiers length5。该测试独立进程加载真实 signature.js，只对未使用的 secp256k1 后端设置禁止访问的保护。ocore 的 signature.js 只接收算法标识长度 13、16、19、20。Ed25519 是 5。formula/validation.js 给单次 is_valid_sig 增加 1 点复杂度。实际限制在算法支持，未证明其他实现一定超预算。

新公式经 ocore 校验为 52/100、716/2000 ops，4188fcd 为 29/100、429/2000。测试覆盖伪造签名后连同所有承诺一起重算仍无法最终化。后续须有与 Rust 一致的独立授权验证，例如经审查的 Oscript Ed25519 支持，或另行批准并版本化兼容双方的签名协议。授权成立前保留关闭。完整 DAG 还需要批次可用性和逐步执行证据、连续前根与重提分支处理，不能将本实验直接接入旧版 assertion_version 1。外部资金另需独立可验证的最终到账证明。

## 从真实暂存记录导出测试输入

在项目根目录运行。DIR 指向可信的独立账本目录，HEIGHT 是前驱高度。PRE_PIN、POST_PIN 分别为独立保管的完整前、后态承诺，不能从待验输入自行取值。CLAIM 是对应 apply、apply-dag 或 replay 输出的原始完整 Head 文件。须先通过 stage-next 写入下一高度的本地材料，参见 tools/ua/README.md。将可信的本机 minuend-watch 放在 PATH 首位。

```sh
node obyte-local/tools/check_usdc_v2.js --oscript-input "$DIR" "$HEIGHT" "$PRE_PIN" "$POST_PIN" "$CLAIM"
```

命令从同一 DIR 的 usdc-v2/signed 和 usdc-v2/staged 读取 HEIGHT 加一的文件。先跑 verify-next 和前态回放，逐字节校验声明与暂存文件，再输出一个 11 字段 JSON 对象供实验公式读取。即使最终未传给 Oscript 的操作数或快照摘要被替换，也会失败且标准输出为空。不要用 JavaScript Number 重新序列化 CLAIM。撤销水位沿用执行器输出中的原始数字，避免相邻 u64 合并。命令不写入账本、不签名、不发布，也不为公式设置可信锚点。

HL 和 Lighter 解释器向量均执行两个连续的真实账本高度。第二步把撤销水位提升到 u64 最大值，验证旧高度、舍入后的声明及相邻整数被拒绝。独立的 runtime.test.mjs 还检查四节点 DAG 批次到输入对象的映射。

## 离线复现

使用仓库锁定的 aa-testkit 子模块 fb8ed3f。其 ocore 来源未固定提交，本轮实际使用 5e1e240237130a09b1e2a281fcafe5b50460fa26。审计包附最小 npm 锁文件。在独立目录按锁文件 npm ci --ignore-scripts，把该版 ocore 源码放于同目录的 vendor/aa-testkit/node_modules/ocore 下。OCORE_ROOT 指向该目录的绝对路径，使用隔离 HOME。将 cargo build --locked -p minuend-watch 构建的可执行文件置于 PATH。项目根目录执行以下命令。

```sh
node --test --test-concurrency=1 obyte-local/experimental/test_ed25519.cjs obyte-local/experimental/test_usdc_head.cjs
node --test --test-name-pattern="stage-next|verify-next" tools/ua/runtime.test.mjs
```

使用原版 check_aa_complexity.js 时，脚本按相对路径寻找 vendor/aa-testkit/node_modules/ocore。因此把 obyte-local 复制到该独立目录后，从独立目录运行以下命令。

```sh
node obyte-local/tools/check_aa_complexity.js obyte-local/experimental/usdc_head.aa
node --require ./obyte-local/experimental/offline.cjs obyte-local/test_dispute_risk_math.js
```

## 当前 batch_auth.aa 注册条件

仅限新参数化实验地址、高度 1、余额为零、父为初始头的单节点 DAG。请求在原有 domain、scheme、record、signature 之外必须有 opening，恰含 batch_signature、limit_text、revoked_text。后两者均使用 n 加规范 u64 十进制。撤销为 n0 对应 set_limit，否则只允许限额 n0 的 revoke_through。操作数必须是 1。验签消息仍含 this_address，公式变化后旧地址授权不可复用。

写状态前从开示复原规范批次、版本 3 快照和执行头，核对签名记录中的 entry_id、snapshot_sha256、commitment。旧矛盾入口现在预期无法成功，错误头应已在注册时被拒绝。复杂度 55/100，操作数 925/2000。用下列命令复测，前者使用临时离线密钥调用真实 init-bound、apply-dag、stage-next 和 ocore。后者仅核对旧地址的历史向量。

    node --test obyte-local/experimental/test_batch_auth.cjs
    node --test obyte-local/experimental/test_batch_auth_legacy.cjs

Oscript 核验 secp256k1 批次授权，仅承诺 Ed25519 签名字节。持授权密钥者仍可构造自洽但无法通过 Rust 验签的批次占槽。旧超时清理保留，不能据此最终化。多节点批次、实例归属、数据可用性与外部资金未获证明。

## 历史批次授权的跨语言兼容实验

以下说明记录旧版 batch_auth_legacy.aa.txt 与 test_batch_auth_legacy.cjs，文中的 batch_auth.aa 和 test_batch_auth.cjs 指当时的文件名。

batch_auth.aa 和 crates/minuend-usdc-v2/tests/aa_batch_auth.rs 验证同一规范消息。仅供离线验收，没有生产签名入口。两份 batch_vectors.json 向量只包含公开材料，测试使用实际 minuend-watch init、apply-dag、stage-next 重建每个四节点双父批次，并核对全部 11 个字段。原执行器拒绝拿 secp256k1 授权替换批次 Ed25519 签名，随后能从相同前根执行原批次。

### 消息与验签边界

独立实验域为 minuend/usdc/aa-batch-auth/secp256k1/v1，scheme 为 secp256k1-sha256-compact-low-s。签名输入是以下顺序的紧凑 UTF-8 JSON 数组。字段名不进入消息。

    [domain,scheme,this_address,record.domain,ledger_version,genesis,height,previous_commitment,commitment,previous_balance_root,balance_root,entry_id,operation_count,snapshot_sha256]

三个数字字段分别为 ledger_version、height、operation_count，其余为字符串。两端对原消息做一次 SHA-256，Rust k256 Verifier 和 Oscript is_valid_sig 各自完成摘要及验签。公钥为规范 SPKI DER 的标准 Base64，固定 secp256k1 非压缩点。签名为 64 字节 r 和 s 拼接的小写十六进制，限制低 S，拒绝 DER 和大小写别名。固定 ocore 5e1e240237130a09b1e2a281fcafe5b50460fa26 的 signature.js 在 pemCurvesFixMci 生效后会归一化 S，因此公式先做格式与低 S 检查。测试使用该分界后一高度，未验证实际网络激活状态。加入创世复算后复杂度 22/100、操作数 511/2000。

参数固定 config、owner_spki、genesis 和 pre，实例地址由 ocore 对定义及参数求得，Rust 测试从独立上下文传入地址。首高度每实例只消费一次，写入消息摘要。两份签名分别都有效，同一槽位第二次仍拒绝。错误域、错密钥、错实例、改变快照或操作数、非规范签名均不能消费槽位。授权不证明数据可用、执行正确或到账。

### 新建绑定实例

实际入口见 tools/ua/README.md 的 init-bound。账本版本仍为 2，签名快照格式为 3。先按原配置复算包含资产 0、精度 6、网络部署、交易所账户、Ed25519 owner 和 instance 的基础哈希 base。新创世是紧凑 JSON 数组 ["minuend/usdc/bound-genesis/v1",3,base,"secp256k1-sha256-compact-low-s",owner_spki] 的 SHA-256。初始头据此绑定空余额根与零策略。快照版本 2 禁止存在该键，版本 3 必须含有效公钥。重放始终以独立保管的承诺为准。相同 instance 字符串在另一目录可以创建不同的创世，不能复用原承诺或授权。

batch_auth.aa 用参数中的完整 config 和公钥独立复算新创世、空余额根与初始头，拒绝由触发数据换键。Rust 测试使用实际 SignedState::new_bound 重建这些值。原 usdc_head.aa 的旧首步挑战仅接受旧创世，两个实验尚未合并。--staged 支持新格式，--oscript-input 只接受未绑定的版本 2 快照，拒绝将版本 3 降级为丢失操作数与快照摘要的旧开示。没有生产状态迁移。新绑定证明配置一致，未证明两把密钥由同一个自然人控制。尚需确认实例选择与账户归属、把验签和裁决置于同一原子流程。最终化及外部资金继续关闭。

### 迁移条件

旧版 minuend-dag/src/lib.rs 使用 Ed25519 验单元标识，执行器 ingest 及结算 validate_against 重验。旧 rollup 绑定提交账户和根，不能从提交地址推导新公钥。现有 V2 review-batch/v2、commit-batch/v2 和单笔域继续只接受原始 Ed25519。实验新公钥与 Ed25519 所有者之间没有链上认证关系，不能直接用于授权已有实例，也不替代 usdc_head.aa 的最终化禁令。

正式采用前应先确认部署清单及存量，未假定不存在生产状态。仅对全新实例，可另行批准新版创世定义，显式承诺完整公钥类型、账户归属、网络和 AA 版本，固定实例选择规则。存量必须另有可审计的所有者授权迁移，禁止自动选算法或失败后回退。还需将批次签名与挑战槽、失败重提和前根推进原子绑定，复核完整批次及争议证据。未采用见证者。

使用上文隔离环境。本次审计包中的最小 npm 锁文件按固定 ocore 的依赖范围解析到 secp256k1 4.0.5。测试单独进程仅解锁官方 signature.js，保留其他后端隔离。项目根目录运行以下命令。

    cargo test --locked --offline -p minuend-dag -p minuend-usdc-v2
    node --test --test-concurrency=1 obyte-local/experimental/test_batch_auth.cjs obyte-local/experimental/test_ed25519.cjs obyte-local/experimental/test_usdc_head.cjs

### 已授权批次的首个可裁决矛盾

batch_auth.aa 现将验签、消费授权摘要、记录待审承诺和开始计时放在同一状态公式。复杂度 49/100，操作数 726/2000。3600 秒内，challenge 须提供正确的 domain、digest、entry_id、limit_text 和 revoked_text，后两个沿用 n 前缀。公式重算高度 1 的 signed-head/v2，只有打开真实待审承诺且 entry_id 与签名记录矛盾时才记下挑战者与失败承诺。超时 expire 只清槽，不重置已消费摘要。挑战成立后永久记录失败授权摘要，释放待审槽，允许同一前根下修正后重新签署的记录重提并重启计时。超时后须显式 expire，清空待审字段并永久禁用过期授权摘要。新授权可重提且独立计时，过期不确认状态。没有最终化、罚没或外部入账。该实验尚未合并旧策略挑战的逐操作判定，未核验完整 DAG 可用性。

本次重跑 Rust 工作区、Node 串行及三个解释器测试文件，更新公式后另跑 test_batch_auth.cjs 与 Rust aa_batch_auth。重放不再向无需输入的进程写入空 JSON 字符串，避免 EPIPE。

操作签名与批次权限的区别、已复现的占槽限制和新实例决策见 [授权与争议验签](../../docs/USDC-AUTHORIZATION.md)。

## 用户策略 AA 的版本 4 首步

user_policy.aa 是单独的未部署定义，限新实例、零余额、首高度。固定参数为 binding、instance、user_spki、batch_spki、genesis，来自按独立承诺核对的 init-user 实例。禁止以触发者选择的键代替固定参数。注册和策略消息编码见 [用户授权](../../docs/USDC-AUTHORIZATION.md)。提交体包含以下十一个字段。

- version 为数字 4，ledger_version 为数字 2，nonce 为数字 1。解释器会在字段读取时把数字字符串转为数值，公式另对排序后的原始 JSON 核对类型。
- genesis、previous_commitment 和 commitment 分别对应注册摘要、空账本头和 apply-user 后头。
- deployment_sig 由用户签署紧凑 JSON 数组 ["minuend/usdc/user-deployment/test-v1","offline-A",this_address,genesis,previous_commitment,commitment]，地址来自执行上下文，承诺均由公式重算。
- registration_signature 和 signature 分别来自注册与单笔策略操作。只使用固定用户公钥验签。批次公钥仅作注册绑定，公式检查编码和角色分离，批次点有效性依赖初始化时的 Rust 校验。
- kind 为 set_limit 或 revoke_through，value_text 为 n 加规范十进制 u64。撤权必须大于零。

公式独立重建空余额根、两个签名消息、单元 ID 和前后头。所有检查通过才写入 user_digest、entry_id 和 pending。同时记录提交时间和余额根。无后继、兑付或最终化路径。链下须另行固定权威 AA 地址与配置，用户消息未签入 AA 地址，不能据此排除不同定义间复用，也不证明场所账户所有权。当前 stage-next 对此版本仍关闭。

    node --test obyte-local/experimental/test_user_auth.cjs
    node obyte-local/tools/check_aa_complexity.js obyte-local/experimental/user_policy.aa

固定 ocore 下实测复杂度  complexity 57/100, ops 800/2000。测试分别在 HL、Lighter 创建两个不同实例，取实际 Rust 快照中的注册和用户操作，在模拟时间、存储及触发数据下运行真实状态公式。

### 用户候选的清理与同序号冲突

challenge 和 expire 均须绑定 action、domain（minuend/usdc/user-policy/secp256k1/v1）、digest（用户操作消息的 SHA-256）及 commitment（待审头）。挑战仅在登记后 3600 秒内有效，另需 entry_id、limit_text、revoked_text。只有能打开同一待审承诺且单元 ID 矛盾时才能判错。正常注册已重算 ID，预期不会产生这种矛盾。测试只验证拒绝错误开示与一致开示，没有伪造成功裁决。

截止时或之后只能显式 expire，超时不会推进账本。关闭记录按消息摘要永久保留，换用另一份有效签名仍无法重放。该地址只支持固定创世、用户、前头和序号 1。过期或判错均永久关闭这一槽，连合法更正也不能重提。旧版只封存消息摘要，实测中继能在撤权候选过期后提交此前签署的限额。测试用独立 Rust 目录构建同前态的冲突分支，验证早签和晚签策略均被拒绝。

签名与 DAG 同级分支无法证明签署先后，时间只用于挑战截止。中继仍可能先提交被扣留的旧签名并阻塞首槽，不能据此确认用户意愿或推进状态。未来重试须有独立确认的前态和新序号，或由用户签署明确绑定被替代摘要的替换操作，并由可验证的权威顺序处理冲突。当前不支持替换或最终化。

### 首槽恢复的前置条件（提案，未启用）

v4 注册把交易所部署、账户、instance、user_spki 和 batch_spki 绑定到 genesis。binding.epoch 是固定部署标识。策略只签 genesis、前头、序号和操作，没有授权代次或权威 AA 地址。revoke_through 也无法解决同序号的竞争。反例测试先递交被扣留的旧限额，后来的撤权在占槽和超时后均被拒绝。

新版本须独立固定 Obyte 网络、AA 定义与参数化地址，验证其稳定状态，并使 Rust 回放可核验同一顺序。另设用户授权代次 E。仅注册用户钥匙能在独立撤销域签署网络、地址、创世、已确认前头、序号、E、E+1 及撤销整个 E 的指令。任何人可转送。若前头已变、代次不符或溢出则拒绝。无论空槽、待审或已关闭，原子作废整个旧代次、保留审计记录、清理旧候选并递增 E，不推进账本。如此旧中继无法靠抢先占槽阻止撤销。

权威 AA 稳定确认后才使用新代次。新域策略及挑战必须绑定该地址与代次，拒绝旧域、旧代次和跨代次开示。再次双签仍须撤销整代，不以时间或先到者推断意愿。未获得可验证顺序前维持 v4 封槽，批次钥匙无解锁权限。

### v4 的地址派生与跨地址反例

1. 从独立审核的网络配置选定 Obyte 网络与基础 AA 定义，解析 OJSON 后用 ocore 的 getChash160(def) 计算 B。init-user 的 instance 是独立的 32 字节标识。binding.chain、token、epoch 描述外部部署，均不能指定 Obyte AA。
2. 按 signed/user.rs 验证注册，重算注册消息摘要 G。取 P = {binding, instance, user_spki, batch_spki, genesis: G}，计算 A = getChash160(['autonomous agent', {base_aa: B, params: P}])。把 A 写回注册消息会造成 A → G → P → A 的循环。不能把中继传入的 A 当作权威。
3. 测试仅改基础定义的 bounce_fees，得到不同地址。解释器的 this_address 随执行上下文变化，旧定义接受同一策略，当前定义拒绝跨地址重放。无链上发布或稳定性验证。
4. 后续版本应先派生地址，再由用户以新域签署含网络、A、G、前头、序号和操作的消息。AA 用 this_address 重构，Rust 按独立固定的网络与定义校验地址及稳定状态。禁止回退 v4。外部账户归属、到账和链上最终性仍须分别证明。
