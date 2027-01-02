# USDC V2 的操作授权与争议验签

> **当前离线授权范围** V4 签名快照（账本仍为 V2）验证独立 secp256k1 用户注册与首步策略，实验 AA 强制独立用户部署签名，绑定网络标签、this_address、创世及前后承诺。Rust 持久化首步及重启已强制离线部署验签；权威实例、授权代次和账户归属未证明。历史检查点 aee39ca 曾通过 Oscript 16 项和 Rust 部署对照 1 项。在 abeff5f 的业务代码上修正测试输入传递后，实验 Oscript 全部 18 项通过。下文早期实测为历史记录。抗量子方案未实施，见 [V2 状态](USDC-V2-STATUS.md)。

本决策针对 f9d78e7 的未部署实验。保留原有 Ed25519 账本和独立验证要求。禁止将实验 AA 的 pending、超时或执行器报告用于最终化、拨款或外部入账。用户已批准新实例升级，以下先记录已接入的范围。

## 零余额用户实例的实际入口

minuend-watch v2 init-user signed DIR 从标准输入接收 binding、instance、user_spki、batch_spki、signature。两把不同公钥用规范 secp256k1 未压缩 SPKI Base64。仅用户钥匙可签注册和策略。两个消息均为以下紧凑 UTF-8 JSON 数组，做一次 SHA-256，签名为小写十六进制紧凑低 S。创世为注册消息的 SHA-256，须独立固定初始头。

    ["minuend/usdc/user-register/secp256k1/v1",2,4,0,6,[venue,chain,token,account,epoch],instance,user_spki,batch_spki]
    ["minuend/usdc/user-policy/secp256k1/v1",2,4,genesis,previous_commitment,nonce,op]

先用 minuend-watch v2 preview-user signed DIR 0 PIN 只读预演已签操作。apply-user signed DIR 0 PIN offline-A GENESIS AA 需要 nonce、op、signature、deployment_sig。verify-next 和高度 1 的 replay 也须在原参数后追加 offline-A GENESIS AA。独立从已审核定义及注册参数用 ocore 派生 AA，禁止从候选读取。Rust 仅验证给定离线上下文匹配，不证明地址合法部署。旧无部署签名快照不可重启。nonce 从 1 开始。仅允许 set_limit 和 revoke_through。快照版本 4，账本版本 2。replay 和 verify-next 重验注册和所有操作。旧版不迁移，没有 DAG、资金或 AA 提交权限。注册证明操作钥匙持有权，场所账户只作域隔离，未证明账户归属。

用 node --test obyte-local/experimental/test_user_auth.cjs 测试同一消息在 Rust 和 ocore 的原生验签。实验 user_policy.aa 已对首步独立重建注册和操作消息，固定两把角色键并检查低 S，参见 obyte-local/experimental/README.md。以下为原协议审查。

## 签名者与权限

| 路径 | 实际验签和授权范围 |
| --- | --- |
| V1 单元 | crates/minuend-dag/src/lib.rs 的 verify_sig_by_id 严格验证 Ed25519 对规范单元 ID 的签名。account_matches 按角色检查公钥派生的账户。SubmitIntent 对应用户，VenueReport 对应执行器。 |
| V2 单笔 | crates/minuend-dag/src/v2.rs 的 verify_link 核对创世、父单元、序号和 signed-unit/v2 消息，由创世 owner 签署。 |
| V2 DAG | v2/review.rs 的 Node 只有 parents 和 op。单一 owner 对锚定前头及排序节点 ID 集签一次。review-batch/v2 只读，commit-batch/v2 才能写入。节点没有各自的签名、用户或委托证明。当前能力限单一所有者策略。 |
| 实验 AA | batch_auth.aa 用创世固定的 owner_spki 验证 secp256k1 外层消息，绑定 AA 地址和暂存记录。它承诺 Ed25519 字节，没有验证该签名。触发者可以转交授权。两把公钥同在一个配置内不能证明两者归属，配置也不能证明谁有权登记该场所账户。 |

[PR #61 方案第 31–34 行](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT.md#L31-L34)要求用户掌握主密钥，执行器只能报告。[启动指南第 38–40 行](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT-START.md#L38-L40)要求升级版本和争议谓词，[第 54 行](https://github.com/lhxmall/coalesce/blob/8524c4d/UNIFIED-ACCOUNT-START.md#L54)要求用户签名绑定账户、限制授权和防重放。文档没有授予批次提交人代签权。现有 docs/PROTOCOL.md 第 29 行规定 Ed25519 逐操作准入。直接把 owner_spki 当用户键会改变协议与权限。

## 实测边界

固定 ocore 5e1e240237130a09b1e2a281fcafe5b50460fa26。formula/evaluation.js 第 1766–1796 行进入 signature.js 第 120–174 行的 PEM 检查。RFC 8032 §7.1 向量 2 在 Node 验证成功，is_valid_sig 拒绝长度为 5 的算法标识。is_valid_signed_package 验 Obyte 地址定义和消息封装，不能验证原始 Ed25519 DAG。Merkle 成员证明也不能认证作者。

在 pemCurvesFixMci 之后的模拟高度，secp256k1 使用未压缩 SPKI 和消息原始字节的一次 SHA-256。后端会归一化 S，公式另行要求小写紧凑低 S。当前 AA 复杂度 55/100，操作数 925/2000。临时复制相同验签语句再静态校验得到 56/100、932/2000。这只量出一次重复调用的增量，不含独立密钥、消息或状态证明。按 formula/validation.js 第 834 行每次至少 1 点，256 个逐签调用已超过单定义预算。没有测得完整逐步证明成本，也未核实实际网络升级状态。

按 [离线说明](../obyte-local/experimental/README.md) 准备环境后执行

    node --test --test-concurrency=1 obyte-local/experimental/test_ed25519.cjs obyte-local/experimental/test_batch_auth.cjs
    cargo test --locked -p minuend-usdc-v2 --test aa_batch_auth
    node obyte-local/tools/check_aa_complexity.js obyte-local/experimental/batch_auth.aa

HL 和 Lighter 各用临时密钥测试同一操作的不同 Ed25519 身份。真实 apply-dag 拒绝错误签名，原快照不变。独立解释器中，拥有合法外层密钥者仍能使内部一致但错误身份的候选占槽，3600 秒前后均不能最终化，到期须显式清理。测试对此现象做特征记录。未来独立验签上线时须将新版本预期改为注册前拒绝。Rust 的 aa_batch_auth 测试只覆盖历史外层向量。

## 可执行路线与准入条件

1. 存量实例维持原算法。只有在 Obyte 提供与 verify_strict 一致的原生验证，或可独立验证、绑定完整计算和公开输入的有效性证明后，才考虑原签名裁决。目前没有这样的已验证组件。任何兼容路径均须验证旧身份和权限，不允许失败后回退或悄悄换键。
2. 新零余额实例可提议独立的 secp256k1 用户操作版本。用户自行控制操作密钥，注册时由用户签署账户绑定并以独立可核实的账户控制证明固定授权映射、用途和撤销规则。正式实例及其定义必须有可核对的权威来源。禁止从提交内容自选可信键。旧身份若要关联须另行验证原主体授权。保持用户独占操作权且无新增可信方时可保持信任边界，但这是协议升级，须明确批准，不能声明和旧身份天然等价。
3. 先为单操作定义新创世、快照和签名域，区分操作键、批次键和场所执行器。双方逐字节验证相同编码，覆盖实例、链、合约、账户、角色、父引用、前态、动作与参数、收款方、上限、期限、用户序号和授权版本。已签规则的自动执行还须证明规则有效和动作在范围内。先做跨角色、跨实例、撤权、换执行器重放和错误前根拒绝，拒绝时不得更新槽或序号。
4. 多节点另行承诺操作序列、节点集合、数量和逐步状态根。参考 minuend_dispute.aa 第 126–163 行，对索引 k 验证操作及相邻状态，首步接权威前根，末步接候选后根。用前态授权映射核对用户签名和序号，重算策略及未授权行不变性。还须证明父闭包、无重复和 ready 集的最小 ID 顺序，单个成员证明不够。裁决绑定实例、高度和候选摘要，失败分支的后继不得继续使用。
5. V1 的 temp_data 由链下观察者监督。快照摘要本身不能保证挑战者取回数据。完整数据可用性、失败后重提、外部最终到账及防重放证据分别验收前，保持相应路径关闭。不得以见证者或 API 替代。
