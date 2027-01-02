# Coalesce 源链预留实验

在 contracts 目录使用 Node 22+（实测 24）执行以下命令。仅安装时访问 npm 官方源，构建和测试均在本机运行。

    npm ci --ignore-scripts --no-audit --no-fund
    npm run build
    npm test

[solc-js](https://github.com/ethereum/solc-js) 0.8.30 编译出 out/SourceVault.json。[EthereumJS](https://github.com/ethereumjs/ethereumjs-monorepo/tree/master/packages/evm) 在独立内存 EVM 中运行合约字节码。998 与 19529 只模拟链编号，测试币仅在 test/Scenario.sol。没有 RPC、主网地址或部署命令。

每条源链使用独立 Vault，固定一个六位代币。调用者自行批准后调用 reserve(id, amountE6)，按需拉取本人的代币并核对实收。无预分配额度。锁款按链、合约、调用者和 ID 区分，同一 ID 撤销后也不复用。cancelUnsent 仅退给原调用者。两条链不能互用余额。

此版本无外发能力，所有锁款均未发送。禁止在保留无条件撤销的情况下接通外发。后续独立适配器须区分未发送、已入队、Core 结果与实收。尚未绑定用户签名、节点代付、竞速、Rust 账本预留或 Obyte 结算，不得以合约日志增加账本余额。禁止部署和使用真实资产。

## 本地执行记录

`LocalExecutionAdapter` 绑定构造时的链 ID 和单个 Vault，仅调用只读的 `amountOf`。在这个适配器实例内，预留所有者直接调用 `authorizeLocal(id, operation)` 固定非零操作标识和当前预留金额。这里用测试合约调用方模拟用户，不接收生产钱包签名。操作标识是测试数据，不解析为调用指令。

节点分别调用 `record(owner, id, operation)`。只有预留仍有效、操作标识一致的首次提交写入 firstSubmitter 并发出一次 Recorded。记录范围限本实例、所有者与预留 ID。合约不向 Core 发送请求，不转账，不产生交易成交、手续费、补偿或结算凭证。记录后 Vault 仍视为未发送，原有取消机制不变。不能直接在这个模型中启用外发。

`npm test` 使用两组相反的地址顺序分别调用内存 EVM。验收无授权、已撤销预留、错误操作均不能占用结果，首个有效地址只记录一次，同一地址重试和另一地址随后提交均回滚。核对事件、用户余额、金库余额及预留总额。只覆盖给定顺序的局部执行，不验证真实网络竞速、Gas 代付、跨实例唯一性或 Obyte 最终性。

## 复现锁款与提交关联报告

在 contracts 目录运行 `npm run --silent report > report.json`。每次命令在全新的内存 EVM 内重放测试操作，输出两个独立的 JSON 报告对象组成的数组。编译器版本写到标准错误。报告不读取任何外部网络。

按 chainId、vault、adapter、owner 和 id 联合识别一条记录。两条模拟链使用相同的测试地址与请求 ID，不能跨链去重或合并资金。脚本从适配器读取源链和金库地址，将 Reserved 事件与 amountOf、requests 以及唯一的 Recorded 事件逐项核对。amountE6 和 lockedAfterE6 只表示该笔锁款，均为微 USDC 字符串。

| 模拟链 | 请求金额 | 提交顺序（测试地址前缀） | 首个提交 | 结果数 |
| --- | ---: | --- | --- | ---: |
| 998 | 3.000001 | 0x41、0x42、0x41 | 0x41 | 1 |
| 19529 | 7.200003 | 0x42、0x41、0x42 | 0x42 | 1 |

submissions 仅列出同一有效请求的三次调用。未授权、已撤销和内容不符的前置检查单独断言。results 统计适配器记录，不表示成交。两条链的 coreSubmitted 和 settlementEligible 均为 false。锁款仍保留，未触发外部操作或账本记账。
