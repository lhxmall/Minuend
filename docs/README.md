# Coalesce 文档导航

当前开发分支基于统一账户第一阶段，新增独立 USDC V2 账本。以下区分目标、真实实现、模拟验收和历史机制。

| 文档 | 适用范围 |
| --- | --- |
| [USDC V2 当前状态](USDC-V2-STATUS.md) | 开发检查点、验收矩阵、抗量子迁移与安全门槛 |
| [统一账户设计](../UNIFIED-ACCOUNT.md) | V2 目标架构、资金归属、HL/Lighter 优先 |
| [启动与验收](../UNIFIED-ACCOUNT-START.md) | 当前离线启动入口和历史基线步骤 |
| [运行与复现](../tools/ua/README.md) | 原生 Rust 与 Node 演练、签名快照 |
| [外部证据](../tools/ua/EXTERNAL-EVIDENCE.md) | 未接通的独立到账证明 |
| [USDC 授权](USDC-AUTHORIZATION.md) | 签名域、角色区分、部署绑定的实验范围 |
| [实验 AA](../obyte-local/experimental/README.md) | 固定依赖、测试、已知限制；不能部署 |
| [协议原理](PROTOCOL.md)、[机制参考](MECHANISMS.md)、[结算升级](ROLLUP-UPGRADE.md) | 统一账户第一阶段协议，不代表 USDC V2 已完成 |
| [主网缺口旧设计](mainnet/README.md) | 历史记录，对照每项 V2 适用边界 |

当前提交仅供开发与审查；不得使用真实资金，也不得将实验通过视为主网可用。
