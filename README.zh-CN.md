<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/wordmark-light.svg">
    <img alt="QuantumTrust Network" src="brand/wordmark-dark.svg" width="460">
  </picture>
</p>

# QuantumTrust Network (`qtn` v0.5.0)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [用户与开发者指南](docs/USER_GUIDE.zh-CN.md) · [API 参考](docs/API_REFERENCE.md) · [协议蓝图](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md) · [品牌资产](brand/README.md) · [官网页面](apps/web/README.md)

> **本地测试网原型声明（`v0.5.0`）**：`qtn-core` 当前提供完整的**单机持久化本地测试网（Devnet）**最小可用闭环，支持统一 ACME v2（`ML-DSA-65` + `ES256`、`HTTP-01` + `DNS-01` 泛域名、`EAB` 赞助代付）、Track B `mTLS` / `PQ-ICCSA` / `PQ-vetKD`、`COSE_Sign1` Passkey 交易、CBOR/WAL 磁盘持久化与 `qtn-cli` 命令行工具。**严禁直接用于生产环境或托管真实资产。** 多主机 BFT 共识网络（Malachite / CometBFT）、可抵御恶意参与方的交互式 MPC DKG/截断协议（当前门限签名者依赖进程内**可信发牌方**）、P2P 传输层加密（mTLS / `X25519MLKEM768`）、多视点 `CAA` 核验及 FIPS 140-3 Level 3 HSM 集成均在主网路线图中（详见[协议蓝图 §3.1 与 §5](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)）。

**经济自持续的主权后量子 PKI 与机密密钥派生公链**

- **官方网站与 DNS `CAA` 标识**：`https://quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **共识与经济模型**：服务质押型 **PoS-BFT**（移除 PoW 能耗损耗）+ **`QTN`** + **纯 BME 签名能力锚定 `Gas`**
- **协议编码与认证标准**：**NIST FIPS 204**（`ML-DSA-65`）、**RFC 9881**（X.509 ML-DSA）、**RFC 9964**（`COSE -49` / `AKP`）、**RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`，基于 `cose2`）、**RFC 8949**（规范 CBOR，基于 `cbor2`）、**RFC 8555**（ACME v2 + `ES256` + `EAB` + `keyChange` + `dns-01`）、**RFC 9773**（动态 ARI）
- **开源协议**：Apache-2.0

## 项目概述

`qtn` 是 **QuantumTrust Network** 的多语言 Monorepo / Workspace（包含 Rust 核心 `crates/qtn-core`、命令行 `crates/qtn-cli`，以及后续多语言 `sdks/` 与客户端 `apps/`）——一条定位为**去中心化、经济自持续的后量子 PKI 主权公链（Sovereign App-Chain）**。与传统中心化 CA 或依赖补贴的 PKI 工具不同，本项目通过三层结构构建外部真实付费流入与去中心化安全的内生闭环：

1. **双根并行架构（先实现商业营收，再推进浏览器根库准入）**
   - **Track B — 原生主权根（优先上线创收）**：面向 AI Agent 身份凭证（`PQ-ICCSA`）、多云零信任 mTLS、端到端加密通信（`dMsg`）、IoT 与 Web3 节点，通过轻量级离线证明直接提供服务并产生现金流，无需等待 2–5 年 CCADB 审批。
   - **Track A — 公共 WebPKI 合规根（面向 Chrome 2027 CQRP / CCADB 准入）**：对齐 **IETF PLANTS** 默克尔树证书（MTC）、独立第三方透明日志镜像共同签名（共签，cosignatures）、ACME + ARI 短期证书自动化；在门限 `ML-DSA` 的 HSM 固件与 NIST 标准成熟前，支持以现成 **FIPS 140-3 Level 3 HSM** 执行 `t-of-n` 独立标准 `ML-DSA-65` 共签。
2. **加固后的后量子密码学栈（`v0.3.0`）**
   - **门限 `ML-DSA-65`（`crates/qtn-core/src/{dkg,stash,signer}.rs`）**：采用 `f + 1` 独立 dealer 模 9 均匀求和（`9-of-13` 用 5 个、`11-of-16` 用 6 个，恢复精确 FIPS 204 `U[-4, 4]` 分布，约 182 bit 经典 / 165 bit 量子 MLWE）；将 Pedersen 盲化矩阵扩展为可证明可逆的 **`6 × 6` 满秩矩阵**（消除左核泄露，`ker(B^T) = {0}`）；预处理严格仅输出 `w_1 = HighBits(A*y)` 并立即擦除原始 `w`；nonce 采用对冲（hedged）派生；被拒槽位立即 `zeroize` 清零；争议追责仅公开一次性单槽掩码（绝不泄露长期 PRF 种子）。**信任模型**：密钥生成与 nonce 预处理在同一进程内完成（可信发牌方），盲化承诺对恶意发牌方不具绑定性，也不支持可识别中止（identifiable abort）——详见蓝图 §3.1。
   - **快速 BFT 终局平面（`crates/qtn-core/src/fast_plane.rs`）**：基于 52-bit NTT 友好素数 `Q_C = 2^52 - 4095`、`K_C = L_C = 10`（`N = 2,560`）、`FLOOD_BOUND = 2^40`、`f + 1 = 22` 个 dealer，达到 **约 146.6 bit 经典 / 133.0 bit 量子 MLWE** 与 **约 144.0 bit 经典 / 130.6 bit 量子 MSIS**，并加入 Round-1 承诺集绑定与 `(purpose, height, view_round, signer_set)` 域隔离（区块终局签名与 SMT 根认证不再共用掩码或挑战）。该方案为单 nonce 结构，对 ROS/Wagner 类并发攻击的抵抗性尚未得到证明。
   - **副本端 ZK 校验的 `PQ-vetKD`（`crates/qtn-core/src/pq_vetkd.rs`）**：`9-of-13` 门限 MLWE-KEM（同属 52-bit NTT 环 `N = 2,560`，`SMUDGE_BOUND = 2^45`，`ID_TAG_WEIGHT = 60` → `257-bit` 身份空间 / `128.5-bit` 生日抗碰撞）。每个副本在释放任何部分解密份额**之前**强制验证 Fiat-Shamir 短向量 MLWE 合法性证明（well-formedness）。该证明是“松弛”的（验证界 `2^20`，诚实见证 `‖r‖∞ ≤ 3`），因此每把密钥的派生次数上限为 `2^20`，正式的噪声淹没/查询次数分析仍待完成（实验性）。
   - **标准 CBOR / COSE 封装（`cbor2` + `cose2`）**：P2P TCP 节点采用紧凑 RFC 8949 二进制 CBOR 帧与 `COSE_Sign1`（`alg = -49`）协调者签名鉴权（`crates/qtn-core/src/p2p_node.rs`）；MTC 树头支持规范 CBOR 编码（`crates/qtn-core/src/mtc_cqrp.rs`）；链上 Passkey 交易与密钥全面使用标准 **`COSE_Sign1` / `COSE_Key`**，同时支持真实 **NIST P-256 ECDSA（`COSE -7`）** 与 **`ML-DSA-65`（`COSE -49`，RFC 9964）**（`crates/qtn-core/src/chain_kernel.rs`）。
3. **E-RoT（均衡信任根）PoS-BFT 经济模型（`crates/qtn-core/src/chain_kernel.rs`）**
   - **平滑指数发行 + 销毁回收 + 五池分配**：移除 PoW 能耗损耗，采用主网参考创世 `100M QTN` 与 30 天步进平滑指数衰减（`1.50 → 0.25 QTN/块` 永续尾部，`T_½ ≈ 2.5 年`，不设固定硬顶，由“销毁 vs 低尾部”动态约束），叠加 **`α = 25%` × 30 天 EMA 销毁回收**（75% 永久净销毁）。排放按实际经过的 **2 秒墙钟槽位**计发，并按 **35% L1 验证者（`VALIDATOR_POOL`）/ 40% L2 门限-HSM 签名池（`SIGNER_POOL`）/ 15% MTC-CT 归档 / 7% `TREASURY_POOL`（10% 硬顶）/ 3% `INSURANCE_POOL`（5% 总量上限，超额自动永久销毁）** 分配；验证者池与签名池按质押量比例计入可领取奖励（`ClaimStakingRewards`）；违规罚没 **50% 销毁 / 50% 注入保险池**；L1/委托解押冷却期 **14 天**、L2 签名者 **28 天**（拒绝 veToken 贿选）。
   - **双层零预言机纯 BME 单跳 `Gas`**：取消质押免费额度，采用安全导向计费（轻量 `1` / MTC 7 天 `2` / MTC 90 天 `5` / **吊销 `0`（签发预付）** / `PQ-vetKD` `50` / X.509 7 天 `80` / X.509 90 天 `120`），每账户对称维护 **`minted_gas`**（1 跳可转）与 **`received_gas`**（0 跳、优先消耗）。`GasRateState` 结合 **BFT 验证者质押加权中位数保留底价 `r_reserve`**（每 24h 限幅 `±12.5%`，通过 Passkey 签名交易 `SetReserveGasRateVote` 调整，无需 SSH 或重启）与 **1h Stock-Flow 存量-流量双压控制器**（`10,000 Gas/h` 目标、`2×` 铸造上限、`>24×` 存量涨压防囤积）。
   - **法币 / USDC 与链上彻底解耦**：链上不感知法币且无特权赞助代付方（Sponsor）角色——用户既可在交易所用 USDC 买入 `QTN` 自铸 `Gas`，也可在链下向任意无许可 Sponsor 购买（退单交由链下结算 + 可选单跳 `TransferGas` 退回）。

## Workspace 目录结构

```text
qtn/
├── Cargo.toml                          # Cargo virtual workspace 与共享版本/依赖配置
├── Cargo.lock                          # 统一 Rust 依赖锁文件
├── crates/
│   ├── qtn-core/                       # 核心公链、后量子密码学、ACME v2 网关与节点二进制（`qtn-core`）
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── account_id.rs           # 统一 16B Base64URL AccountId、派生与并行靓号挖矿
│   │       ├── ring.rs                 # FIPS 204 R_q NTT、6x6 满秩校验、无分支 mod_q 与 OS CSPRNG
│   │       ├── shamir.rs               # Z_q Shamir 秘密分享、绑定签名集的零和 PRF 掩码与 drop 清零
│   │       ├── dkg.rs                  # 理想模型 DKG 仿真（f+1 模 9 均匀 dealer、6x6 盲化）与分片刷新
│   │       ├── stash.rs                # 精确均匀 MPC 预签名池（仅导出 w_1，立即擦除原始 w）
│   │       ├── signer.rs               # 带拒绝采样的门限 ML-DSA-65 签名与一次性单槽掩码追责
│   │       ├── smt_ct.rs               # 256 层 SHA3-256 SMT-CT 树、自校验快照、过期与吊销日期
│   │       ├── mtc_cqrp.rs             # 滚动 CQRP MTC 树头与握手包（cbor2 CBOR）、独立镜像共签
│   │       ├── x509.rs                 # RFC 9881 DER/PEM、严格 EKU 隔离、AIA/CDP、URI SAN
│   │       ├── csr.rs                  # 严格最短 DER 解析器、CSR 持有证明与 CA 验签提取
│   │       ├── fast_plane.rs           # 43-of-64 52-bit NTT 格 BFT 终局（N=2560，>=128b 量子安全）
│   │       ├── pq_vetkd.rs             # 9-of-13 ZK 绑定门限 MLWE-KEM（N=2560，噪声淹没界 2^45）
│   │       ├── p2p_node.rs             # 13 节点 CBOR + COSE_Sign1 守护进程、WAL、SSRF 防护与 DNS-01
│   │       ├── time_util.rs            # 零依赖精确 UTC 时钟（UTCTime / RFC 3339 / ARI）
│   │       ├── stable_codec.rs         # 紧凑整数键 CBOR Repr 与 52-bit 紧凑位打包 VetKD 份额
│   │       ├── storage.rs              # 原子规范 CBOR 磁盘持久化（state.cbor + 0600 devnet_keys.cbor）
│   │       ├── acme_server.rs          # 统一 ACME v2（ML-DSA-65/ES256/EAB/DNS-01/CAA）+ RPC + /metrics
│   │       ├── pki_chain.rs            # 创世 11-of-16 根与 9-of-13 签发 CA（全 SAN 签名 dACME）
│   │       ├── chain_kernel.rs         # E-RoT PoS-BFT 内核：Passkey、Gas、质押/委托、pq_lock、区块重放
│   │       ├── block.rs                # 区块结构、V7 状态根与轻客户端区块校验
│   │       ├── system_ops.rs           # 写入区块的网关系统操作日志
│   │       ├── clock.rs                # 2 秒墙钟槽位高度与按槽排放
│   │       ├── rewards.rs              # 质押奖励账本（验证者池 / L2 签名池）
│   │       ├── merkle.rs               # V7 账户 Merkle 树与包含证明
│   │       ├── light_client.rs         # 账户证明校验（叶子 -> 根 -> 终局签名）
│   │       ├── identity.rs             # 链上身份注册表规则（DNS / 账户 / 不透明 URI）
│   │       ├── lib.rs                  # 核心模块导出与单元测试（工作区共 48 项）
│   │       └── main.rs                 # v0.5.0 主权公链仿真、产物导出与可配置节点守护进程
│   └── qtn-cli/                        # 独立命令行 crate（`qtn-cli` 二进制）
│       ├── Cargo.toml
│       └── src/main.rs                 # 零依赖 CLI（keygen / vanity / tx / iccsa / vetkd / verify）
├── brand/                              # 暗曜格晶 x Quorum Q 品牌资产库（SVG/PNG/ICO、OG 卡片、tokens.json）
├── sdks/                               # 多语言 SDK 目录（rust / ts / python / go / swift / kotlin）
├── apps/
│   └── web/                            # 零依赖双语静态官网 Landing Page（quantumtrust.network）
├── scripts/
│   ├── verify_openssl.py               # 基于 OpenSSL 4.1+ 的独立 X.509v3 链、EKU、AIA/CDP 与 CRL 验证器
│   └── e2e_acme_client.py              # 16 阶段 ACME v2 + 持久化 + CLI 端到端实机测试
└── docs/
    ├── ACCOUNT_ID_DESIGN.zh-CN.md      # 统一 16B AccountId 规范（v0.5.0，中文）
    ├── ACCOUNT_ID_DESIGN.md            # 统一 16B AccountId 规范（v0.5.0，EN）
    ├── USER_GUIDE.zh-CN.md             # 完整用户与开发者技术文档（v0.5.0，中文）
    ├── USER_GUIDE.md                   # 完整用户与开发者技术文档（v0.5.0，EN）
    ├── API_REFERENCE.md                # 39 路由 HTTP API 与 CBOR/COSE CDDL 规范（v0.5.0）
    ├── QUANTUMTRUST_BLUEPRINT.zh-CN.md # 中文协议、密码学与经济规范（v0.5.0）
    └── QUANTUMTRUST_BLUEPRINT.md       # 英文协议、密码学与经济规范（v0.5.0）
```

## 快速编译与全链路验证

```bash
# 1. 运行全部 48 项密码学、经济模型、重放、模糊、DNS-01 与持久化测试
cargo test --release --workspace --all-targets

# 2. 编译 Workspace 两个二进制：节点 qtn-core 与用户命令行工具 qtn-cli
cargo build --release --workspace --bins

# 3. 运行 PoS-BFT 仿真并导出 certs_out/ 产物
./target/release/qtn-core

# 4. 以安全默认配置启动持久化节点（公网 DNS HTTP-01、CAA 校验、无水龙头）……
./target/release/qtn-core --serve --data-dir ./my-qtn-devnet --dns-resolver 1.1.1.1:53
#    ……或仅限本机开发的节点（回环 HTTP-01、水龙头、欢迎赠送、公开的 devnet EAB 密钥）
./target/release/qtn-core --serve --dev --data-dir ./my-qtn-devnet

# 5. 运行独立 OpenSSL 4.1+ 与 16 阶段端到端（E2E）+ qtn-cli 验证套件
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
python3 -B scripts/e2e_acme_client.py
```

## `v0.5.0` 核心能力（统一 AccountId、紧凑 CBOR 与 E-RoT 单跳 `Gas`）

- **网关与公链账本统一集成**：`AcmeGatewayState` 直接持有 `QuantumTrustChain`，所有 ACME 签发/吊销、`PQ-ICCSA` 生命周期与 `PQ-vetKD` 派生均真实结算纯 BME 签名能力锚定 **`Gas`** 或 **Web2 EAB（`HS256`）Sponsor 按需 `QTN → Gas` 销毁**（100% 永久销毁），并产出 `43-of-64` 后量子终局区块。网关不再直接写账本：水龙头、开户、证书记录、身份绑定与密钥轮换都以带类型的**系统操作**写入区块，`replay_block` 可从父状态逐块重放验证。
- **动态 UTC 时钟、自动补池与滚动 MTC**：移除全部硬编码时间戳（[time_util.rs](crates/qtn-core/src/time_util.rs)），实现**动态 RFC 9773 ARI**（证书吊销后立即切换为即时续期窗口）、预签名池自动补充（不再在第 15 张证书耗尽）以及每次发证/吊销自动滚动签发 `SignedMtcTreeHead`（支持 `?format=cbor`）。
- **标准 ACME 互操作与多 Profile**：支持 **`ES256`（NIST P-256）** 与 `ML-DSA-65` 双算法 ACME 账户、`POST /acme/key-change`（`ES256 → ML-DSA-65` + 可选 `pqLock`）、`POST /acme/acct/{id}` 与 `/orders`、纯 Rust RFC 1035 **`dns-01` UDP TXT 查询**（支持 `*.example.com` 泛域名）、`--public-http01` 真实 DNS 解析与私网 IP SSRF 屏蔽、4 种证书 Profile（`tls-server` / `shortlived` / `tls-client` / `mtls` + SPIFFE URI SAN），RFC 8659 **CAA** 校验（finalize 时要求 8 小时内的结果）、面向 URI SAN / `PQ-ICCSA` 的链上**身份注册表**（DNS 身份必须证明域名控制权），以及 RFC 5280 **AIA**（`/pki/ica.pem`）与 **CDP** 扩展（叶子证书指向 `/pki/crl.pem`，ICA 指向根 CA 签发的 `/pki/root-crl.pem`）。
- **原子 CBOR 持久化与完整账户/质押交易**：支持 `--data-dir` 原子整数键规范 CBOR 快照（`state.cbor`、`schema_version = 7`、`0600` 权限 `devnet_keys.cbor`、持久化创世证书）并接通每副本 `fsync` 磁盘 `wal/replica-*.wal` 防重放墓碑日志（tombstone）；链内核支持 `BurnQtnForGas`、`TransferGas`、`SetReserveGasRateVote`、`BondStake`、`DelegateStake`、`UndelegateStake`、`RevokePasskey`（带防锁死保护）、`SetGuardianRecovery`、`RegisterAccount`（强制 `COSE_Sign1` PoP）与 `ClaimStakingRewards`。**V7 状态根**承诺账户 Merkle 树、辅助根（委托、投票、证书归属、身份注册表、Gas/EMA/奖励状态）、系统操作日志、出块时间与出块熵；`GET /chain/account/{id}/proof` 配合 `qtn-cli verify account-proof` 为轻客户端提供可验证余额。
- **Chain RPC、监控指标与 `qtn-cli`**：开放共 39 个 HTTP 端点（`/acme/*`、`/pki/*`、支持 CBOR/JSON 交易、`/chain/reserve-votes` 运维端点与账户证明的 `/chain/*` 及 Prometheus `/metrics`），提供零外部运行时依赖的 **`qtn-cli`** 与统一的用户技术文档套件。

## 文档导航

- **用户与开发者技术文档（`v0.5.0`）**：[简体中文 (`docs/USER_GUIDE.zh-CN.md`)](docs/USER_GUIDE.zh-CN.md) · [English (`docs/USER_GUIDE.md`)](docs/USER_GUIDE.md)
- **HTTP / CBOR / COSE API 参考**：[`docs/API_REFERENCE.md`](docs/API_REFERENCE.md)（39 个端点 + RFC 8610 CDDL）
- **协议、密码学与经济蓝图**：[简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md) · [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md)
