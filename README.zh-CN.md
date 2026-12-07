# QuantumTrust Network (`qtn-core` v0.5.0)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [用户与开发者指南](docs/USER_GUIDE.zh-CN.md) · [API 参考](docs/API_REFERENCE.md) · [协议蓝图](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)

> **本地测试网原型声明（`v0.5.0`）**：`qtn-core` 当前提供完整的**单机持久化本地测试网（Devnet）**最小可用闭环，支持统一 ACME v2（`ML-DSA-65` + `ES256`、`HTTP-01` + `DNS-01` 泛域名、`EAB` 赞助代付）、Track B `mTLS` / `PQ-ICCSA` / `PQ-vetKD`、`COSE_Sign1` Passkey 交易、CBOR/WAL 磁盘持久化与 `qtn-cli` 命令行工具。**严禁直接用于生产环境或托管真实资产。** 多主机 BFT 共识网络（Malachite / CometBFT）、交互式分布式 MPC DKG/截断协议、P2P 传输层加密（mTLS / `X25519MLKEM768`）、多 ASN `CAA` 核验及 FIPS 140-3 Level 3 HSM 集成均在主网路线图中（详见[架构蓝图 §5](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)）。

**可自我造血的主权后量子 PKI 与机密密钥派生公链**

- **官方网站与 DNS `CAA` 标识**：`https://quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn-core`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **共识与经济模型**：服务质押型 **PoS-BFT**（移除 PoW 电力失血）+ **`QTN`** + **纯 BME 签名能力锚定 `Gas`**
- **线缆与认证标准**：**NIST FIPS 204**（`ML-DSA-65`）、**RFC 9881**（X.509 ML-DSA）、**RFC 9964**（`COSE -49` / `AKP`）、**RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`，基于 `cose2`）、**RFC 8949**（规范 CBOR，基于 `cbor2`）、**RFC 8555**（ACME v2 + `ES256` + `EAB` + `keyChange` + `dns-01`）、**RFC 9773**（动态 ARI）
- **开源协议**：Apache-2.0

## 项目概述

`qtn-core` 是 **QuantumTrust Network** 的 Rust 参考原型——一条定位为**去中心化、可自我造血的后量子 PKI 主权公链（Sovereign App-Chain）**。与传统中心化 CA 或纯补贴型 PKI 工具不同，本项目通过三层结构打通真实外部现金流与去中心化安全闭环：

1. **双根并行架构（先造血，再冲刺浏览器根库）**
   - **Track B — 原生主权根（优先上线造血）**：面向 AI Agent 身份凭证（`PQ-ICCSA`）、多云零信任 mTLS、端到端加密通信（`dMsg`）、IoT 与 Web3 节点，通过轻量级离线证明直接服务并创收，无需等待 2–5 年 CCADB 审批。
   - **Track A — 公共 WebPKI 合规根（冲刺 Chrome 2027 CQRP / CCADB）**：对齐 **IETF PLANTS** 默克尔树证书（MTC）、独立第三方透明日志镜像共同签名（cosignatures）、ACME + ARI 短命证自动化；在门限 `ML-DSA` 的 HSM 固件与 NIST 标准成熟前，支持以现成 **FIPS 140-3 Level 3 HSM** 执行 `t-of-n` 独立标准 `ML-DSA-65` 共同签名。
2. **加固后的后量子密码学栈（`v0.3.0`）**
   - **门限 `ML-DSA-65`（`src/dkg.rs`、`src/stash.rs`、`src/signer.rs`）**：采用 `f + 1` 独立 dealer 模 9 均匀求和（`9-of-13` 用 5 个、`11-of-16` 用 6 个，恢复精确 FIPS 204 `U[-4, 4]` 分布，~182 bit 经典 / ~165 bit 量子 MLWE）；将 Pedersen 盲化矩阵扩展为可证明可逆的 **`6 × 6` 满秩矩阵**（消除左核泄露，`ker(B^T) = {0}`）；预处理严格仅输出 `w_1 = HighBits(A*y)` 并立即擦除原始 `w`；被拒槽位立即 `zeroize`；争议定位仅公开一次性单槽掩码（绝不泄露长期 PRF 种子）。
   - **快速 BFT 终局平面（`src/fast_plane.rs`）**：基于 52-bit NTT 友好素数 `Q_C = 2^52 - 4095`、`K_C = L_C = 10`（`N = 2,560`）、`FLOOD_BOUND = 2^40`、`f + 1 = 22` dealers，达到 **~146.6 bit 经典 / ~133.0 bit 量子 MLWE** 与 **~144.0 bit 经典 / ~130.6 bit 量子 MSIS**，并加入 FROST 式 Round-1 承诺集绑定与 `(height, view_round, signer_set)` 掩码域隔离。
   - **副本端 ZK 校验的 `PQ-vetKD`（`src/pq_vetkd.rs`）**：`9-of-13` 门限 MLWE-KEM（同属 52-bit NTT 环 `N = 2,560`，`SMUDGE_BOUND = 2^45`，`ID_TAG_WEIGHT = 60` → `257-bit` 身份空间 / `128.5-bit` 生日抗碰撞）。每个副本在释放任何部分解密份额**之前**强制验证 Fiat-Shamir 短向量 MLWE 良构性证明，彻底阻断选择 `u` 提取主私钥与跨合约线性组合攻击。
   - **标准 CBOR / COSE 封装（`cbor2` + `cose2`）**：P2P TCP 节点采用紧凑 RFC 8949 二进制 CBOR 帧与 `COSE_Sign1`（`alg = -49`）协调者签名鉴权（`src/p2p_node.rs`）；MTC 树头支持规范 CBOR 编码（`src/mtc_cqrp.rs`）；链上 Passkey 交易与密钥全面使用标准 **`COSE_Sign1` / `COSE_Key`**，同时支持真实 **NIST P-256 ECDSA（`COSE -7`）** 与 **`ML-DSA-65`（`COSE -49`，RFC 9964）**（`src/chain_kernel.rs`）。
3. **E-RoT（均衡信任根）PoS-BFT 经济模型（`src/chain_kernel.rs`）**
   - **平滑指数发行 + 销毁回收 + 五池分配**：砍掉 PoW 电力失血，采用主网参考创世 `100M QTN` 与 30 天步进平滑指数衰减（`1.50 → 0.25 QTN/块` 永续尾部，`T_½ ≈ 2.5 年`，无硬顶，由“销毁 vs 低尾部”动态约束），叠加 **`α = 25%` × 30 天 EMA 销毁回收**（75% 永久净销毁）。奖励按 **35% L1 验证者 / 40% L2 门限-HSM 签名池 / 15% MTC-CT 归档 / 7% `TREASURY_POOL`（10% 硬顶）/ 3% `INSURANCE_POOL`（5% 总量上限，超额自动永久销毁）** 分配；违规罚没 **50% 销毁 / 50% 入保险池**；L1/委托解押 **14 天**、L2 签名者 **28 天**（拒绝 veToken 贿选）。
   - **双层零预言机纯 BME 单跳 `Gas`**：取消质押免费额度，安全对齐计费（轻量 `1` / MTC 7d `2` / MTC 90d `5` / **吊销 `0`（预付）** / `PQ-vetKD` `50` / X.509 7d `80` / X.509 90d `120`），每账户对称维护 **`minted_gas`**（1 跳可转）与 **`received_gas`**（0 跳、优先消耗）。`GasRateState` 结合 **BFT 验证者质押加权中位数保留底价 `r_reserve`**（每 24h `±12.5%`，支持 Passkey 交易 `SetReserveGasRateVote` 与手机运维端免 SSH 调价）与 **1h Stock-Flow 存量-流量双压控制器**（`10,000 Gas/h` 目标、`2×` 铸造上限、`>24×` 存量涨压防囤积）。
   - **法币 / USDC 与链上彻底解耦**：链上不感知法币且无特权 Sponsor 角色——用户既可在交易所用 USDC 买 `QTN` 自铸 `Gas`，也可在链下向任意无许可 Sponsor 购买（退单交由链下结算 + 可选单跳 `TransferGas` 退回）。

## 仓库目录结构

```text
qtn-core/
├── src/
│   ├── ring.rs          # FIPS 204 R_q NTT、6x6 满秩校验、无分支 mod_q 与 OS CSPRNG
│   ├── shamir.rs        # Z_q Shamir 秘密分享、绑定签名集的零和 PRF 掩码与 drop 清零
│   ├── dkg.rs           # 理想功能 DKG（f+1 模 9 均匀 dealer、6x6 满秩盲化）与分片刷新
│   ├── stash.rs         # 精确均匀 MPC 预签名池（仅导出 w_1，立即擦除原始 w）
│   ├── signer.rs        # 拒绝采样门控门限 ML-DSA-65 签名与一次性单槽掩码追责
│   ├── smt_ct.rs        # 256 层 SHA3-256 SMT-CT 树、自校验快照、过期高度与历史吊销时间
│   ├── mtc_cqrp.rs      # 滚动 CQRP MTC 树头与握手包（cbor2 CBOR）、独立镜像共签与验证器
│   ├── x509.rs          # RFC 9881 DER/PEM、serverAuth/clientAuth/mTLS/SMIME、AIA/CDP、URI SAN
│   ├── csr.rs           # 严格最短 DER 解析器、DNS/邮箱/URI SAN、CSR 持有证明与 CA 验签提取
│   ├── fast_plane.rs    # 43-of-64 52-bit NTT 格 BFT 终局（N=2560，>=128b 量子安全）
│   ├── pq_vetkd.rs      # 9-of-13 ZK 绑定门限 MLWE-KEM（N=2560，2^45 淹没噪声）
│   ├── p2p_node.rs      # 13 节点 CBOR + COSE_Sign1 守护进程、WAL 墓碑、SSRF 防护与 RFC 1035 DNS-01
│   ├── time_util.rs     # 零依赖精确 UTC 时钟（UTCTime / GeneralizedTime / RFC 3339 / ARI）
│   ├── storage.rs       # 原子规范 CBOR 磁盘持久化（state.cbor + 0600 devnet_keys.cbor）
│   ├── acme_server.rs   # 统一 ACME v2（ML-DSA-65/ES256/EAB/keyChange/DNS-01）+ Chain RPC + /metrics
│   ├── pki_chain.rs     # 创世 11-of-16 根与 9-of-13 签发 CA（全 SAN 签名 dACME 校验）
│   ├── chain_kernel.rs  # PoS-BFT 内核：COSE_Sign1 Passkey、质押/委托、pq_lock 与自动补池
│   ├── bin/qtn-cli.rs   # 零依赖用户与开发者 CLI（keygen / tx / iccsa / mtc / vetkd / verify）
│   ├── lib.rs           # 核心模块导出与 27 项密码学/安全/持久化单元测试
│   └── main.rs          # v0.5.0 主权公链仿真、产物导出与可配置节点守护进程
├── docs/
│   ├── USER_GUIDE.zh-CN.md             # 完整用户与开发者技术文档（v0.5.0，中文）
│   ├── USER_GUIDE.md                   # 完整用户与开发者技术文档（v0.5.0，EN）
│   ├── API_REFERENCE.md                # 37 路由 HTTP API 与 CBOR/COSE CDDL 规范（v0.5.0）
│   ├── QUANTUMTRUST_BLUEPRINT.zh-CN.md # 中文协议、密码学与经济规范（v0.5.0）
│   └── QUANTUMTRUST_BLUEPRINT.md       # 英文协议、密码学与经济规范（v0.5.0）
├── verify_openssl.py    # 基于 OpenSSL 4.1+ 的独立 X.509v3 链、EKU、AIA/CDP、序列号与 CRL 验证器
└── e2e_acme_client.py   # 16 阶段实时 ACME v2（PQ+ES256+EAB+DNS-01+mTLS）+ 持久化 + CLI 端到端测试
```

## 快速编译与全链路验证

```bash
# 1. 运行全部 27 项密码学、经济模型、DNS-01 与持久化单元测试
cargo test --release

# 2. 编译节点 qtn-core 与用户命令行工具 qtn-cli
cargo build --release --bins

# 3. 运行 PoS-BFT 仿真并导出 certs_out/ 产物
./target/release/qtn-core

# 4. 或启动持久化本地测试网节点（详见 docs/USER_GUIDE.zh-CN.md）
./target/release/qtn-core --serve --data-dir ./my-qtn-devnet --dns-resolver 1.1.1.1:53

# 5. 运行独立 OpenSSL 4.1+ 与 16 阶段联网 E2E + qtn-cli 测试套件
pip install "cryptography>=50.0"
python3 verify_openssl.py
python3 e2e_acme_client.py
```

## `v0.5.0` 核心能力（统一 AccountId、紧凑 CBOR 与纯 BME 单跳 `Gas`）

- **网关与公链账本彻底打通**：`AcmeGatewayState` 直接持有 `QuantumTrustChain`，所有 ACME 签发/吊销、`PQ-ICCSA` 生命周期与 `PQ-vetKD` 派生均真实结算纯 BME 签名能力锚定 **`Gas`** 或 **Web2 EAB（`HS256`）Sponsor 按需 `QTN → Gas` 销毁**（100% 永久销毁），并产出 `43-of-64` 后量子终局区块。
- **动态 UTC 时钟、自动补池与滚动 MTC**：移除全部硬编码时间戳（[src/time_util.rs](src/time_util.rs)），实现**动态 RFC 9773 ARI**（证书吊销后立即切换为即时续期窗口）、预签名池自动补充（不再在第 15 张证书耗尽）以及每次发证/吊销自动滚动签发 `SignedMtcTreeHead`（支持 `?format=cbor`）。
- **标准 ACME 互操作与多 Profile**：支持 **`ES256`（NIST P-256）** 与 `ML-DSA-65` 双算法 ACME 账户、`POST /acme/key-change`（`ES256 → ML-DSA-65` + 可选 `pqLock`）、`POST /acme/acct/{id}` 与 `/orders`、纯 Rust RFC 1035 **`dns-01` UDP TXT 查询**（支持 `*.example.com` 泛域名）、`--public-http01` 真实 DNS 解析与私网 IP SSRF 屏蔽、4 种证书 Profile（`tls-server` / `shortlived` / `tls-client` / `mtls` + SPIFFE URI SAN），以及 RFC 5280 **AIA**（`/pki/ica.pem`）与 **CDP**（`/pki/crl.pem`）扩展。
- **原子 CBOR 持久化与完整账户/质押交易**：支持 `--data-dir` 原子整数键规范 CBOR 快照（`state.cbor`、`schema_version = 6`、`0600` 权限 `devnet_keys.cbor`）并真正接通每副本 `fsync` 磁盘 `wal/replica-*.wal` 墓碑；链内核支持 `BurnQtnForGas`、`TransferGas`、`SetReserveGasRateVote`、`BondStake`、`DelegateStake`、`UndelegateStake`、`RevokePasskey`（带防锁死保护）、`SetGuardianRecovery` 与 `RegisterAccount`（强制 `COSE_Sign1` PoP）。
- **Chain RPC、监控指标与 `qtn-cli`**：开放共 37 个 HTTP 端点（`/acme/*`、`/pki/*`、支持 CBOR/JSON 交易与 `/chain/reserve-votes` 运维端点的 `/chain/*` 及 Prometheus `/metrics`），提供零依赖 **`qtn-cli`** 与统一的用户技术文档套件（已移除过时的 pre-v0.3.0 HTML 快照）。

## 文档导航

- **用户与开发者技术文档（`v0.5.0`）**：[简体中文 (`docs/USER_GUIDE.zh-CN.md`)](docs/USER_GUIDE.zh-CN.md) · [English (`docs/USER_GUIDE.md`)](docs/USER_GUIDE.md)
- **HTTP / CBOR / COSE API 参考**：[`docs/API_REFERENCE.md`](docs/API_REFERENCE.md)（37 个端点 + RFC 8610 CDDL）
- **协议、密码学与经济蓝图**：[简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md) · [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md)
