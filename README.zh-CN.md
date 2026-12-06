# QuantumTrust Network (`qtn-core` v0.3.0)

**[English](README.md) | [简体中文](README.zh-CN.md)**

> **研究型原型声明（`v0.3.0`）**：`qtn-core` 当前处于**早期单机研究原型（Research PoC）阶段**，用于验证密码学流程、经济模型守恒性与 WebPKI/ACME 互操作性，**严禁直接用于生产环境或托管真实资产**。多主机 BFT 共识网络（如 Malachite / CometBFT）、交互式分布式 MPC DKG/截断协议、磁盘持久化、传输层加密（mTLS / `X25519MLKEM768`）、真实多 ASN DNS/CAA 核验及 FIPS 140-3 Level 3 HSM 集成均在主网路线图中（详见[架构蓝图 §5](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md)）。

**可自我造血的主权后量子 PKI 与机密密钥派生公链**

- **官方网站与 DNS `CAA` 标识**：`https://quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn-core`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **共识与经济模型**：服务质押型 **PoS-BFT**（移除 PoW 电力失血）+ **`QTN`** + **抗女巫按质押比例加权 `Quota` 能量池**
- **线缆与认证标准**：**NIST FIPS 204**（`ML-DSA-65`）、**RFC 9881**（X.509 ML-DSA）、**RFC 9964**（`COSE -49` / `AKP`）、**RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`，基于 `cose2`）、**RFC 8949**（规范 CBOR，基于 `cbor2`）、**RFC 8555**（ACME v2）、**RFC 9773**（ARI 接口）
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
3. **可自我造血的 PoS-BFT 双轨经济模型（`src/chain_kernel.rs`）**
   - **移除 PoW 失血项**：砍掉 v0.2.1 中将 40% 奖励流向电费的 PoW 挖矿；基础发行（8 QTN 减半至 1 QTN 尾部保底）叠加 50% 突发手续费按 **40% L1 PoS 验证与多视角 dACME 节点 / 45% L2 门限-HSM 签名池 / 15% MTC-CT 归档与镜像共签池** 分配，并内置 **slashing 罚没机制**（50% 销毁 / 50% 进入 PKI 误签保险池）。
   - **抗女巫按质押比例加权 `Quota` 能量池**：每 24 小时周期（`43,200` 个 2 秒块）按质押量线性发放 **`2` 点能量 / `QTN`**——把 `100 QTN` 拆成 10 个账户总额度仍为 `200` 点（严格 `1×` 抗女巫）。按资源成本加权扣点（`1 / 5 / 10 / 50 / 100 pt`），解押强制 **14 天冷静期**，重型 MPC 调用强制缴纳 **100% 永久销毁的底价燃烧费**（`vetKD` `0.05 QTN`、X.509 `0.10 QTN`）。
   - **Web2 法币/USDC 代付回购销毁**：支持 `certbot`/`caddy` 零持币无感体验，由 Sponsor 后台买入并永久销毁 `QTN` 完成结算。

## 仓库目录结构

```text
qtn-core/
├── src/
│   ├── ring.rs          # FIPS 204 R_q NTT、6x6 满秩校验、无分支 mod_q 与 OS CSPRNG
│   ├── shamir.rs        # Z_q Shamir 秘密分享、绑定签名集的零和 PRF 掩码与 drop 清零
│   ├── dkg.rs           # 理想功能 DKG（f+1 模 9 均匀 dealer、6x6 满秩盲化）与分片刷新
│   ├── stash.rs         # 精确均匀 MPC 预签名池（仅导出 w_1，立即擦除原始 w）
│   ├── signer.rs        # 拒绝采样门控门限 ML-DSA-65 签名与一次性单槽掩码追责
│   ├── smt_ct.rs        # 256 层 SHA3-256 SMT-CT 树（提交过期高度与独立吊销时间）
│   ├── mtc_cqrp.rs      # CQRP MTC 树头（cbor2 CBOR）、独立镜像共签与严格验证器
│   ├── x509.rs          # RFC 9881 DER/PEM 编码器、纯 serverAuth EKU 与 126-bit 随机序列号
│   ├── csr.rs           # 严格最短 DER 解析器、CSR 持有证明与 CA 验签证书提取器
│   ├── fast_plane.rs    # 43-of-64 52-bit NTT 格 BFT 终局（N=2560，>=128b 量子安全）
│   ├── pq_vetkd.rs      # 9-of-13 ZK 绑定门限 MLWE-KEM（N=2560，2^45 淹没噪声）
│   ├── p2p_node.rs      # 13 节点 CBOR + COSE_Sign1 鉴权 TCP 守护进程与持久化 WAL 墓碑
│   ├── acme_server.rs   # 加固版 RFC 8555 ACME v2 + ARI 接口 + JWS 鉴权 MTC/vetKD 网关
│   ├── pki_chain.rs     # 创世 11-of-16 根与 9-of-13 签发 CA（全 SAN 签名 dACME 校验）
│   ├── chain_kernel.rs  # PoS-BFT 内核：COSE_Sign1 Passkey、pq_lock、比例加权 Quota/QTN
│   ├── lib.rs           # 核心模块导出与密码学/安全回归单元测试套件
│   └── main.rs          # v0.3.0 主权公链仿真、产物导出与集群启动入口
├── docs/
│   ├── QUANTUMTRUST_BLUEPRINT.md                 # 英文协议、密码学与经济规范（v0.3.0）
│   ├── QUANTUMTRUST_BLUEPRINT.zh-CN.md           # 中文协议、密码学与经济规范（v0.3.0）
│   ├── quantumtrust-network-blueprint.en.html    # 历史静态 HTML 快照（v0.3.0 之前）
│   └── quantumtrust-network-blueprint.zh-CN.html # 历史静态 HTML 快照（v0.3.0 之前）
├── verify_openssl.py    # 基于 OpenSSL 4.1+ 的独立 X.509v3 链、EKU、序列号与 CRL 验证器
└── e2e_acme_client.py   # 实时联网 ACME v2 + 13 节点 CBOR/COSE P2P + 安全回归端到端测试
```

## 快速编译与全链路验证

```bash
# 1. 运行全部密码学、经济模型与安全回归单元测试
cargo test --release

# 2. 编译并运行 v0.3.0 PoS-BFT 仿真及 WebPKI / MTC 产物导出
cargo build --release
./target/release/qtn-core

# 3. 运行独立 OpenSSL 4.1+ 验证与 13 节点联网 ACME v2 + 安全回归端到端测试
pip install "cryptography>=50.0"
python3 verify_openssl.py
python3 e2e_acme_client.py
```

## `v0.3.0` 主要安全与架构更新

- **密码学加固**：为 `PQ-vetKD` 加入强制副本端 Fiat-Shamir 短向量 ZK 证明（`TAU=60`），阻断 2-查询跨合约解密与 15-查询选择 `u` 主私钥提取；修复门限 `ML-DSA-65` 原始 `w` 暴露、`6 × 5` Pedersen 承诺左核泄露（改为可逆 `6 × 6`）、dealer 数 `< f + 1`、非均匀 `BoundedDealerSum` 与长期 PRF 种子泄露；将 `fast_plane` 从 ~41 bit 经典（`N=1024`）升级至 **~144–146 bit 经典 / ~130–133 bit 量子**（52-bit NTT，`N=2560`）；全库移除硬编码 RNG 种子，改用 OS CSPRNG。
- **引入 `cbor2` 与 `cose2`**：全面采用 RFC 8949 二进制 CBOR 与 RFC 9052 / **RFC 9964**（修正原 `RFC 9864` 笔误）`COSE_Sign1` / `COSE_Key`；用真实 `p256` ECDSA 替换原 SHA-256 `ES256` 占位；补全交易 `signing_digest()` 对全部载荷字段与长度前缀的覆盖；`pq_lock = true` 后禁止经典 `COSE -7` 执行**一切**交易。
- **WebPKI / ACME / P2P 加固**：P2P RPC 强制 `COSE_Sign1` 鉴权、防重放与防预签名覆盖；`/pki/vetkd/derive` 与 `/pki/iccsa/register` 强制 JWS 鉴权；`/acme/revoke-cert` 强制校验 CA 签名与账户归属；`CtCertRecord` 提交 `expires_at_height` 并校验未过期；分离纯 `serverAuth` EKU；采用 126-bit 随机序列号、90 天叶证有效期、全 SAN 签名 dACME、保留 CRL 历史吊销日期，并补齐 HTTP 请求体/头/超时/并发上限。
- **经济模型重构**：移除 PoW 40% 失血项，转为服务质押型 PoS-BFT（`40/45/15` 分配 + slashing 误签保险池）；将可拆号白嫖的固定 `1 Quota / 块` 改为严格线性按质押比例加权 `Quota` 能量 + 14 天解押冷静期 + 重型操作底价硬销毁。

## 中英双语协议规范

- **Markdown 协议规范（`v0.3.0`）**：[简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md) · [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md)
