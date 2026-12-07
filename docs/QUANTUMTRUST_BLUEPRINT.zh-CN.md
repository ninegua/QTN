# QuantumTrust Network 协议、密码学与经济模型规范（`v0.4.0`）

**[English](QUANTUMTRUST_BLUEPRINT.md) | [简体中文](QUANTUMTRUST_BLUEPRINT.zh-CN.md)** · [用户与开发者指南](USER_GUIDE.zh-CN.md) · [API 参考](API_REFERENCE.md)

> **成熟度声明**：`qtn-core v0.4.0` 是**单机持久化本地测试网原型（Devnet Prototype）**，并非可上线主网的生产软件。本文明确区分 *（1）v0.4.0 已实现部分*、*（2）单机理想功能仿真边界* 与 *（3）主网上线前置条件*。

- **官方域名与 DNS `CAA` 标识**：`quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn-core`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **核心标准**：NIST **FIPS 204**（`ML-DSA-65`）、IETF **RFC 9881**（X.509 ML-DSA）、IETF **RFC 9964**（JOSE/COSE ML-DSA，`COSE -49`、`kty: AKP`）、IETF **RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`）、IETF **RFC 8949**（CBOR）、IETF **RFC 8555**（ACME v2）、IETF **RFC 9773**（ARI）
- **原生资产**：主权结算代币 **`QTN`** + **抗女巫按质押比例加权 `Quota` 能量池**

---

## 1. 定位与双根并行架构

QuantumTrust Network 定位为一条**去中心化、可自我造血的后量子 PKI 主权公链（Sovereign App-Chain）**，而非中心化 CA 或依赖捐赠的工具软件。鉴于公共浏览器根证书库（CCADB / Chrome / Mozilla）的准入审核通常耗时 2–5 年且对法人与硬件有刚性要求，协议在同一条 PoS-BFT 公链上拆分出**双轨并行根架构**：

| 维度 | Track A：公共 WebPKI 合规根（CQRP / CCADB） | Track B：原生主权根（优先上线造血） |
| :--- | :--- | :--- |
| **目标依赖方** | 公共浏览器（Chrome 164+ / CQRS、Mozilla、Safari） | AI Agent 网络（`PQ-ICCSA`）、多云零信任 mTLS、加密通信（`dMsg`）、IoT、Web3 RPC 与跨链桥 |
| **上市节奏** | 需完成年度 WebTrust / ETSI 与 CCADB 公审 | **立即可用**：通过轻客户端 SDK / Sidecar 离线验证 `43-of-64` BFT 终局与 MTC 证明 |
| **私钥托管方式** | 非营利基金会 `QuantumTrust Authority` + **现成 FIPS 140-3 Level 3 HSM 执行 `t-of-n` 独立标准 `ML-DSA-65` 共同签名**（不卡死于定制门限 HSM 固件认证） | 去中心化 `9-of-13` / `11-of-16` 门限 `ML-DSA-65` + 高额 `QTN` 质押罚没担保 |
| **证书格式** | IETF PLANTS **追加型稠密默克尔树证书**（7 天短命证 + ACME ARI + 独立第三方镜像共签）+ RFC 9881 X.509 回退 | 紧凑默克尔包含证明 + 纯 `serverAuth` / 纯 `emailProtection` 隔离的 RFC 9881 X.509v3 |

### 1.1 WebPKI 合规对齐（Chrome 2027 CQRP 与 CA/B BR）

针对 2026 年 12 月 Chrome 根证书计划宣布自 2027 年 3 月 15 日（Chrome 164+）起停止信任 ECDSA `P-256` CA 密钥，以及 CA/Browser Forum 证书最长有效期缩减路线（`200 天 → 2027 年 3 月 100 天 → 2029 年 3 月 47 天`），`qtn-core v0.3.0` 强制执行：
- **严格 EKU 隔离**：将 `CertProfile::EndEntityTlsServer`（纯 `id-kp-serverAuth`）与 `CertProfile::EndEntitySmime`（纯 `id-kp-emailProtection`）彻底分离，禁止混装叶证书 EKU。
- **不可伪造的 `<= 100 天` 有效期红线**：叶证书默认 **90 天**（`3,888,000` 个 2 秒块；CQRP 短命证常量为 7 天）。`expires_at_height` 已写入 `CtCertRecord::leaf_hash()`，验证端同时强制检查 `lifetime <= 100 天` 与 `tree_head.finalized_block_height <= expires_at_height`。
- **CA/B BR §7.1 序列号熵值**：采用 16 字节正整数 CSPRNG 随机序列号（**126 bit** 熵，远超 64 bit 下限）。
- **独立第三方镜像共签**：`SignedMtcTreeHead` 支持 `t-of-n` 独立标准 `ML-DSA-65` 见证者共同签名，对齐 Chrome CQRP 对独立透明日志镜像的硬性要求。
- **诚实的 SMT 证明体积估算**：在 `v0.3.0` 原型 256 层 SHA3-256 稀疏默克尔树中（固定头 `110 B` + 每个非空兄弟 `32 B`）：

| 活跃证书规模（`N`） | 期望非空兄弟节点数 | 原型 `CompressedSmtProof` 体积 |
| :---: | :---: | :---: |
| `2–3`（单元测试） | `1–2` | `142–174 B` |
| `1,000` | `~10` | `~429 B` |
| `1,000,000` | `~20` | **`~748 B`** |
| `10,000,000` | `~23` | **`~854 B`** |
| `100,000,000` | `~27` | **`~960 B`** |

*（主网 Track A 将从当前未压缩的稀疏默克尔树迁移至 **IETF PLANTS 追加型稠密默克尔树** 及持久化基数压缩存储。）*

---

## 2. 可自我造血的 PoS-BFT 经济模型（`QTN` + 比例加权 `Quota`）

### 2.1 自我造血底线方程

通胀发币是**冷启动补贴，不是造血**。公链长期自我造血必须满足：

$$\text{外部真实付费流入（法币 / USDC} \rightarrow \text{QTN 回购与销毁）} > \text{全网验证者 / HSM / 带宽 / 审计运维成本}$$

普通公共 DV TLS 证书已被 Let's Encrypt 商品化为零价格基础设施。QuantumTrust 的外部现金流由**三层高附加值需求 + 无感 Web2 支付入口**构成：

1. **高频机器身份与抗单点审查 PKI**：AI Agent 凭证（`PQ-ICCSA`）、多云零信任 mTLS、代码签名、S/MIME、IoT 与 Web3 基础设施。
2. **链上通用后量子机密原语（`sys::pq_vetkd`）**：无助记词 Passkey 金库恢复、时间锁/抗 MEV 加密内存池、暗标拍卖、机密 AI 权重与数据交易市场——这是中心化 CA/KMS **因单点可偷看密文而无法替代**的高毛利核心业务。
3. **CQRP 独立镜像与共同签名市场（Cosigning-as-a-Service）**：为外部 CA 提供去中心化后量子 MTC 透明日志见证与共签并按吞吐收费。
4. **Web2 法币/USDC 代付入口（Sponsor）**：面向 `certbot`/`caddy` 与企业运维做到**零持币无感**（支持信用卡/USDC 结算），后台由 Sponsor 自动买入并永久销毁 `QTN`（`record_fiat_sponsor_burn`）。

### 2.2 移除 PoW 电力失血 → 服务质押型 PoS-BFT

在 `v0.2.1` 中，PoW 挖矿将 **40%** 的区块奖励分给了既不托管 HSM、不做多视角 dACME 校验、也不归档 MTC 树的矿工，形成纯卖压失血口。`v0.3.0` 彻底移除 PoW，切换为 **服务质押型 PoS-BFT**：

- **发行减半与尾部保底**：创世 `R_base(0) = 8.0 QTN/块`，每 `31,536,000` 块（约 2 年）减半，直至 **`1.0 QTN/块`** 永续尾部保底。
- **双重永久销毁**：
  - 突发手续费（`F_burst`）的 **50%** 永久销毁（EIP-1559 激励相容，防自刷）；
  - 重型 MPC 系统调用的底价燃烧费（`F_floor`）**100%** 永久销毁；
  - 严格供应量守恒：`Supply(h) = Supply(h - 1) + R_base(h) - (0.5 * F_burst(h) + F_floor(h))`。
- **可分配池三池结算**（`R_base(h) + 0.5 * F_burst(h)`）：
  - **40% — L1 PoS 验证与多视角 dACME 节点池**（出块终局 + 全球多 ASN HTTP-01/DNS-01/CAA 校验）；
  - **45% — L2 门限 / HSM 签名池**（根/签发 CA 签名 + `PQ-vetKD` 份额派生）；
  - **15% — MTC-CT 归档与独立镜像共签池**（历史证明可用性与第三方共签）。
- **链上 Slashing 与误签保险池**：对双签、违规签发或恶意门限份额执行质押罚没，**50% 永久销毁、50% 注入 PKI 误签赔付保险池**。

### 2.3 抗女巫按质押比例加权 `Quota` 能量池

`v0.2.1`“锁 `10 QTN` 可退押金即每块固定送 1 次免费调用”的规则存在严重拆号白嫖漏洞（拆 100 个号每 2 秒可免费签 100 张 X.509 证书，将 `QTN` 销毁压为 0）。`v0.3.0` 改为**严格线性比例、按资源加权的能量池**：

$$E_{\max}(u) = \left\lfloor \frac{B_{\text{bond}}(u)}{1\text{ QTN}} \right\rfloor \times 2 \quad \text{点 / 24 小时周期（}43{,}200\text{ 块）}$$

- **严格 `1×` 抗女巫**：将 `100 QTN` 拆分为 `10 × 10 QTN` 账户，总能量为 `10 × 20 = 200` 点，与单账户 `200` 点完全相等。
- **14 天解押冷静期**（`604,800` 块）：发起解押后立即停止产生能量并锁定 14 天，使免费额度对应真实的长期锁仓机会成本。
- **资源加权计费矩阵**：

| 操作类型 | 能量消耗（`pt`） | 突发费（`QTN`，50% 销毁） | 强制底价燃烧（`QTN`，100% 销毁） |
| :--- | :---: | :---: | :---: |
| 轻量状态（转账、Passkey 轮换、解押） | `1` | `0.05` | `0.00` |
| MTC 证书入树（`RegisterMtcCert`） | `5` | `0.10` | `0.00` |
| 紧急吊销（`RevokeCert`） | `10` | `0.20` | `0.00` |
| `sys::pq_vetkd_derive`（金库/时间锁派生） | `50` | `0.50` | **`0.05`** |
| `9-of-13` 门限 X.509 签发（`RequestThresholdX509Cert`） | `100` | `1.00` | **`0.10`** |

*（主网阶段可进一步按 HSM 预签名全局吞吐上限动态按比例缩放：`E_global * B(u) / sum(B)`。）*

---

## 3. 密码学参数与安全强度估算（`v0.3.0`）

下表采用标准 core-SVP BKZ primal uSVP / SIS 口径（经典 `0.292b`，量子 `0.265b`）：

| 子系统 | 环与模数 | 维数 `N` | 密钥 / 噪声分布 | Dealer 数 | 经典 / 量子安全估算 | 实现状态与边界说明 |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **门限 `ML-DSA-65`**（`dkg`/`stash`/`signer`） | `q = 8,380,417`（23-bit NTT） | `K=6, L=5`（`1280`） | 精确 `U[-4, 4]`（`σ = 2.58`） | `f + 1`（`5` 或 `6`） | **~182b / ~165b** MLWE（FIPS 204 L3） | 可逆 `6 × 6` 满秩 Pedersen 盲化（无左核泄露）；原始 `w` 严禁离开 MPC 边界。离线模 9 / 模 `2γ₁` DKG 与截断当前为单机理想功能仿真。 |
| **快速 BFT 平面**（`fast_plane.rs`） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K=L=10`（`2560`） | 精确 `U[-4, 4]`，淹没 `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | 较 v0.2.1（~41b 经典）大幅修复；新增 FROST 式 Round-1 承诺集绑定与 `(height, view_round, signer_set)` 掩码隔离。 |
| **ZK 绑定 `PQ-vetKD`**（`pq_vetkd.rs`） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K_IBE = 10`（`2560`） | 主密钥 `U[-4,4]`，密文 `U[-3,3]`，淹没 `2^45` | `f + 1 = 5` | **~144b / ~130b** MLWE · `257-bit` 标签（`128.5b` 生日） | 强制副本端 Fiat-Shamir ZK 证明，阻断选择 `u` 与线性组合攻击。注：当前为密文绑定型门限 KEM；可复用身份私钥需二期 MP12 陷门采样（Amber/BCHK+，ePrint 2026/021）。 |
| **Passkey 认证（`cose2`）** | `COSE -7`（`ES256` P-256）+ `COSE -49`（`ML-DSA-65`，**RFC 9964**） | — | OS CSPRNG | — | 真实 NIST P-256（经典）+ FIPS 204 L3（后量子） | `pq_lock` 开启后永久禁止 `COSE -7` 执行**一切**状态修改交易。 |

---

## 4. 线缆编码与认证格式：`cbor2` + `cose2`

- **P2P 副本 TCP RPC（`src/p2p_node.rs`）**：采用紧凑 **RFC 8949 二进制 CBOR** 帧（`cbor2::to_vec`），并封装为 **RFC 9052 / RFC 9964 `COSE_Sign1`**（`alg = -49` `ML-DSA-65`，`external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`），拒绝未鉴权与重放请求。
- **Passkey 凭证与交易（`src/chain_kernel.rs`）**：凭证支持标准 **`COSE_Key`** 规范 CBOR 导入导出（`-7` 为 `kty = 2 / EC2 / P-256`；`-49` 为 `kty = 7 / AKP`，RFC 9964）。每笔交易签名均为经校验的 **`COSE_Sign1`**，覆盖完整定长前缀交易摘要及 `external_aad = (chain_id, sender, nonce)`。
- **MTC 窗口树头（`src/mtc_cqrp.rs`）**：除 JSON 网关输出外，支持确定性 RFC 8949 规范 CBOR 编解码（`to_cbor_bytes` / `from_cbor_bytes`）。

---

## 5. 原型边界与主网演进路线图

| 模块 | `v0.4.0` 原型现状 | 主网上线前置条件 |
| :--- | :--- | :--- |
| **BFT 共识引擎** | 单进程内存仿真 `FastConsensusPlane`（43-of-64，已接通统一网关与 `/chain/*` RPC） | 接入 Malachite / CometBFT / Commonware 多节点共识与 gossip 同步 |
| **DKG 与随机数截断** | 单进程理想功能（模 9 / `mpc_extract_w1_only`，支持自动补池） | 交互式分布式 MPC（RSS/混淆电路 + SPDZ MAC / ZK 范围证明） |
| **传输层机密性** | `127.0.0.1` 上已鉴权的 CBOR/`COSE_Sign1` | 跨主机 mTLS 1.3（`X25519MLKEM768`）/ Noise_PQ 加密通道 |
| **持久化与墓碑锁** | `--data-dir` 原子规范 CBOR 快照（`state.cbor`）+ 每副本 `fsync` 磁盘 WAL 墓碑 | 持久化 KV/Merkle 数据库（RocksDB/MDBX）+ 独立 HSM 单调计数器 |
| **MTC 树结构** | 256 层 SHA3-256 稀疏默克尔树 + 自动滚动窗口树头（JSON & CBOR） | IETF PLANTS 追加型稠密默克尔树 + TLS `TrustAnchorIdentifier` 线缆编码 |
| **dACME 域名核验** | 支持回环与真实 DNS `--public-http01`（含私网 SSRF 屏蔽）+ 纯 Rust RFC 1035 `dns-01`（含泛域名） | 全球多 ASN 权威 DNS A/AAAA、`TLS-ALPN-01` 与严格 `CAA 0 issue "quantumtrust.network"` |
| **可复用密钥 IBE** | ZK 绑定密文级门限 MLWE-KEM | 完整分布式 MP12 离散高斯陷门采样（`Amber / BCHK+`，ePrint 2026/021） |
| **HSM 托管与审计** | 纯软件原型（`fips_140_3_l3_hsm_attested = false`） | PKCS#11 / FIPS 140-3 Level 3 HSM 集成 + 独立第三方密码学与 WebTrust / ETSI 审计 |
