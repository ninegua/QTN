# QuantumTrust Network (`qtn-core` v0.2.1)

**[English](README.md) | [简体中文](README.zh-CN.md)**

**主权后量子门限 WebPKI 与机密密钥派生公链核心实现**

- **官方网站与 DNS `CAA` 标识**：`https://quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn-core`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **原生代币与免费带宽配额**：**`QTN`**（可累积可流通主权代币）+ **`Quota`**（无损质押 `10 QTN` 激活每区块重置的 `1 Quota` 免费调用配额）
- **开源协议**：Apache-2.0

## 项目概述

`qtn-core` 是 **QuantumTrust Network** 的 Rust 参考实现——一条专为直接满足公共浏览器后量子根证书库准入与合规标准（对齐 2027 年上线的 **Chrome Quantum-resistant Root Program / CQRP**）而设计的双平面抗量子公链，通过分布式门限格密码学彻底消除传统中心化 CA 的根私钥单点故障风险。

### 三大核心架构支柱

1. **上层平面 — Chrome 2027 CQRP 默克尔树证书引擎（`src/mtc_cqrp.rs`、`src/smt_ct.rs`、`src/fast_plane.rs`）**
   - **IETF PLANTS 签名窗口树头（Signed Window Tree Head）**：由符合 `FIPS 140-3 Level 3 HSM` 托管规范的 `11-of-16` 门限 `ML-DSA-65` 根委员会，对汇聚数百万张活跃证书的 256 层 SHA3-256 稀疏默克尔状态树输出单次树头签名。
   - **零证书链 TLS 1.3 握手证明**：网站服务器仅需在握手中下发约 `174 B` 的紧凑包含证明（`MtcTlsHandshakeBundle`），无需传输数千字节的多级 `ML-DSA` X.509 签名链，并在协议层强制校验 2027 年 3 月生效的 **最长 100 天证书有效期红线**。
   - **单槽位终局与防孤块假证**：通过 `43-of-64` 两轮零中止格门限共识在区块高度 `h` 锁死物理终局，严格延迟至区块 `h + 1` 才触发对外 CA/MTC 签名释放，从根源消灭分叉孤块泄漏有效证书的隐患。

2. **下层平面 — 门限 `ML-DSA-65` X.509v3、RFC 8555 ACME v2 与链上通用 `sys::pq_vetkd` 原语（`src/signer.rs`、`src/x509.rs`、`src/acme_server.rs`、`src/pq_vetkd.rs`）**
   - **NIST FIPS 204 & IETF RFC 9881 标准 X.509v3 / CRL**：`9-of-13` 在线中间 CA 采用并行掩码束（`B=18`）有界噪声门限签名（`ctx = b""`），签发产物直接通过独立 **OpenSSL 4.1+** 全路径验证。
   - **13 节点 P2P TCP 集群与去中心化 ACME（`dACME`）**：多视角独立核验 HTTP-01 挑战与 DNS `CAA` 记录（`0 issue "quantumtrust.network"`），节点底层内置防随机数重用硬件墓碑锁（`src/p2p_node.rs`）。
   - **Amber / BCHK+ 链上系统原语（`sys::pq_vetkd_derive`）**：双分量模格门限身份基密钥派生（`P_id = P^(0) + h_{scope||id} * P^(1) mod q`），由内核态强制注入调用方合约 `caller_module_id` 实现跨合约密码学域隔离（`IND-CCA` FO 变换，聚合密态份额仅约 `4.39 KiB`），原生支撑抗 MEV 加密内存池、机密 AI/数据交易市场与无助记词 Passkey 金库。

3. **Passkey 量子棘轮账户与 `Quota / QTN` 双轨经济模型（`src/chain_kernel.rs`）**
   - **密码学敏捷 Passkey**：同时支持现存手机硬件芯片的 `COSE -7 (ES256)` 与后量子 `COSE -49 (ML-DSA-65, RFC 9864)` Passkey，内置单向不可逆量子棘轮锁 `pq_lock`。
   - **抗女巫免费 `Quota` + 通缩型 `QTN` 价值飞轮**：无损锁定 `10 QTN` 可退押金（销户全额退回）即可激活每区块重置的 `1 Quota` 免费配额（不可转账、不可累积、消费即湮灭，杜绝矿工自刷套利）。同区块第 2 笔及以上企业级并发调用支付 `QTN`，其中 **50% 永久销毁**（EIP-1559 激励相容），剩余 50% 叠加 `Module-SIS` 格 PoW 基础出块奖励按 **40% 矿工 / 45% 门限签名池 / 15% MTC-CT 归档池** 自动结算。

## 仓库目录结构

```text
qtn-core/
├── src/
│   ├── ring.rs          # 分圆环 R_q = Z_q[X]/(X^256 + 1)、NTT 变换与 FIPS 204 位打包
│   ├── shamir.rs        # Z_q 上的 Shamir 秘密分享与成对零和 PRF 掩码网络
│   ├── dkg.rs           # 分布式密钥生成（DKG）与零和多项式主动分片刷新
│   ├── stash.rs         # 并行掩码束（B=18）预签名随机数承诺池
│   ├── signer.rs        # 单轮在线门限 ML-DSA-65 签名聚合与拜占庭作恶节点定位
│   ├── smt_ct.rs        # 256 层 SHA3-256 稀疏默克尔证书透明度状态树
│   ├── mtc_cqrp.rs      # Chrome 2027 CQRP / IETF PLANTS 默克尔树证书（MTC）引擎
│   ├── x509.rs          # 确定性 ASN.1 DER/PEM X.509v3 证书与 X.509v2 CRL 编码器（RFC 9881）
│   ├── csr.rs           # PKCS#10 CSR 解析与 ML-DSA-65 持有证明验证器
│   ├── fast_plane.rs    # 43-of-64 两轮零中止格门限 BFT 终局共识与 PQ-ICCSA 凭证
│   ├── pq_vetkd.rs      # 9-of-13 Amber/BCHK+ 传输公钥同态盲化门限密钥派生
│   ├── p2p_node.rs      # 13 节点 TCP P2P 守护进程与防随机数重用墓碑机制
│   ├── acme_server.rs   # RFC 8555 ACME v2 HTTP 服务端 + CQRP MTC 与 PQ-vetKD 网关
│   ├── pki_chain.rs     # 创世 11-of-16 根 CA 与 9-of-13 签发 CA 状态机
│   ├── chain_kernel.rs  # 主权公链内核：Passkey pq_lock、Quota/QTN 结算与格 PoW 挖矿
│   ├── lib.rs           # 核心模块导出与 11 项密码学/经济模型单元测试套件
│   └── main.rs          # 主权公链全链路仿真、WebPKI/MTC 产物导出与集群启动入口
├── docs/
│   ├── QUANTUMTRUST_BLUEPRINT.md                 # 英文协议、根库合规与经济模型规范
│   ├── QUANTUMTRUST_BLUEPRINT.zh-CN.md           # 中文协议、根库合规与经济模型规范
│   ├── quantumtrust-network-blueprint.en.html    # 英文可视化架构蓝图（自包含 HTML）
│   └── quantumtrust-network-blueprint.zh-CN.html # 中文可视化架构蓝图（自包含 HTML）
├── verify_openssl.py    # 基于 OpenSSL 4.1+ 的独立外部 X.509v3 证书链、CRL 与扩展验证器
└── e2e_acme_client.py   # 12 阶段实时联网 ACME v2 + 13 节点 P2P + CQRP MTC 端到端测试套件
```

## 快速编译与全链路验证

```bash
# 1. 运行全部 11 项密码学、共识与双轨经济模型单元测试
cargo test --release

# 2. 编译并运行主权公链仿真及 WebPKI / MTC 证书产物导出
cargo build --release
./target/release/qtn-core

# 3. 运行独立 OpenSSL 4.1+ 验证与 13 节点联网 ACME v2 + CQRP MTC 端到端联调
pip install "cryptography>=50.0"
python3 verify_openssl.py
python3 e2e_acme_client.py
```

## 中英双语架构蓝图文档

- **Markdown 协议规范**：[简体中文 (`docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md`)](docs/QUANTUMTRUST_BLUEPRINT.zh-CN.md) · [English (`docs/QUANTUMTRUST_BLUEPRINT.md`)](docs/QUANTUMTRUST_BLUEPRINT.md)
- **可视化排版蓝图（HTML）**：[简体中文 (`docs/quantumtrust-network-blueprint.zh-CN.html`)](docs/quantumtrust-network-blueprint.zh-CN.html) · [English (`docs/quantumtrust-network-blueprint.en.html`)](docs/quantumtrust-network-blueprint.en.html)
