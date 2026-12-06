# QuantumTrust Network 协议与公共 WebPKI 根库合规规范 (`v0.2.1`)

**[English](QUANTUMTRUST_BLUEPRINT.md) | [简体中文](QUANTUMTRUST_BLUEPRINT.zh-CN.md)**

- **官方域名与 DNS `CAA` 标识**：`quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn-core`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **双轨经济资产**：主权结算代币 **`QTN`** + 每区块自动重置免费配额 **`Quota`**

## 1. 公共 WebPKI 根证书库合规策略（对齐 Chrome 2027 CQRP 与 IETF PLANTS 标准）

### 1.1 双平面状态机为何原生契合 Chrome 后量子根证书库（CQRS）

2026 年 12 月 3 日，Chrome 根证书计划宣布自 2027 年 3 月 15 日（Chrome 164+）起全面停止信任任何证书链中包含 `ECDSA P-256` CA 密钥的公共 TLS 服务器证书，Mozilla 同日发布加速后量子迁移路线，同时 CA/Browser Forum 已确立公共 TLS 证书最长有效期刚性缩减计划（`200 天 -> 2027 年 3 月 100 天 -> 2029 年 3 月 47 天`）。

根据 **Chrome Quantum-resistant Root Program (CQRP)** 官方规范，将于 2027 年 Q3 上线的公共后量子根证书库 **CQRS** 明确拒绝在公共 HTTPS 中采用传统多级 `ML-DSA` X.509 签名链（以避免每次 TLS 握手传输数千字节的多重格签名与 CT 证明），全面转向 **IETF PLANTS** 工作组制定的 **Merkle Tree Certificates (MTC，默克尔树证书)**：

1. **上层平面（`src/mtc_cqrp.rs` + `src/smt_ct.rs`）—— 原生 CQRP MTC 签发引擎**：
   - 由 `11-of-16` 门限 `ML-DSA-65` 根委员会对 256 层 SHA3-256 稀疏默克尔状态树输出单次窗口树头签名 **`SignedMtcTreeHead`**（`origin = "quantumtrust.network/mtc/g1"`）。
   - 网站服务器在 TLS 1.3 握手中仅需携带约 `174 B` 的紧凑默克尔包含证明（**`MtcTlsHandshakeBundle`**），无需携带中间 CA 与叶证书双重格签名，并在协议层硬性执行 **最长 100 天（`4,320,000` 个 2 秒区块）** 有效期上限。
2. **下层平面（`src/signer.rs` + `src/x509.rs` + `src/acme_server.rs`）—— 标准 X.509v3 兼容回退与 S/MIME**：
   - 由 `9-of-13` 在线中间 CA 签发严格符合 NIST FIPS 204 与 IETF RFC 9881（`ctx = b""`、无 ASN.1 参数）的标准 `ML-DSA-65` X.509v3 证书及 X.509v2 CRL，服务 CQRP Phase 1 双证书兼容过渡、Chrome 150+ 企业私有 mTLS、代码签名与 S/MIME 加密邮件（经独立 OpenSSL 4.1+ 验签通过）。

### 1.2 WebTrust / ETSI 混合准入治理矩阵（算力无许可 + 根分片硬件合规）

| 合规与治理维度            | 浏览器公共根库准入红线（CCADB / CQRP）                                              | QuantumTrust Network 协议与制度落地方案                                                                                                                         |
| :------------------------ | :---------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **法律主体与审计策略**    | 须具备独立法人实体维护 `CP/CPS`，通过年度 WebTrust for CAs / ETSI EN 319 411-1 审计 | 设立非营利基金会 `QuantumTrust Authority` 作为法律运营主体提交 CCADB 入库公审与年度审计                                                                         |
| **根密钥分片硬件托管**    | 公共根与 MTC 树头私钥分片必须驻留于 **FIPS 140-3 Level 3 HSM**                      | **混合准入架构**：`Module-SIS` 格 PoW 挖矿打包对全球算力完全无许可开放；`11-of-16` 根委员会与 `9-of-13` 签发委员会分片强制运行于合规机房的 FIPS 140-3 L3 HSM 内 |
| **多视角域名与 CAA 核验** | 强制多网络视角核验 `0 issue "quantumtrust.network"` 与域名控制权                    | 13 个独立 P2P 验证节点并发核验 HTTP-01 / DNS-01 与 `CAA` 记录，达成 BFT 法定人数后方可解锁门限签名                                                              |
| **应急吊销响应 SLA**      | 私钥泄露或违规签发须在 24 小时内完成强制吊销                                        | 内置区块高优吊销绿色通道，原子翻转稀疏默克尔吊销状态位并同步重签 CRL 与 MTC 树头                                                                                |

## 2. 博弈论安全审计与 `Quota` / `QTN` 双轨经济模型

### 2.1 根除三大协议级攻击向量

1. **矿工女巫自刷“无限印钞机”漏洞**：若每区块免费的账户配额消费后可 1:1 转化为矿工可抛售代币，矿工将批量生成十万女巫账户自刷空交易套取无限增发。**协议方案**：严格价值守恒——免费 `Quota` 消费即湮灭、绝不铸造 `QTN`；矿工仅赚取协议基础发行与付费突发 `QTN` 的 `50%`（另 `50%` 按 EIP-1559 永久销毁，矿工自刷每 1 `QTN` 净亏 0.5 `QTN`）。
2. **PoW 短暂分叉“孤块泄漏真证书”漏洞**：PKI 证书一旦签出便脱离账本被全球浏览器独立信任，分叉回滚无法撤回已流出的签名。**协议方案**：单槽位 `43-of-64` 零中止格门限签名在区块 `h` 锁死物理终局后，严格延迟至区块 `h + 1` 才触发 P2P 门限委员会输出对外证书签名。
3. **经典 WebAuthn Passkey 量子夺权隐患**：存量手机的 `ES256 (P-256, COSE -7)` 公钥在量子时代可被 Shor 算法反推私钥。**协议方案**：双栈兼容 `COSE -7` 与后量子 `COSE -49 (ML-DSA-65, RFC 9864)`，内置单向不可逆量子棘轮锁 **`pq_lock`**，激活后永久禁止经典椭圆曲线密钥执行密钥增删改操作。

### 2.2 守恒方程与全链路计费定额

- **可退押金激活与 `Quota` 重置律**：账户无损锁定 `B_lock = 10 QTN` 状态押金（销户全额退还），在任意区块 `h` 自动获得 `Quota_u(h) = 1`（不可转账、不可跨块累加）；零持币移动端新用户可凭安全芯片证明（App Attest / Key Attestation）启用免押金普惠档（每 `300 块` 恢复 `1 Quota`）。
- **并发计费与三池分红**：账户在同块内的首笔操作消耗 `1 Quota`（`0 QTN`）；同块第 `2..m` 笔并发操作扣除液态 `QTN`（Passkey/轻量状态 `0.05 QTN`、MTC 证书入树 `0.10 QTN`、紧急吊销 `0.20 QTN`、`sys::pq_vetkd_derive` `0.50 QTN`、标准 X.509 签发 `1.00 QTN`）。实收 `QTN` 费用的 **50% 永久销毁**（创世期 `8.0 QTN/块` 下每块 `>= 16` 笔付费 X.509 签发即进入净通缩；`1.0 QTN/块` 尾部保底期仅需 `>= 2` 笔即净通缩），可分配池按 **40% 格 PoW 矿工 / 45% 门限 HSM 签名池 / 15% MTC-CT 归档池** 结算。

## 3. 链上通用机密系统原语（`Amber / BCHK+` `sys::pq_vetkd`）

`qtn-core` 基于 **Amber / BCHK+（IACR ePrint 2026/021）** 内置了 `sys::pq_vetkd_derive` 系统调用（`src/pq_vetkd.rs`、`src/chain_kernel.rs`）。状态机内核在计算双分量模格身份多项式 `P_id = P^(0) + h_{scope||id} * P^(1) (mod q)` 时，强制拼入当前执行合约的模块标识 `scope = "sys:vetkd::<caller_module_id>"`，从代数底层杜绝跨合约越权解密，原生赋能：**抗 MEV 加密内存池与暗标拍卖**、**机密数据集与 AI 模型权重交易市场**，以及 **无助记词 Passkey 跨设备金库、链上遗嘱与异步加密信箱**。
