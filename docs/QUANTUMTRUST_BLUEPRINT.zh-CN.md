# QuantumTrust Network 协议、密码学与经济模型规范（`v0.5.0`）

**[English](QUANTUMTRUST_BLUEPRINT.md) | [简体中文](QUANTUMTRUST_BLUEPRINT.zh-CN.md)** · [用户与开发者指南](USER_GUIDE.zh-CN.md) · [API 参考](API_REFERENCE.md)

> **成熟度声明**：`qtn-core v0.5.0` 是**单机持久化本地测试网原型（Devnet Prototype）**，并非可上线主网的生产软件。本文明确区分 *（1）v0.5.0 已实现部分*、*（2）理想功能模型的单机仿真边界* 与 *（3）主网上线前置条件*。

- **官方域名与 DNS `CAA` 标识**：`quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **核心标准**：NIST **FIPS 204**（`ML-DSA-65`）、IETF **RFC 9881**（X.509 ML-DSA）、IETF **RFC 9964**（JOSE/COSE ML-DSA，`COSE -49`、`kty: AKP`）、IETF **RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`）、IETF **RFC 8949**（CBOR）、IETF **RFC 8555**（ACME v2）、IETF **RFC 9773**（ARI）
- **原生资产**：主权结算代币 **`QTN`** + **纯 BME 签名能力锚定单跳 `Gas`**（`minted_gas` + `received_gas`，单向销毁 `QTN` 铸造、不可赎回、所有账户完全平等）

---

## 1. 定位与双根并行架构

QuantumTrust Network 定位为一条**去中心化、经济自持续的后量子 PKI 主权公链（Sovereign App-Chain）**，而非中心化 CA 或依赖捐赠的工具软件。鉴于公共浏览器根证书库（CCADB / Chrome / Mozilla）的准入审核通常耗时 2–5 年且对法人与硬件有刚性要求，协议在同一条 PoS-BFT 公链上拆分出**双轨并行根架构**：

| 维度 | Track A：公共 WebPKI 合规根（CQRP / CCADB） | Track B：原生主权根（优先上线创收） |
| :--- | :--- | :--- |
| **目标依赖方** | 公共浏览器（Chrome 164+ / CQRS、Mozilla、Safari） | AI Agent 网络（`PQ-ICCSA`）、多云零信任 mTLS、加密通信（`dMsg`）、IoT、Web3 RPC 与跨链桥 |
| **落地节奏** | 需完成年度 WebTrust / ETSI 与 CCADB 公审 | **立即可用**：通过轻客户端 SDK / Sidecar 离线验证 `43-of-64` BFT 终局与 MTC 证明 |
| **私钥托管方式** | 非营利基金会 `QuantumTrust Authority` + **现成 FIPS 140-3 Level 3 HSM 执行 `t-of-n` 独立标准 `ML-DSA-65` 共同签名（共签）**（不受限于定制门限 HSM 固件认证） | 去中心化 `9-of-13` / `11-of-16` 门限 `ML-DSA-65` + 高额 `QTN` 质押罚没担保 |
| **证书格式** | IETF PLANTS **追加型稠密默克尔树证书**（7 天短期证书 + ACME ARI + 独立第三方镜像共签）+ RFC 9881 X.509 回退 | 紧凑默克尔包含证明 + 纯 `serverAuth` / 纯 `emailProtection` 隔离的 RFC 9881 X.509v3 |

### 1.1 WebPKI 合规对齐（Chrome 2027 CQRP 与 CA/B BR）

针对 2026 年 12 月 Chrome 根证书计划宣布自 2027 年 3 月 15 日（Chrome 164+）起停止信任 ECDSA `P-256` CA 密钥，以及 CA/Browser Forum 证书最长有效期缩减路线（`200 天 → 2027 年 3 月 100 天 → 2029 年 3 月 47 天`），`qtn-core v0.3.0` 强制执行：
- **严格 EKU 隔离**：将 `CertProfile::EndEntityTlsServer`（纯 `id-kp-serverAuth`）与 `CertProfile::EndEntitySmime`（纯 `id-kp-emailProtection`）彻底分离，禁止混装叶证书 EKU。
- **不可伪造的 `<= 100 天` 有效期红线**：叶证书默认 **90 天**（`3,888,000` 个 2 秒块；CQRP 短期证书常量为 7 天）。`expires_at_height` 已写入 `CtCertRecord::leaf_hash()`，验证端同时强制检查 `lifetime <= 100 天` 与 `tree_head.finalized_block_height <= expires_at_height`。
- **CA/B BR §7.1 序列号熵值**：采用 16 字节正整数 CSPRNG 随机序列号（**126 bit** 熵，远超 64 bit 下限）。
- **独立第三方镜像共签**：`SignedMtcTreeHead` 支持 `t-of-n` 独立标准 `ML-DSA-65` 见证者共签，对齐 Chrome CQRP 对独立透明日志镜像的硬性要求。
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

## 2. E-RoT（均衡信任根）PoS-BFT 经济模型（`QTN` + 纯 BME `Gas`）

### 2.1 经济自持续核心条件

代币通胀属于**冷启动补贴，而非真实收入**。公链实现长期经济自持续必须满足：

$$\text{外部真实付费流入（法币 / USDC} \rightarrow \text{QTN 买入并永久销毁铸造 Gas）} > \text{全网验证者 / HSM / 带宽 / 审计运维成本}$$

普通公共 DV TLS 证书已被 Let's Encrypt 商品化为零价格基础设施。QuantumTrust 的外部现金流由**三层高附加值需求 + 无缝 Web2 支付入口**构成：

1. **高频机器身份与抗单点审查 PKI**：AI Agent 凭证（`PQ-ICCSA`）、多云零信任 mTLS、代码签名、S/MIME、IoT 与 Web3 基础设施。
2. **链上通用后量子机密原语（`sys::pq_vetkd`）**：无助记词 Passkey 金库恢复、时间锁/抗 MEV 加密内存池、暗标拍卖、机密 AI 权重与数据交易市场——这是中心化 CA/KMS **因存在单点解密风险而无法替代**的高毛利核心业务。
3. **CQRP 独立镜像与共同签名市场（Cosigning-as-a-Service）**：为外部 CA 提供去中心化后量子 MTC 透明日志见证与共签并按吞吐收费。
4. **法币 / USDC 与链上协议彻底解耦**：链上协议**不感知法币/USDC，也不设任何特权赞助代付方（`Sponsor`）角色**。外部需求通过两条平行路径流入：
   - **自助路径（Crypto 原生）**：用户在交易所/DEX 用 USDC 等买入 `QTN` → 链上调用 `BurnQtnForGas` 销毁 `QTN` 铸造 `minted_gas`；
   - **商业代付路径（Web2 Sponsor）**：任意第三方均可作为无许可 Sponsor 在链下收取法币/信用卡/发票，自行在市场买入 `QTN` 并调用 `BurnQtnForGas` 直铸 `Gas` 给客户账户（付款瞬间即锁定 `QTN` 价格与汇率），或以标准 EAB（`HS256`）方式代付网关请求。若发生协商退单，用户可通过单跳 `TransferGas` 将未用 `minted_gas` 退回给 Sponsor（落入 `sponsor.received_gas`，供 Sponsor 自身交易或 EAB 网关订单消耗），退款与风控条款完全在链下完成。

### 2.2 创世分配、平滑指数发行与五池 Proof-of-Service 结算

在 `v0.2.1` 中，PoW 挖矿将 **40%** 的区块奖励分给了既不托管 HSM、不做多视角 dACME 校验、也不归档 MTC 树的矿工，形成纯结构性抛压。`v0.5.0` 实施完整的 **E-RoT（Equilibrium Root-of-Trust）服务质押型 PoS-BFT 模型**，取消直接手续费分成，彻底消除验证者通过虚假自交易刷量或人为制造拥堵获利的动机：

- **主网参考创世供应量**（`MAINNET_GENESIS_SUPPLY_UQTN = 100,000,000 QTN`；Devnet `QuantumTrustChain::new()` 仍从 `0` 起步便于单元测试）：

| 分配项 | 占比 | 数量（`QTN`） | 常量与归属说明 |
| :--- | :---: | :---: | :--- |
| 生态、开发者资助与镜像冷启动 | **35%** | `35,000,000` | `GENESIS_ALLOC_ECOSYSTEM_BPS = 3_500` |
| 非营利信任根基金会（`QuantumTrust Authority`） | **20%** | `20,000,000` | `GENESIS_ALLOC_FOUNDATION_BPS = 2_000`（Track A WebTrust/ETSI/CCADB 合规治理） |
| 核心贡献者 | **18%** | `18,000,000` | `GENESIS_ALLOC_TEAM_BPS = 1_800`（1 年锁定期 cliff + 4 年线性释放） |
| 早期基础设施与战略支持者 | **15%** | `15,000,000` | `GENESIS_ALLOC_SUPPORTERS_BPS = 1_500`（1 年锁定期 cliff + 3 年线性释放） |
| 初始流动性 | **7%** | `7,000,000` | `GENESIS_ALLOC_LIQUIDITY_BPS = 700` |
| `INSURANCE_POOL` 创世种子 | **5%** | `5,000,000` | `GENESIS_ALLOC_INSURANCE_SEED_BPS = 500`（首日即满 5% 上限保护） |

- **平滑指数发行（无断崖式减半、不设固定硬顶，动态“销毁 vs 低尾部”均衡）**：
  - 废除每 2 年减半的断崖式发行机制，改用确定性纯整数 30 天步进指数衰减（`2s/块`、`15,768,000` 块/年、`EMISSION_DECAY_STEP_BLOCKS = 1,296,000` 块、`EMISSION_DECAY_STEP_MUL = 977_469_294 / 10^9`，半衰期 $T_{1/2} \approx 2.5$ 年）：
    $$R_{\text{base}}(h) = R_{\text{tail}} + \left\lfloor (R_{\text{init}} - R_{\text{tail}}) \cdot \left(\frac{977{,}469{,}294}{10^9}\right)^{\lfloor h / 1{,}296{,}000 \rfloor} \right\rfloor$$
  - 初始 `R_init = 1.50 QTN/块`（`1_500_000 uQTN`），永续尾部 `R_tail = 0.25 QTN/块`（`250_000 uQTN`，合 **`3.942M QTN/年`**）。
  - 零销毁基准下的精确逐块供应量参考曲线（`S₀ = 100M QTN`）：

| 年份 | 当年基础发行 | 年末总供应量（零销毁） | 年化通胀率 |
| :---: | :---: | :---: | :---: |
| Y1 | `+21.35M` | `121.35M` | `21.35%` |
| Y2 | `+17.14M` | `138.49M` | `14.12%` |
| Y3 | `+13.94M` | `152.43M` | `10.07%` |
| Y4 | `+11.52M` | `163.95M` | `7.56%` |
| Y5 | `+9.69M` | `173.64M` | `5.91%` |
| Y6 | `+8.30M` | `181.93M` | `4.78%` |
| Y8 | `+6.44M` | `195.61M` | `3.41%` |
| Y10 | `+5.38M` | `206.83M` | `2.67%` |
| Y15 | `+4.30M` | `229.91M` | `1.91%` |
| Y20 | `+4.03M` | `250.46M` | `1.64%` |

  - 不设固定硬顶（避免未来安全预算归零）；总供应量长期由**“需求销毁 vs 低尾部发行”**动态约束。例如在高需求情景下年销毁 `50M QTN` 时（配合下文 `α = 25%` 回收 `12.50M` + 尾部 `3.942M` = 节点总预算 `16.442M`），全网净供应变化为 **`-33.558M QTN/年`**（强净通缩）。

- **需求弹性销毁回收（30 天 EMA，`α = 25%`）**：
  - `EmissionEmaState` 在每个 24 小时 epoch（`EPOCH_BLOCKS = 43,200` 块）滚动更新 30 日整数指数移动平均：$\text{EMA}_t = \lfloor (29 \cdot \text{EMA}_{t-1} + B_{\text{epoch}}) / 30 \rfloor$，其中 $B_{\text{epoch}}$ **仅统计 `gas_mint_burned_uqtn`**（不含保险池溢出自动销毁）。
  - 每块额外释放 `burn_recycled_uqtn = floor(ema_daily_burned_uqtn × 2_500 / (10_000 × 43_200))`（`BURN_RECYCLE_BPS = 2_500`）。由于 **75% 永久净销毁**且回收跨 30 天平滑分配给全网五池，验证者自交易销毁必然产生净亏损，严格防范刷量套利。

- **双守恒方程**：
  - `gas_mint_burned_uqtn = gas_minted × gas_mint_rate_uqtn` **100% 永久销毁**，无 `Gas → QTN` 反向赎回；
  - `burned_uqtn = gas_mint_burned_uqtn + insurance_overflow_burned_uqtn`；
  - `QTN` 守恒：`Supply(h) = Supply(h - 1) + R_base(h) + burn_recycled_uqtn(h) - burned_uqtn(h)`（另加 50% 罚没销毁）；
  - `Gas` 守恒：`TotalGas(h) = TotalGas(h - 1) + gas_minted(h) - gas_consumed(h) = Σ (a.minted_gas + a.received_gas)`。

- **五池 Proof-of-Service 分配（`35 / 40 / 15 / 7 / 3`）**（分配基数 = `R_base(h) + burn_recycled_uqtn(h)`）：
  - **35% — L1 PoS 验证与多视角 dACME 节点池**（出块终局 + 全球多 ASN HTTP-01/DNS-01/CAA 校验）；
  - **40% — L2 门限 / HSM 签名池**（根/签发 CA 签名 + `PQ-vetKD` 份额派生）；
  - **15% — MTC-CT 归档与独立镜像共签池**（历史证明可用性与第三方共签）；
  - **7% — 合规与审计国库池（`TREASURY_POOL`）**（协议硬顶常量 `TREASURY_POOL_MAX_BPS = 1_000` 即 `10%`，专项覆盖 Track A WebTrust/ETSI 审计与 HSM 运维）；
  - **3% — PKI 误签保险池（`INSURANCE_POOL`）**（动态上限 `INSURANCE_POOL_CAP_BPS = 500` 即总供应量的 **`5%`**；达到上限后的**超额部分自动永久销毁**为 `insurance_overflow_burned_uqtn`，不计入 EMA 回收）。

- **风险对称分层质押（拒绝 veToken 贿选）**：
  - 自质押（`locked_bond_uqtn`）与委托质押（`delegated_uqtn`）仅用于共识安全、五池奖励分配与罚没担保，**不赠送免费 `Gas`**。
  - **L1 验证 / 委托解押冷却期**：**14 天**（`UNBOND_COOLDOWN_BLOCKS = 604,800` 块）；
  - **L2 门限-HSM 签名者解押冷却期**：`AccountState.is_l2_signer = true`（参考最低自质押 `MIN_L2_SIGNER_BOND_UQTN = 100 QTN`）执行 **28 天**冷却期（`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS = 1,209,600` 块），覆盖 CA 误签发现与审计取证窗口；后续委托解押取 `max()`，绝不缩短已生效的 28 天锁定；
  - **去中心化软上限**：`OPERATOR_REWARD_CAP_BPS = 1_500`（单运维商 `15%` 奖励权重参考上限）；明确**拒绝 veToken 锁仓贿选**，防止公共信任根治理被短期流动性捕获；
  - **Slashing 罚没**：对双签、违规签发或恶意门限份额，**50% 永久销毁、50% 注入 `INSURANCE_POOL`**。

### 2.3 双层零预言机纯 BME `Gas` 定价与单跳转让

> **口径界定**：QuantumTrust 的 **`Gas`** 不是以太坊中需要用户竞价 `gasPrice` 的算力计数，也不是锚定美元的“稳定币”，而是**账户内预充值的不可赎回服务燃料余额**。`1 Gas` 严格锚定 **1 单位标准轻量状态/签名处理能力**，从而摆脱外部法币预言机与稳定币金融监管包袱。

- **彻底取消免费周期额度**：所有链上交易与网关服务统一消耗预铸 `Gas`，天然满足严格抗女巫（拆 100 个号消耗完全相同的 `Gas`）。
- **单向不可逆 + 账号平等的单跳转让（`minted_gas` + `received_gas`）**：
  - 仅允许通过 `BurnQtnForGas { recipient, gas_amount, max_burn_uqtn }` 单向销毁 `QTN` 铸入 `recipient.minted_gas`，**永久禁止 `Gas → QTN` 反向兑换**（杜绝算法稳定币死亡螺旋）。
  - 每个账户维护两个对称字段，**所有 `AccountId` 权利 100% 一致（无特权角色）**：
    - **`minted_gas`**（可转 1 次）：由 `BurnQtnForGas` 直接铸入（自铸或他人代铸），可消费，也可通过 `TransferGas { to, amount }` **转出 1 次**；
    - **`received_gas`**（0 跳、仅可消费）：通过 `TransferGas` 收到的 `Gas` 一律落在此处，**不可再次转让**（天然阻断 AMM / DEX / CEX 多跳二级市场炒作），但支持用户**协商退单回退给 Sponsor** 或**迁移到自己的新账户**。
  - **消费优先级**：所有交易与网关扣费**优先消耗 `received_gas`**，不足再扣 `minted_gas`。
  - **零余额防锁死引导**：当 `sender.total_gas() == 0` 时，执行 `BurnQtnForGas` 会自动在交易内联多铸并消耗 `1 Gas` 作为本笔交易费（计入 `max_burn_uqtn` 校验），持有 `QTN` 的账户永不会被软锁死。
- **安全导向的签名能力计费矩阵**（单块上限 `MAX_BLOCK_GAS = 10,000 Gas`；鼓励 7 天短期证书、**吊销永久免费**）：

| 操作类型 | `Gas` 消耗 | 说明 |
| :--- | :---: | :--- |
| 轻量状态（转账、`TransferGas`、`SetReserveGasRateVote`、Passkey 轮换/撤销、开户、质押/委托/解押、`BurnQtnForGas`） | **`1`** | 含 `0 Gas` 账户执行 `BurnQtnForGas` 时的内联 `1 Gas` 自动铸造 |
| MTC 7 天短期证书入树（`RegisterMtcCert { shortlived: true }`） | **`2`** | 鼓励 Chrome CQRP 短周期自动化轮换 |
| MTC 90 天 / `PQ-ICCSA` 入树与轮换（`RegisterMtcCert { shortlived: false }`） | **`5`** | 紧凑 Merkle 透明日志写入 |
| **证书 / ACME / `PQ-ICCSA` 吊销（`RevokeCert`）** | **`0`** | **签发时已预付，即使 `0 Gas` 账户也永不阻断紧急吊销！** |
| `sys::pq_vetkd_derive`（金库/时间锁派生） | **`50`** | `9-of-13` ZK 绑定门限 MLWE-KEM 份额派生 |
| `9-of-13` 门限 X.509 7 天短期证书（`shortlived: true`） | **`80`** | `shortlived` ACME profile / 链上短期签发（较 90 天优惠 `33%`） |
| `9-of-13` 门限 X.509 90 天（`shortlived: false`） | **`120`** | 含多视角 dACME 校验 + `9-of-13` `ML-DSA-65` 门限签名 + 预付吊销 |

- **双层零预言机动态汇率控制器（`GasRateState`）**（纯整数确定性运算，无浮点、无外部法币预言机）：
  1. **下层保底汇率 `r_reserve`（`reserve_rate_uqtn`，防 35 小时冷启动跌穿）**：
     - 创世默认 `10,000 uQTN/Gas`（`0.01 QTN/Gas`），硬边界 `[100, 10_000_000] uQTN`。
     - 验证者（`effective_stake = locked_bond + delegated_in > 0`）通过 **Passkey 签名的链上交易 `SetReserveGasRateVote { reserve_rate_uqtn }`** 随时表达成本底价预期；全网按 **BFT 质押加权 50% 中位数**聚合（抗 `< 1/3` 拜占庭极端报高/报低攻击），每 24h epoch（`43,200` 块）更新一次且单次限幅 **`±12.5%`**。
     - **适配移动端运维客户端**：运维者无需 SSH 登录节点机或重启进程，直接通过手机客户端（FaceID / TouchID Passkey 签名）查询 `GET /chain/status` 与 `GET /chain/reserve-votes` 并提交 `SetReserveGasRateVote`（命令行对应 `qtn-cli tx set-reserve-rate --rate <QTN>`）。
  2. **上层存量-流量双压动态调节（Stock-Flow Dual-Pressure，防贴近阈值静默囤积）**：
     - 每 `GAS_RATE_WINDOW_BLOCKS = 1,800` 块（≈ 1 小时）结算一次；创世目标产能 `DEFAULT_TARGET_GAS_PER_WINDOW = 10,000 Gas/h`（单窗口铸造硬上限 `2×` = `20,000 Gas`）。
     - 引入**未消耗存量压力项**（存量缓冲阈值 `overhang buffer`：$B = 24 \times C_{\text{target}}$）：
       $$P_{\text{stock}} = \begin{cases} 0 & \text{if } \text{TotalGas} \le 24 \cdot C_{\text{target}} \\ \max\left(1, \left\lfloor \dfrac{\text{TotalGas} - 24 \cdot C_{\text{target}}}{8} \right\rfloor\right) & \text{if } \text{TotalGas} > 24 \cdot C_{\text{target}} \end{cases}$$
       $$D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$$
     - **$D_{\text{eff}} > C_{\text{target}}$**：汇率上调（单窗口上限 **`+12.5%`**）；即便攻击者恰好以 `G_mint == C_target` 且零消费的方式连续静默囤积 7 天，存量压力仍会将汇率迅速推至上限 `10.0 QTN/Gas`（成本放大 >30,000×）。
     - **$D_{\text{eff}} < C_{\text{target}}$**：**仅当** $\text{TotalGas} \le 24 \cdot C_{\text{target}}$ 时下调（单窗口上限 **`-12.5%`**），且**严格不得跌破 `reserve_rate_uqtn`**。
  3. **状态根承诺**：`block_state_root`（`QTN-BLOCK-STATE-ROOT-V6|`）强制承诺 `total_gas_supply`、`gas_mint_rate_uqtn` 与 `reserve_rate_uqtn`；`verify_finalized_block()` 同时校验 `gas_mint_burned_uqtn == gas_minted × gas_mint_rate_uqtn`、`burned_uqtn == gas_mint_burned_uqtn + insurance_overflow_burned_uqtn`、`gas_mint_rate_uqtn >= reserve_rate_uqtn` 与五池严格守恒。

---

## 3. 密码学参数与安全强度估算（`v0.3.0`）

下表采用标准 core-SVP BKZ primal uSVP / SIS 口径（经典 `0.292b`，量子 `0.265b`）：

| 子系统 | 环与模数 | 维数 `N` | 密钥 / 噪声分布 | Dealer 数 | 经典 / 量子安全估算 | 实现状态与边界说明 |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **门限 `ML-DSA-65`**（`dkg`/`stash`/`signer`） | `q = 8,380,417`（23-bit NTT） | `K=6, L=5`（`1280`） | 精确 `U[-4, 4]`（`σ = 2.58`） | `f + 1`（`5` 或 `6`） | **~182b / ~165b** MLWE（FIPS 204 L3） | 可逆 `6 × 6` 满秩 Pedersen 盲化（无左核泄露）；原始 `w` 严禁离开 MPC 边界。离线模 9 / 模 `2γ₁` DKG 与截断当前采用理想模型单机仿真。 |
| **快速 BFT 平面**（`fast_plane.rs`） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K=L=10`（`2560`） | 精确 `U[-4, 4]`，噪声淹没界 `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | 较 v0.2.1（~41b 经典）大幅加固；新增 FROST 式 Round-1 承诺集绑定与 `(height, view_round, signer_set)` 掩码隔离。 |
| **ZK 绑定 `PQ-vetKD`**（`pq_vetkd.rs`） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K_IBE = 10`（`2560`） | 主密钥 `U[-4,4]`，密文 `U[-3,3]`，噪声淹没界 `2^45` | `f + 1 = 5` | **~144b / ~130b** MLWE · `257-bit` 标签（`128.5b` 生日） | 强制副本端 Fiat-Shamir ZK 证明，阻断恶意选择密文分量 `u` 与线性组合攻击。注：当前为密文绑定型门限 KEM；可复用身份私钥需第二阶段 MP12 陷门采样（Amber/BCHK+，ePrint 2026/021）。 |
| **Passkey 认证（`cose2`）** | `COSE -7`（`ES256` P-256）+ `COSE -49`（`ML-DSA-65`，**RFC 9964**） | — | OS CSPRNG | — | 真实 NIST P-256（经典）+ FIPS 204 L3（后量子） | `pq_lock` 开启后永久禁止 `COSE -7` 执行**一切**状态修改交易。 |

---

## 4. 传输编码与认证格式：`cbor2` + `cose2`

- **P2P 副本 TCP RPC（`crates/qtn-core/src/p2p_node.rs`）**：采用紧凑 **RFC 8949 二进制 CBOR** 帧（`cbor2::to_vec`），并封装为 **RFC 9052 / RFC 9964 `COSE_Sign1`**（`alg = -49` `ML-DSA-65`，`external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`），拒绝未鉴权与重放请求。
- **Passkey 凭证与交易（`crates/qtn-core/src/chain_kernel.rs`）**：凭证支持标准 **`COSE_Key`** 规范 CBOR 导入导出（`-7` 为 `kty = 2 / EC2 / P-256`；`-49` 为 `kty = 7 / AKP`，RFC 9964）。每笔交易签名均为经校验的 **`COSE_Sign1`**，覆盖完整带长度前缀的交易摘要及 `external_aad = (chain_id, sender, nonce)`。
- **MTC 窗口树头（`crates/qtn-core/src/mtc_cqrp.rs`）**：除 JSON 网关输出外，支持确定性 RFC 8949 规范 CBOR 编解码（`to_cbor_bytes` / `from_cbor_bytes`）。

---

## 5. 原型边界与主网演进路线图

| 模块 | `v0.5.0` 原型现状 | 主网上线前置条件 |
| :--- | :--- | :--- |
| **BFT 共识引擎** | 单进程内存仿真 `FastConsensusPlane`（43-of-64，已接通统一网关与 `/chain/*` RPC） | 接入 Malachite / CometBFT / Commonware 多节点共识与 gossip 同步 |
| **DKG 与随机数截断** | 理想模型单机仿真（模 9 / `mpc_extract_w1_only`，支持自动补池） | 交互式分布式 MPC（RSS/混淆电路 + SPDZ MAC / ZK 范围证明） |
| **传输层机密性** | `127.0.0.1` 上已鉴权的 CBOR/`COSE_Sign1` | 跨主机 mTLS 1.3（`X25519MLKEM768`）/ Noise_PQ 加密通道 |
| **持久化与防重放墓碑** | `--data-dir` 原子规范 CBOR 快照（`state.cbor`）+ 每副本 `fsync` 磁盘 WAL 墓碑日志（tombstone） | 持久化 KV/Merkle 数据库（RocksDB/MDBX）+ 独立 HSM 单调计数器 |
| **MTC 树结构** | 256 层 SHA3-256 稀疏默克尔树 + 自动滚动窗口树头（JSON & CBOR） | IETF PLANTS 追加型稠密默克尔树 + TLS `TrustAnchorIdentifier` 传输编码 |
| **dACME 域名核验** | 支持回环与真实 DNS `--public-http01`（含私网 SSRF 屏蔽）+ 纯 Rust RFC 1035 `dns-01`（含泛域名） | 全球多 ASN 权威 DNS A/AAAA、`TLS-ALPN-01` 与严格 `CAA 0 issue "quantumtrust.network"` |
| **可复用密钥 IBE** | ZK 绑定密文级门限 MLWE-KEM | 完整分布式 MP12 离散高斯陷门采样（`Amber / BCHK+`，ePrint 2026/021） |
| **HSM 托管与审计** | 纯软件原型（`fips_140_3_l3_hsm_attested = false`） | PKCS#11 / FIPS 140-3 Level 3 HSM 集成 + 独立第三方密码学与 WebTrust / ETSI 审计 |
