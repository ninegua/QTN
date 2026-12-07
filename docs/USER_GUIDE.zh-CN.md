# QuantumTrust Network 用户与开发者技术文档（`v0.5.0`）

**[English](USER_GUIDE.md) | [简体中文](USER_GUIDE.zh-CN.md)** · [AccountId 规范](ACCOUNT_ID_DESIGN.zh-CN.md) · [HTTP / CBOR / COSE API 参考](API_REFERENCE.md) · [协议与密码学蓝图](QUANTUMTRUST_BLUEPRINT.zh-CN.md)

> **版本与安全边界提示（`v0.5.0` — Devnet Prototype）**
> `qtn-core v0.5.0` 提供完整的**单机持久化本地测试网（Devnet）**最小可用闭环，支持统一 16 字节 `AccountId`、ACME v2（`ML-DSA-65` + `ES256`、`HTTP-01` + `DNS-01` 泛域名、`EAB` 赞助代付）、Track B `mTLS` / `PQ-ICCSA` / `PQ-vetKD`、`COSE_Sign1` Passkey 交易与 `qtn-cli`。
> **当前仍属开发测试网原型，严禁用于生产 TLS 信任锚或托管真实资金。** 多主机 BFT 共识网络、真实交互式分布式 MPC DKG、P2P 传输层加密（mTLS / `X25519MLKEM768`）与 FIPS 140-3 Level 3 HSM 硬件集成详见 [§7.3 原型边界与主网路线图](#73-原型边界与主网路线图)。

---

## 目录

1. [5 分钟快速开始](#1-5-分钟快速开始)
2. [核心概念与经济模型](#2-核心概念与经济模型)
3. [节点启动与 HTTPS 反向代理部署](#3-节点启动与-https-反向代理部署)
4. [ACME v2 证书自动化指南](#4-acme-v2-证书自动化指南)
5. [Track B 开发者实战（Agent 身份、mTLS、MTC、PQ-vetKD）](#5-track-b-开发者实战agent-身份mtlsmtcpq-vetkd)
6. [`qtn-cli` 命令行与 Passkey 账户手册](#6-qtn-cli-命令行与-passkey-账户手册)
7. [持久化存储、监控运维与原型边界](#7-持久化存储监控运维与原型边界)

---

## 1. 5 分钟快速开始

### 1.1 环境要求

- **Rust 工具链**：`rustc` / `cargo`（edition 2021；已在 `rustc 1.99.1` 验证通过）
- **Python 外部验证（可选）**：Python 3.10+ 与 `cryptography>=50.0`（内含支持 `ML-DSA-65` 的 **OpenSSL 4.1+**）

### 1.2 编译构建与运行测试

```bash
git clone https://github.com/quantumtrust-network/qtn.git
cd qtn

# 1. 运行全部 27 项密码学、经济模型、DNS-01 与持久化单元测试
cargo test --release --workspace

# 2. 编译两个二进制文件：节点 qtn-core 与命令行工具 qtn-cli
cargo build --release --workspace --bins

# 3. （可选）运行单机 PoS-BFT 仿真并导出 certs_out/ 证书与 MTC 产物
./target/release/qtn-core

# 4. （可选）使用独立 OpenSSL 4.1+ 与 16 阶段端到端（E2E）套件验证
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
python3 -B scripts/e2e_acme_client.py
```

编译完成后将产出两个零外部运行时依赖的可执行文件：
- `./target/release/qtn-core` — 统一节点程序（内含 PoS-BFT 链内核、ACME v2 网关、Chain RPC 与 13 节点 `COSE_Sign1` CBOR P2P 集群）
- `./target/release/qtn-cli` — 面向用户与开发者的 CLI 工具（密钥管理、水龙头、质押/转账、ICCSA、MTC 离线验签、`PQ-vetKD` 加解密）

### 1.3 体验一个持久化本地测试网

打开第一个终端启动持久化节点：

```bash
./target/release/qtn-core --serve \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-qtn-devnet
```

打开第二个终端，用 `qtn-cli` 生成后量子密钥、领水、质押、转账（走紧凑二进制 CBOR）：

```bash
# 生成两把 FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) Passkey 密钥
./target/release/qtn-cli keygen --alg mldsa65 --out ./alice.json
./target/release/qtn-cli keygen --alg mldsa65 --out ./bob.json

# 通过 Devnet 水龙头注册并充值（开启不可逆 pq_lock）
./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli faucet --key ./bob.json   --liquid 1  --bond 10 --pq-lock

# 单向销毁 QTN 铸造 200 Gas（即使账户当前为 0 Gas 也会内联自动铸扣 1 Gas 交易费，永不锁死）
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor

# 追加自质押 10 QTN（用于 PoS 共识担保与 R_base 收益，不赠送免费 Gas）
./target/release/qtn-cli tx bond --key ./alice.json --amount 10 --cbor

# 给 Bob 转账 5 QTN（使用 RFC 8949 规范 CBOR + RFC 9052 COSE_Sign1）
BOB_ID=$(python3 -c 'import json; print(json.load(open("bob.json"))["account_id"])')
./target/release/qtn-cli tx transfer --key ./alice.json --to "$BOB_ID" --amount 5 --cbor

# 查看账户 QTN / Gas 余额、nonce 与网络状态（含动态 Gas 汇率）
./target/release/qtn-cli account --key ./alice.json
./target/release/qtn-cli status
```

此时用 `Ctrl+C` 停止节点并**使用相同的 `--data-dir ./my-qtn-devnet` 重启**，Root CA、账户余额、已签发证书、CRL、MTC 窗口号与副本 WAL 防重放墓碑日志（tombstone）均会完整恢复。

---

## 2. 核心概念与经济模型

### 2.1 双根并行架构

| 轨道                              | 适用场景                                                                                               | 典型 Profile                                                                  |      是否依赖浏览器根库       |
| :-------------------------------- | :----------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------- | :---------------------------: |
| **Track A（公共 WebPKI 合规根）** | 面向公共浏览器的网站 HTTPS（对齐 Chrome 2027 CQRP 与 CA/B BR）                                         | `tls-server`（90 天，纯 `serverAuth`）、`shortlived`（7 天，纯 `serverAuth`） |    是（主网需 CCADB 审批）    |
| **Track B（原生主权根）**         | **立即可用**：AI Agent 身份（`PQ-ICCSA`）、微服务零信任 mTLS（SPIFFE）、`dMsg` 加密通信、IoT、Web3 RPC | `tls-client`（纯 `clientAuth`）、`mtls`（双 EKU + `uri` SAN）、`PQ-ICCSA`     | 否（通过 MTC / SDK 离线验证） |

### 2.2 E-RoT PoS-BFT 与双层纯 BME `Gas` 计费

QuantumTrust 已移除 PoW 挖矿能耗损耗，采用 **E-RoT（均衡信任根）服务质押型 PoS-BFT + 纯 BME（燃烧铸造均衡）`Gas`**（主网参考创世供应量 `100M QTN`，详见[协议蓝图 §2](QUANTUMTRUST_BLUEPRINT.zh-CN.md)）：
- **平滑指数发行与 30 天 EMA 销毁回收（不设固定硬顶）**：废除断崖式减半，从 `1.50 QTN/块` 按 30 天步进指数衰减（$T_{1/2} \approx 2.5$ 年）至 **`0.25 QTN/块`**（`3.942M QTN/年`）永续尾部；另按 **`α = 25%` × 30 天 EMA 日销毁量**平滑回收补充安全预算（**75% 永久净销毁**，严格防范自交易刷量套利）。长期供应量由“销毁 vs 低尾部”动态约束。
- **五池 Proof-of-Service 分配（`R_base(h) + burn_recycled(h)`，零直接手续费分成）**：
  - `35%` → L1 PoS 验证者与多视角 dACME 校验节点
  - `40%` → L2 `9-of-13` 门限 / HSM 签名与 `PQ-vetKD` 池
  - `15%` → MTC-CT 归档与独立镜像共签池
  - `7%` → 合规与审计国库池（`TREASURY_POOL`，硬顶 `10%`，用于 Track A WebTrust/ETSI 审计与 HSM）
  - `3%` → PKI 误签保险池（`INSURANCE_POOL`，上限为总供应量 **`5%`**，**超额自动永久销毁**且不计入 EMA）
- **风险对称分层质押与罚没（拒绝 veToken 贿选）**：自质押（`bond`）与委托（`delegate`）仅用于 PoS 共识安全与收益分配，**不赠送免费 `Gas`**。L1 验证 / 委托解押冷却期为 **14 天（`604,800` 块）**，L2 门限-HSM 签名者（`is_l2_signer = true`）解押冷却期为 **28 天（`1,209,600` 块）**。违规节点罚没 `50%` 永久销毁 + `50%` 注入 `INSURANCE_POOL`。

#### 签名能力锚定单跳 `Gas` 与双层零预言机动态汇率

- **账号平等、单向不可逆、单跳转让（`minted_gas` + `received_gas`）**：
  - 协议层**不感知法币/USDC，也不设任何特权赞助代付方（Sponsor）角色**。用户可在交易所用 USDC 买入 `QTN` 后自铸，也可在链下向任意第三方 Sponsor 付法币购买。
  - `tx burn-gas`（`BurnQtnForGas`）**100% 永久销毁 `QTN`** 铸入目标账户的 **`minted_gas`**（支持 `--to <22-b64url>` 直接为他人铸造），永久禁止 `Gas → QTN` 反向兑换。
  - `tx transfer-gas`（`TransferGas`）允许将 **`minted_gas` 单跳转出 1 次**，落入接收方的 **`received_gas`**（仅可消费、不可再转，彻底阻断多跳 DEX/CEX 二级市场）。协商退单时用户可将未用 `minted_gas` 转回给 Sponsor（落入 `sponsor.received_gas` 供其自身或 EAB 网关优先消耗），换号时也可自助迁移。
  - **消费优先级**：所有操作**优先消耗 `received_gas`**，不足再扣 `minted_gas`。
- **零余额防锁死**：`totalGas == 0` 时调用 `tx burn-gas` 会自动内联多铸并消耗 `1 Gas` 作为交易费。
- **双层动态汇率（零法币预言机）**：
  - **下层保留汇率 `r_reserve`**：验证者（有效质押 `> 0`）通过 Passkey 签名交易 `SetReserveGasRateVote`（`tx set-reserve-rate`）投票，按 **BFT 质押加权 50% 中位数**每 24h epoch（`43,200` 块）限幅 **`±12.5%`** 更新（创世 `0.01 QTN/Gas`），彻底防止冷启动跌穿。**已为移动端运维客户端就绪**：运维者可在手机端实时查看 `/chain/status` 与 `/chain/reserve-votes` 并用 FaceID/TouchID 调价，无需 SSH 登录或重启节点进程。
  - **上层 Stock-Flow 存量-流量双压**：每 `1,800` 块（≈ 1 小时）按 $D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$ 对标创世目标产能 `10,000 Gas/h`（单窗口 **`±12.5%`**、铸造上限 **`2×` = `20,000 Gas`**；边界 `[0.0001, 10.0] QTN/Gas` 且永不低于 `r_reserve`）。当全网未消耗 `Gas > 24×` 目标产能时冻结下调并主动叠加存量涨价压力，阻断贴近阈值的静默囤积。

| 操作类型                                                                                                  | `Gas` 消耗 | 创世汇率参考（`0.01 QTN/Gas`） |
| :-------------------------------------------------------------------------------------------------------- | :--------: | :----------------------------: |
| 轻量交易（转账、`burn-gas`、`transfer-gas`、`set-reserve-rate`、质押、委托、轮换/撤销密钥、开户、设守护者） |   **`1`**  |           `0.01 QTN`           |
| MTC 7 天短期证书注册（`shortlived: true`）                                                                 |   **`2`**  |           `0.02 QTN`           |
| MTC 90 天 / `PQ-ICCSA` 注册与轮换                                                                         |   **`5`**  |           `0.05 QTN`           |
| **证书 / ACME / `PQ-ICCSA` 吊销（签发时预付，永不阻断紧急吊销）**                                          |   **`0`**  |           `0.00 QTN`           |
| `PQ-vetKD` 门限机密密钥派生                                                                                |  **`50`**  |           `0.50 QTN`           |
| `9-of-13` 门限 X.509 7 天短期证书（`shortlived` profile）                                                  |  **`80`**  |           `0.80 QTN`           |
| `9-of-13` 门限 X.509 90 天证书（`tls-server` / `tls-client` / `mtls`）                                     | **`120`**  |           `1.20 QTN`           |

- **Web2 零持币模式（EAB Sponsor）**：在 `/acme/new-account` 附带 `externalAccountBinding`（HS256），全部 `Gas` 由 Sponsor 账户扣除或按需即时销毁 `QTN` 铸造（**100% 永久销毁**），终端运维无需持有 `QTN`。

### 2.3 不可逆量子棘轮（`pq_lock`）与防锁死护栏

- 账户可先用经典 **`ES256`（NIST P-256，`COSE -7`）** 注册以兼容现有设备与 ACME 客户端。
- 添加 **`ML-DSA-65`（`COSE -49`，RFC 9964）** 密钥并开启 `pq_lock = true` 后，经典 `ES256` 将**永久禁止**执行**任何**状态变更操作（包括转账、解押、发证、轮换）。
- **防锁死保护（`v0.5.0`）**：
  - `RevokePasskey` 禁止删除账户的**最后一把凭证**；
  - 当 `pq_lock = true` 时，禁止删除**最后一把 `ML-DSA-65` 凭证**；
  - 强烈建议在开启 `pq_lock` 前添加至少 2 把后量子硬件密钥，并通过 `tx set-guardian` 绑定守护者账户。

---

## 3. 节点启动与 HTTPS 反向代理部署

### 3.1 `qtn-core --serve` 参数一览

| 参数                         | 默认值                  | 说明                                                                                                        |
| :--------------------------- | :---------------------- | :---------------------------------------------------------------------------------------------------------- |
| `--bind <IP:PORT>`           | `127.0.0.1:18880`       | 节点 HTTP 监听地址                                                                                          |
| `--public-url <URL>`         | `http://<bind>`         | 反向代理后的对外基础 URL（用于校验 ACME JWS `url` 与生成证书 AIA/CDP）                                      |
| `--http01-port <PORT>`       | `18881`                 | 本地回环 `http-01` 测试端口                                                                                 |
| `--public-http01`            | 关闭                    | 启用真实 DNS 解析 80 端口验证，并**屏蔽所有私网/回环/CGNAT/IPv4 映射 IPv6 地址**（SSRF 防护）               |
| `--dns-resolver <IP:PORT>`   | 未启用                  | 启用 RFC 8555 `dns-01` TXT 查询（如 `1.1.1.1:53` 或本地测试 `127.0.0.1:18853`），解锁泛域名 `*.example.com` |
| `--data-dir <PATH>`          | 内存模式                | 开启原子 CBOR 持久化（`state.cbor`、`devnet_keys.cbor`、`wal/replica-*.wal`）                               |
| `--strict-billing`           | 关闭                    | 关闭 Devnet 新建 ACME 账户自动赠款；要求账户先充值或使用 `EAB` Sponsor                                      |
| `--no-faucet`                | 关闭                    | 禁用 `POST /chain/faucet`                                                                                   |
| `--sponsor-eab <KID:SECRET>` | 内置 `devnet-sponsor-1` | 追加注册自定义 HS256 Sponsor EAB 密钥（可重复传入）                                                         |

> 默认 Devnet 内置一个演示 Sponsor：`kid = devnet-sponsor-1`，`secret = qtn-devnet-sponsor-hmac-secret-v4`（创世预充 `10,000 QTN`）。对外测试网部署时请务必通过 `--sponsor-eab` 配置独立高强度密钥并开启 `--no-faucet`。

### 3.2 前置 HTTPS 反向代理（Caddy 示例）

RFC 8555 要求生产 ACME 端点必须走 HTTPS。节点本身专注明文 HTTP 协议处理，推荐通过 Caddy / Nginx 终结 TLS 并传入 `--public-url`：

```bash
./target/release/qtn-core --serve \
  --bind 127.0.0.1:18880 \
  --public-url https://acme.example.org \
  --public-http01 \
  --dns-resolver 1.1.1.1:53 \
  --data-dir /var/lib/qtn-devnet \
  --strict-billing \
  --no-faucet
```

对应 `Caddyfile`：

```caddyfile
acme.example.org {
    reverse_proxy 127.0.0.1:18880
}
```

---

## 4. ACME v2 证书自动化指南

### 4.1 支持的算法与客户端兼容性

| 项目                    | 支持范围                                                                                                                                         | 说明                                                                                                                                         |
| :---------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| **ACME 账户 JWS**       | `ML-DSA-65`（RFC 9964 `kty: AKP`）、**`ES256`（NIST P-256 `kty: EC`）**                                                                          | 兼容标准 `ES256` ACME 客户端（Certbot / Caddy / Lego 等）；`ES256` 账户可通过 `POST /acme/key-change` 一键升级为 `ML-DSA-65` 并开启 `pqLock` |
| **CSR 公钥算法**        | `ML-DSA-65`（RFC 9881 OID `2.16.840.1.101.3.4.3.18`，参数省略）                                                                                  | 需使用 OpenSSL 4.1+ / `cryptography>=50.0` 生成 `ML-DSA-65` PKCS#10 CSR                                                                      |
| **质询类型**            | `http-01`、`dns-01`（含泛域名 `*.example.com`）                                                                                                  | 泛域名仅开放 `dns-01`；`http-01` 多节点并行校验并要求 **全部 SAN 的重叠法定人数 ≥ 9/13**                                                     |
| **外部账户绑定（EAB）** | `HS256`（RFC 8555 §7.3.4）                                                                                                                       | 绑定后由 Sponsor 账户自动代付并销毁 `QTN`                                                                                                    |
| **X.509 扩展**          | 126-bit 随机序列号、严格 EKU 隔离、**CDP**（`/pki/crl.pem`）、**AIA `caIssuers`**（`/pki/ica.pem`）、内嵌 SMT-CT 证明（`1.3.6.1.4.1.56555.1.1`） | DV 证书自动剥离未验证的 `O`/`C` 字段，拒绝未验证邮箱 SAN                                                                                     |

### 4.2 证书 Profile 选型（`/acme/new-order` 的 `profile` 字段）

| `profile`            |        有效期         | EKU                         | 允许 `uri` SAN | 适用场景                                          |
| :------------------- | :-------------------: | :-------------------------- | :------------: | :------------------------------------------------ |
| `tls-server`（默认） | 90 天（≤ 100 天红线） | 纯 `serverAuth`             |       否       | 标准 HTTPS 服务端                                 |
| `shortlived`         |         7 天          | 纯 `serverAuth`             |       否       | Chrome CQRP 短期证书 + ARI 自动续期               |
| `tls-client`         |         90 天         | 纯 `clientAuth`             |     **是**     | Track B 客户端 / Agent 身份认证                   |
| `mtls`               |         90 天         | `serverAuth` + `clientAuth` |     **是**     | Track B 微服务 / SPIFFE 双向 mTLS（非公共浏览器） |

### 4.3 典型 ACME 流程与动态 ARI

1. **`GET /acme/directory`** 获取端点与支持的 `profiles`、`supportedChallenges`。
2. **`HEAD /acme/new-nonce`** 获取一次性 `Replay-Nonce`。
3. **`POST /acme/new-account`** 使用 `ML-DSA-65` 或 `ES256` JWK 开户（可选附带 `externalAccountBinding`）。
4. **`POST /acme/new-order`** 提交 `identifiers`（`dns` 及 Track B `uri`）与 `profile`。
5. **`POST /acme/authz/{id}`** → 部署 `http-01` 文件（`/.well-known/acme-challenge/{token}` 内容 `{token}.{thumbprint}`）或 `dns-01` TXT 记录（`_acme-challenge.{base_domain}` 内容 `base64url(SHA256(keyAuth))`）→ **`POST /acme/chall/{id}`** 触发 13 节点 dACME 并行核验。
6. **`POST /acme/finalize/{id}`** 提交 `ML-DSA-65` DER CSR；节点自动检查 `Gas` 余额或 EAB Sponsor（`shortlived` 扣 `80 Gas`，其余扣 `120 Gas`）、**自动补充预签名池（永不在第 15 张耗尽）**、执行 `9-of-13` 门限签名、滚动签发新 **MTC 窗口树头** 并返回 `certificate`、`qtnSerialHex`、`qtnAriCertId` 与 `qtnFeeReceipt`。
7. **`GET /acme/renewal-info/{qtnAriCertId}`**（RFC 9773 ARI）：正常证书返回 2/3 生命周期处的建议续期窗口（附 `Retry-After: 21600`）；**一旦证书被吊销，建议窗口立即切换为 `[now, now + 1h]`**。
8. **`POST /acme/key-change`**（RFC 8555 §7.3.5）：通过嵌套内层 JWS 将 `ES256` 账户无损升级至 `ML-DSA-65`（内层 payload 加 `"pqLock": true` 可同步开启不可逆量子棘轮）。

完整可运行的 Python 示例（含 `ML-DSA-65`、`ES256`、`EAB`、`DNS-01` 泛域名、`keyChange`、`mTLS` 与吊销）见 [`scripts/e2e_acme_client.py`](../scripts/e2e_acme_client.py)。

### 4.4 使用 OpenSSL 4.1+ / `qtn-cli` 校验证书

```bash
# 方式 A：使用 qtn-cli 离线校验 ML-DSA-65 签发签名
./target/release/qtn-cli verify cert \
  --cert certs_out/leaf_dmsg.pem \
  --issuer certs_out/ica_apac.pem

# 方式 B：使用 Python cryptography (OpenSSL 4.1+) 执行完整 RFC 9881 + RFC 5280 路径校验
python3 -B scripts/verify_openssl.py

# 下载实时根证书、中间 CA 与 CRL
curl -s http://127.0.0.1:18880/pki/root.pem -o root.pem
curl -s http://127.0.0.1:18880/pki/ica.pem  -o ica.pem
curl -s http://127.0.0.1:18880/pki/crl.pem  -o crl.pem
```

---

## 5. Track B 开发者实战（Agent 身份、mTLS、MTC、PQ-vetKD）

### 5.1 AI Agent `PQ-ICCSA` 身份凭证全生命周期

`PQ-ICCSA` 面向非 `dns:` 命名空间（如 `agent://`、`spiffe://`、`did:qtn:`；保留前缀 `dns:` 强制走 dACME 域名校验），由 `43-of-64` 后量子快速共识平面即时认证：

```bash
# 1. 注册 Agent 身份凭证（自动创建并缓存关联 ACME kid）
./target/release/qtn-cli iccsa register \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/v1" \
  --spki-hash "1111111111111111111111111111111111111111111111111111111111111111"

# 2. 公开查询凭证与 SMT 包含证明
./target/release/qtn-cli iccsa get --uri "agent://planner.dmsg.net/v1"

# 3. 密钥轮换（仅原拥有者账户可调用）
./target/release/qtn-cli iccsa rotate \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/v1" \
  --spki-hash "2222222222222222222222222222222222222222222222222222222222222222"

# 4. 吊销凭证（滚动更新 MTC 树头）
./target/release/qtn-cli iccsa revoke \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/v1" \
  --reason 1
```

### 5.2 实时滚动 MTC 树头与离线验证（支持规范 CBOR）

每次证书签发、吊销或 `PQ-ICCSA` 变更，节点都会自动递增 `window_id` 并由 `11-of-16` Root 委员会 + 2 个独立镜像见证者共签新的 `SignedMtcTreeHead`：

```bash
# 拉取最新 MTC 窗口树头（含根公钥与镜像见证者公钥）
./target/release/qtn-cli mtc tree-head --out ./tree_head.json
# 若只需纯 RFC 8949 规范 CBOR 字节流（加 --cbor 或 HTTP ?format=cbor）
./target/release/qtn-cli mtc tree-head --cbor --out ./tree_head.cbor

# 为指定证书序列号导出 CBOR 格式握手包含证明包
./target/release/qtn-cli mtc bundle --serial <SERIAL_HEX> --cbor --out ./bundle.cbor

# 依赖方完全离线校验（验证根签名、>=2 镜像共签、未篡改过期高度与 SMT 证明）
./target/release/qtn-cli verify mtc \
  --tree-head ./tree_head.json \
  --bundle ./bundle.cbor \
  --min-cosigs 2
```

### 5.3 `PQ-vetKD` ZK 绑定门限机密加解密

每个密文附带 Fiat-Shamir 短向量 MLWE 零知识证明（`CiphertextZkProof`），绑定至 `(rho_ibe, scope, identity, u, v, payload)`；13 个 P2P 副本在释放任何部分解密份额前**各自独立校验 ZK 证明**，网关零密钥分片，解密结果用客户端临时传输公钥（`tpk`）端到端盲化：

```bash
# 1. 本地加密（自动拉取 /pki/vetkd/mpk 并生成 ZK 证明；作用域强制锁定 sys:vetkd::acme-gateway）
./target/release/qtn-cli vetkd encrypt \
  --key ./alice.json \
  --suffix "vault-2026" \
  --message "top-secret-api-token" \
  --out ./vault.ct.json

# 2. JWS 鉴权向 9-of-13 副本请求传输盲化份额并在本地明文恢复（消耗 50 Gas）
./target/release/qtn-cli vetkd derive \
  --key ./alice.json \
  --ct ./vault.ct.json
```

> 紧凑传输体积参考：单密文（含 ZK 证明）约 `48.5 KB`，聚合盲化份额 `18,304 B`。

---

## 6. `qtn-cli` 命令行与 Passkey 账户手册

全局参数：`--url <URL>`（默认 `http://127.0.0.1:18880`）。所有私钥文件在 Unix 系统上自动以 `0600` 权限落盘，并内含 RFC 9052 / RFC 9964 标准 `COSE_Key` CBOR 十六进制编码。

| 命令                  | 用途                                       | 关键参数                                                                                             |
| :-------------------- | :----------------------------------------- | :--------------------------------------------------------------------------------------------------- |
| `keygen`              | 生成 `ML-DSA-65` 或 `ES256` 密钥文件               | `--alg mldsa65\|es256 --out <file> [--cred-id <id>] [--prefix/--suffix <pat>]`                       |
| `status`              | 查看链高度、E-RoT 发行/销毁、五池余额与 P2P 在线数 | `[--url <url>]`                                                                                      |
| `reserve-votes`       | 查看验证者 `r_reserve` 投票明细与质押加权中位数    | `[--url <url>]`                                                                                      |
| `faucet`              | Devnet 注册或充值账户                      | `--key <file> [--liquid 100] [--bond 20] [--gas 0] [--pq-lock]`                                      |
| `account`             | 查询 `QTN`/`Gas` 余额、nonce、委托与密钥   | `--key <file>` 或 `--id <22-b64url>`（支持 `--id=-xxx`）                                             |
| `vanity`              | 多线程零私钥并行挖取靓号 `AccountId`       | `--key <file>` 或 `--alg <alg> --pubkey <hex>`，配 `--prefix/--suffix [--ignore-case] [--threads N]` |
| `blocks`              | 分页查询已终局区块摘要                     | `[--from 0] [--limit 20]`                                                                            |
| `audit-smt`           | 导出透明日志全量 SMT 记录与吊销日期        | `[--url <url>]`                                                                                      |
| `tx burn-gas`         | 单向销毁 `QTN` 铸造 `minted_gas`（支持代充）       | `--key <f> --gas <UNITS> [--to <22-b64url>] [--max-qtn <QTN>] [--slippage-bps 1250] [--cbor]`        |
| `tx transfer-gas`     | 单跳转让 `minted_gas → received_gas`               | `--key <f> --to <22-b64url> --gas <UNITS> [--cbor]`                                                  |
| `tx set-reserve-rate` | 验证者 Passkey 投票调整下周期 `r_reserve`          | `--key <f> --rate <QTN> [--cbor]`（免 SSH/免重启，适配手机运维客户端）                               |
| `tx transfer`         | 转账 `QTN`                                         | `--key <f> --to <22-b64url> --amount <QTN> [--cbor]`                                                 |
| `tx bond`             | 追加 PoS 自质押（担保共识，不赠送 `Gas`）          | `--key <f> --amount <QTN> [--cbor]`                                                                  |
| `tx unbond`           | 发起解押（L1 14 天 / L2 签名者 28 天冷却期）       | `--key <f> --amount <QTN> [--cbor]`                                                                  |
| `tx claim`            | 领取冷却期届满的解押 `QTN`                         | `--key <f> [--cbor]`                                                                                 |
| `tx delegate`         | 委托质押给 L1 验证者账户                           | `--key <f> --validator <22-b64url> --amount <QTN> [--cbor]`                                          |
| `tx undelegate`       | 取消委托（进入 14 天冷却期）                       | `--key <f> --validator <22-b64url> --amount <QTN> [--cbor]`                                          |
| `tx add-key`          | 添加备用 Passkey（可选开启 `pq_lock`）             | `--key <f> --new-key <f2> [--enable-pq-lock] [--cbor]`                                               |
| `tx revoke-key`       | 撤销丢失/泄露的凭证（带防锁死检查）                | `--key <f> --cred-id <id> [--cbor]`                                                                  |
| `tx set-guardian`     | 设置或清除恢复守护者账户                           | `--key <f> --guardian <22-b64url\|none> [--cbor]`                                                    |
| `tx register-account` | 用自有余额赞助新开链上账户（零增发，自动附 PoP）   | `--key <f> --new-key <f2> [--bond <QTN>] [--liquid <QTN>] [--pq-lock] [--cbor]`                      |
| `iccsa`               | `register` / `rotate` / `get` / `revoke`   | 见 [§5.1](#51-ai-agent-pq-iccsa-身份凭证全生命周期)                                                  |
| `mtc`                 | `tree-head` / `bundle`（支持 `--cbor`）    | 见 [§5.2](#52-实时滚动-mtc-树头与离线验证支持规范-cbor)                                              |
| `vetkd`               | `encrypt` / `derive`                       | 见 [§5.3](#53-pq-vetkd-zk-绑定门限机密加解密)                                                        |
| `verify`              | `cert` / `mtc` 离线密码学校验              | `--cert`/`--issuer` 或 `--tree-head`/`--bundle`                                                      |

> **浏览器 WebAuthn 与手机运维客户端说明**：`POST /chain/tx` 当前验证标准 RFC 9052 `COSE_Sign1` 直接包裹 `SignedPasskeyTx::signing_digest()`（`external_aad = "QTN-COSE-TX-V5|" || chain_id || sender || nonce`）。对接真实浏览器或移动端 Passkey `navigator.credentials.get()`（如手机端免 SSH 调整 `r_reserve`）时，前端需在未来 WebAuthn 包装器中把 `signing_digest()` 填入 `challenge`，由链端增加 `authenticatorData || SHA256(clientDataJSON)` 验证分支。

---

## 7. 持久化存储、监控运维与原型边界

### 7.1 `--data-dir` 目录结构

```text
<data-dir>/
├── devnet_keys.cbor      # 权限 0600；单机 Devnet 32B 确定性创世种子（严禁用于生产！）
├── state.cbor            # 原子写入（.tmp + fsync + rename）的 RFC 8949 规范 CBOR 全量快照
└── wal/
    ├── replica-1.wal     # 每副本独立 fsync 追加墓碑日志（B:<bundle_id> / V:<vetkd_session>）
    ├── ...
    └── replica-13.wal
```

- 重启时，节点先读取 `state.cbor` 并重建/校验 256 层 SMT-CT 根哈希；13 个副本各自加载 `wal/replica-*.wal`，**严格拒绝任何已消耗的 `bundle_id` 或 `vetkd_session_id` 重放或覆盖**，随后从 `next_bundle_id` 起用 OS CSPRNG 自动补充新鲜预签名包。
- `qtn-cli` 当前内置轻量 HTTP 客户端仅支持明文 `http://`；生产反代 `https://` 下可使用 `curl` 或本地 TLS 隧道。

### 7.2 Prometheus 监控指标（`GET /metrics`）

| 指标名                                                                           | 类型            | 含义                                               |
| :------------------------------------------------------------------------------- | :-------------- | :------------------------------------------------- |
| `qtn_block_height`                                                               | gauge           | 当前已终局 PoS-BFT 区块高度                        |
| `qtn_mtc_window_id`                                                              | gauge           | 当前滚动 `SignedMtcTreeHead` 窗口 ID               |
| `qtn_active_certificates` / `qtn_revoked_certificates`                           | gauge           | 活跃 / 已吊销 SMT-CT 记录数                        |
| `qtn_presig_bundles_available`                                                   | gauge           | 当前可用 `9-of-13` 预签名包数量（低于 2 自动补池） |
| `qtn_presig_refills_total`                                                       | counter         | 累计自动补充预签名包数量                           |
| `qtn_total_supply_uqtn` / `qtn_active_stake_uqtn`                                | gauge           | 总供应量 / 活跃质押+委托量（`uQTN`）               |
| `qtn_cumulative_burned_uqtn`                                                     | counter         | 累计永久销毁量（`uQTN`）                           |
| `qtn_gas_mint_rate_uqtn` / `qtn_gas_reserve_rate_uqtn`                           | gauge           | 当前 `QTN→Gas` 汇率 / BFT 验证者保留底价 `r_reserve` |
| `qtn_base_block_reward_uqtn` / `qtn_burn_recycled_per_block_uqtn`                | gauge           | 当前平滑基础块奖励 / 30d EMA 每块销毁回收奖励        |
| `qtn_ema_daily_burned_uqtn` / `qtn_gas_supply_total`                             | gauge           | 30 天 EMA 日销毁量（`uQTN`）/ 全网未消耗 `Gas` 总量  |
| `qtn_gas_minted_total` / `qtn_gas_consumed_total`                                | counter         | 累计铸造 / 累计消耗 `Gas` 总量                     |
| `qtn_accounts_total` / `qtn_http_requests_total`                                 | gauge / counter | 链上账户数 / HTTP 请求总数                         |
| `qtn_certs_issued_total` / `qtn_certs_revoked_total` / `qtn_vetkd_derived_total` | counter         | 签发 / 吊销 / `vetKD` 派生计数                     |

### 7.3 原型边界与主网路线图

以下能力在 `v0.5.0` 中**尚未达到生产标准**，将在后续版本推进：
1. **多主机真分布式网络**：当前 13 个副本与 64 验证者快速平面运行在同一进程内；主网需接入 Malachite / CometBFT BFT 引擎与独立进程/跨机部署。
2. **交互式分布式 MPC DKG & 离线截断**：当前模 9 / 模 `2γ₁` 与 `HighBits(A*y)` 预处理采用理想模型单机仿真；主网需替换为恶意安全 MPC 协议。
3. **P2P 传输层加密**：TCP RPC 已有 `ML-DSA-65` `COSE_Sign1` 鉴权与防重放，但载荷为明文 CBOR；主网需包裹 mTLS / `X25519MLKEM768`。
4. **HSM 与公共根库（Track A）**：需集成 PKCS#11 / KMIP FIPS 140-3 Level 3 HSM、多 ASN DNS **`CAA` 校验**、**`TLS-ALPN-01`**、IETF PLANTS 追加型稠密默克尔树与 WebTrust / ETSI 审计。
5. **可编程 `PQ-vetKD` 与 IBE 陷门**：升级至可自定义访问控制策略（Wasm/Move 合约）及第二阶段 MP12 陷门采样（Amber/BCHK+，`ePrint 2026/021`）。
6. **守护者恢复执行与浏览器 WebAuthn**：已支持设置 `guardian_account`，待补齐时间锁多签恢复执行交易与 `clientDataJSON` 校验；补齐 Rust / TS / Python 独立轻客户端 SDK。
