/* QuantumTrust Network — Static Landing Page Interactions
 * Zero external runtime dependencies.
 * Implements:
 * - Bilingual EN / ZH-CN i18n switcher (?lang=, localStorage, navigator.language)
 * - Live UTC countdown to Chrome 164+ ECDSA P-256 CA sunset (2027-03-15)
 * - Interactive 11-of-16 Quorum Q threshold lattice (4x4, f = 5)
 * - RFC 8659 DNS CAA record builder + Invoker Commands copy buttons with fallback
 * - Accessible tabs (focusgroup + hidden="until-found" + beforematch + keyboard fallback)
 * - Tactile pq_lock one-way upgrade ratchet demo
 * - Pure-integer BigInt E-RoT burn-and-mint + five-pool simulator
 */

(() => {
  'use strict';

  const CANONICAL_QUORUM = [
    1, 1, 1, 0,
    1, 0, 0, 1,
    1, 0, 2, 1,
    0, 1, 1, 2,
  ];
  const QUORUM_THRESHOLD = 11;
  const PERPETUAL_TAIL_YEAR_QTN = 3_942_000n; // 0.25 QTN/block * 15,768,000 blocks/yr
  const DAYS_PER_YEAR = 365n;

  const I18N = {
    en: {
      pageTitle: 'QuantumTrust Network | Sovereign Post-Quantum PKI & Key-Derivation Chain',
      skip: 'Skip to content',
      'nav.arch': 'Dual Roots',
      'nav.crypto': 'Cryptography',
      'nav.econ': 'Economics',
      'nav.roadmap': 'Roadmap',
      'nav.menu': 'Menu',
      'nav.close': 'Close',
      'cta.devnet': 'Run Devnet',
      'cta.blueprint': 'Read Blueprint',
      'hero.sub': 'A sovereign post-quantum PKI and key-derivation chain. Standard ACME v2, threshold ML-DSA-65, and pure burn-and-mint Gas.',
      'hero.axis': '4×4 LATTICE · y = x',
      'hero.prompt': 'Toggle any share offline',
      'hero.plateDesc': 'Genesis root uses 11-of-16 threshold ML-DSA-65. Keep at least 11 active to reach finality (fault tolerance f = 5).',
      'hero.reset': 'Reset Q (11/16)',
      'hero.drop': 'Drop 1 share',
      'spec.org': 'O=QuantumTrust Authority · Devnet Prototype',
      'spec.alg': 'ALGORITHM',
      'spec.eku': 'EKU ISOLATION',
      'spec.slot': 'FINALITY SLOT',
      'spec.status': 'SIGNING STATE',
      'caa.label': 'Authorize your domain (RFC 8659)',
      'caa.recordLabel': 'DNS CAA record (checked within 8 h of finalize)',
      'caa.wild': 'Wildcard (issuewild)',
      'caa.standards': 'WIRE & PKI STANDARDS',
      'btn.copy': 'Copy',
      'btn.copied': 'Copied',
      'btn.copyFail': 'Copy failed',
      'arch.title': 'Two trust roots on one consensus chain',
      'arch.lead': 'Browser root programs take years of audits. QuantumTrust ships a sovereign machine-identity root immediately while advancing public WebPKI compliance in parallel.',
      'arch.caption': 'Left channel: Track A public WebPKI compliance root. Right channel: Track B sovereign native root. Shared PoS-BFT finality substrate.',
      'arch.tabB': 'Track B · Sovereign Root',
      'arch.tabA': 'Track A · Public WebPKI',
      'arch.bSummary': 'Launches first to generate sustainable fee demand without waiting for CCADB approval. Built for autonomous AI agents, multi-cloud mTLS, encrypted messaging, IoT fleets, and confidential key derivation.',
      'arch.aSummary': 'Engineered for Chrome 2027 CQRP, Mozilla, and Apple root inclusion. Enforces strict EKU isolation, sub-100-day inclusive validity, and independent third-party log mirror cosignatures.',
      'arch.relying': 'RELYING PARTIES',
      'arch.custody': 'KEY CUSTODY',
      'arch.verify': 'VERIFICATION',
      'arch.extra': 'CONFIDENTIAL PRIMITIVE',
      'arch.format': 'CERTIFICATE FORMAT',
      'arch.revocation': 'REVOCATION INFRA',
      'arch.bRelying': 'AI Agent networks (PQ-ICCSA), service meshes, dMsg, Web3 RPC nodes.',
      'arch.bCustody': 'Threshold 9-of-13 / 11-of-16 ML-DSA-65 backed by staked QTN slashing.',
      'arch.bVerify': 'Offline light-client check of 43-of-64 NTT finality plus compact SMT proof.',
      'arch.bExtra': 'PQ-vetKD: 9-of-13 ZK-verified MLWE-KEM with no single decryption point.',
      'arch.aRelying': 'Public browsers (Chrome 164+ CQRS), TLS endpoints, standard ACME clients.',
      'arch.aCustody': 'QuantumTrust Authority foundation with off-the-shelf FIPS 140-3 Level 3 HSM t-of-n cosigning.',
      'arch.aFormat': 'IETF PLANTS dense Merkle Tree Certificates (7d short-lived + ARI) and RFC 9881 X.509 fallback.',
      'arch.aRevocation': 'ICA CRL (/pki/crl.pem) plus Root-signed ICA CRL (/pki/root-crl.pem), monotonic cRLNumber.',
      'crypto.title': 'Discrete lattice cryptography, verified end to end',
      'crypto.lead': 'Every signature, blinding factor, proof, and consensus calculation runs in checked integer arithmetic over zero-dependency Rust.',
      'crypto.plateTitle': '11-of-16 Threshold ML-DSA-65',
      'crypto.plateMeta': '6×6 full-rank Pedersen blinding · ker(Bᵀ) = {0}',
      'crypto.lockTitle': 'Irreversible pq_lock ratchet',
      'crypto.lockDesc': 'Start with classical ES256 passkeys or ACME accounts, rotate via keyChange to ML-DSA-65, and engage pq_lock. Once enabled, classical COSE -7 is permanently rejected across every state-mutating route.',
      'crypto.lockPolicy': 'ACCOUNT AUTH POLICY',
      'crypto.lockIdle': 'Select ML-DSA-65 to engage lock.',
      'crypto.lockEngaged': 'Locked to ML-DSA-65. Try clicking ES256.',
      'crypto.lockRejected': 'REJECTED: pq_lock blocks classical ES256.',
      'crypto.lockReset': 'Reset demo',
      'crypto.smtTitle': 'Logarithmic SMT proof footprint',
      'crypto.smtDesc': '256-level SHA3-256 Sparse Merkle CT tree (110 B fixed header plus 32 B per non-empty sibling). Verified prototype sizes from the protocol blueprint:',
      'crypto.smtAxis': 'ACTIVE CERTIFICATES (LOG SCALE)',
      'crypto.paramsTitle': 'Core protocol primitives',
      'crypto.paramsDesc': 'Single source of truth inside the ledger. Every gateway mutation seals as a typed SystemOp and replays deterministically into the V7 state root.',
      'crypto.p1': 'Exact U[-4, 4] mod-9 sum with w₁-only truncation and rejected-slot zeroize.',
      'crypto.p2': '52-bit prime Q_C = 2⁵² − 4095 with strict domain-separated challenges.',
      'crypto.p3': 'Each replica verifies a Fiat-Shamir MLWE proof before releasing any share.',
      'crypto.p4': 'Derived from proposer block_entropy, exceeding CA/B BR 64-bit floor.',
      'econ.title': 'E-RoT pure burn-and-mint economics',
      'econ.lead': 'No staking free quotas, no fiat oracle, and no reverse Gas redemption. Simulate steady-state QTN burn, EMA recycling, and five-pool rewards below.',
      'econ.slMtc': 'Daily MTC 7-day certs',
      'econ.costMtc': '2 Gas per cert · IETF PLANTS / CQRP short-lived',
      'econ.slX509': 'Daily X.509 90-day certs',
      'econ.costX509': '120 Gas per cert · RFC 9881 threshold ML-DSA-65',
      'econ.slVetkd': 'Daily PQ-vetKD derivations',
      'econ.costVetkd': '50 Gas per derivation · zero single-point KMS',
      'econ.slRate': 'Assumed mint rate (QTN / 1,000 Gas)',
      'econ.costRate': 'Dual-layer controller: r_reserve floor + 1h Stock-Flow',
      'econ.preEarly': 'Early Network',
      'econ.preBal': 'Exact Equilibrium',
      'econ.preScale': '50M Burn Scale',
      'econ.kpiBurn': 'ANNUAL QTN BURNED (100%)',
      'econ.kpiDelta': 'NET ANNUAL SUPPLY DELTA',
      'econ.kpiNetBurn': 'PERMANENT NET BURN (75%)',
      'econ.kpiNetSub': 'Self-burn attacks always lose QTN',
      'econ.kpiBudget': 'NODE SECURITY BUDGET / YR',
      'econ.poolsTitle': 'FIVE-POOL PROOF-OF-SERVICE SPLIT (PERPETUAL TAIL BASELINE)',
      'pool.val': 'L1 Validators',
      'pool.sig': 'L2 Signers',
      'pool.arc': 'MTC Archive',
      'pool.tre': 'Treasury',
      'pool.ins': 'Insurance*',
      'econ.insNote': '*Insurance excess above 5% supply auto-burns (excluded from EMA).',
      'qs.title': 'Run a persistent Devnet in 60 seconds',
      'qs.lead': 'Build two Rust workspace binaries (qtn-core and qtn-cli) with atomic CBOR persistence, 39 HTTP routes, and standard ACME v2.',
      'qs.tabBuild': '1. Build & Test',
      'qs.tabNode': '2. Start Node',
      'qs.tabCli': '3. Keygen & Burn Gas',
      'qs.tabProof': '4. Verify Proof',
      'road.title': 'Honest prototype boundary',
      'road.lead': 'Cryptographic trust starts with refusing to overclaim. Today qtn-core is a single-host persistent Devnet prototype, not for production custody.',
      'road.shippedTag': 'VERIFIED IN DEVNET v0.5.0',
      'road.gatesTag': 'MAINNET PRODUCTION GATES',
      'road.s1t': 'Full ACME v2 & WebPKI loop',
      'road.s1d': 'ML-DSA-65 and ES256 accounts, HTTP-01 with SSRF guard, DNS-01 wildcards, keyChange + pqLock, RFC 8659 CAA, dynamic ARI, and Root-signed ICA CRL.',
      'road.s2t': 'Block-sealed SystemOps & V7 replay',
      'road.s2d': 'Every ledger mutation writes through a finalized block. replay_block reproduces state roots end to end with light-client account proofs.',
      'road.s3t': 'Atomic CBOR & WAL persistence',
      'road.s3d': 'Integer-keyed RFC 8949 snapshots (state.cbor), 0600 devnet key storage, and per-replica fsynced tombstone logs surviving cold restarts.',
      'road.s4t': 'Automated verification suites',
      'road.s4d': '48 release workspace tests, 39 HTTP routes, independent OpenSSL 4.1+ X.509/CRL checker, and 16-stage live E2E test runner.',
      'road.g1t': 'Multi-host BFT consensus',
      'road.g1d': 'Replace single-host cluster daemon with geographically distributed Malachite / CometBFT networking and encrypted mTLS / X25519MLKEM768 transport.',
      'road.g2t': 'Malicious-secure interactive MPC DKG',
      'road.g2d': 'Replace the in-process trusted dealer with verifiable threshold key generation, binding blinding commitments, and identifiable abort.',
      'road.g3t': 'Multi-vantage CAA & domain validation',
      'road.g3d': 'Upgrade single-vantage DNS checking to multi-ASN consensus validation compliant with CA/B Forum MPIC requirements.',
      'road.g4t': 'FIPS 140-3 Level 3 HSM & formal proofs',
      'road.g4d': 'Integrate certified HSM cosigning for Track A, WebTrust/ETSI audits, dense PLANTS MTC storage, and ROS/vetKD formal security proofs.',
      'foot.github': 'GitHub',
      'foot.api': 'API Reference (39)',
      'foot.guide': 'User Guide',
      'foot.acct': 'AccountId Spec',
      'foot.brand': 'Brand Kit',
    },
    zh: {
      pageTitle: 'QuantumTrust Network | 主权后量子 PKI 与机密密钥派生公链',
      skip: '跳至正文',
      'nav.arch': '双轨根',
      'nav.crypto': '密码学栈',
      'nav.econ': '经济模型',
      'nav.roadmap': '路线图',
      'nav.menu': '菜单',
      'nav.close': '关闭',
      'cta.devnet': '启动 Devnet',
      'cta.blueprint': '阅读蓝图',
      'hero.sub': '经济自持续的主权后量子 PKI 与机密密钥派生公链。原生支持标准 ACME v2、门限 ML-DSA-65 与纯 BME 单跳 Gas。',
      'hero.axis': '4×4 整数格 · y = x 对称',
      'hero.prompt': '点击任意格点模拟节点离线',
      'hero.plateDesc': '创世根采用 11-of-16 门限 ML-DSA-65。保持至少 11 份额在线即可完成终局签名（拜占庭容错 f = 5）。',
      'hero.reset': '恢复标准 Q (11/16)',
      'hero.drop': '离线 1 份额',
      'spec.org': 'O=QuantumTrust Authority · 本地测试网原型',
      'spec.alg': '签名算法',
      'spec.eku': 'EKU 隔离',
      'spec.slot': '终局槽位',
      'spec.status': '签发状态',
      'caa.label': '授权你的域名 (RFC 8659)',
      'caa.recordLabel': 'DNS CAA 记录（finalize 前 8 小时内强制核验）',
      'caa.wild': '泛域名 (issuewild)',
      'caa.standards': '协议编码与 PKI 标准',
      'btn.copy': '复制',
      'btn.copied': '已复制',
      'btn.copyFail': '复制失败',
      'arch.title': '同一共识链上的双轨并行信任根',
      'arch.lead': '公共浏览器根库审核通常耗时数年。QuantumTrust 优先上线主权机器身份根创收，同步推进 WebPKI 合规准入。',
      'arch.caption': '左轨：Track A 公共 WebPKI 合规根。右轨：Track B 主权原生根。底层共享 PoS-BFT 终局账本。',
      'arch.tabB': 'Track B · 原生主权根',
      'arch.tabA': 'Track A · 公共 WebPKI',
      'arch.bSummary': '无需等待 CCADB 审批即可上线并形成真实付费闭环。专为 AI Agent 网络、多云零信任 mTLS、端到端加密通信、IoT 与去中心化机密派生打造。',
      'arch.aSummary': '对齐 Chrome 2027 CQRP、Mozilla 与 Apple 根库标准。强制纯 EKU 隔离、不超过 100 天含首尾有效期，以及独立第三方透明日志镜像共签。',
      'arch.relying': '目标依赖方',
      'arch.custody': '私钥托管方式',
      'arch.verify': '客户端校验',
      'arch.extra': '机密计算原语',
      'arch.format': '证书格式',
      'arch.revocation': '吊销基础设施',
      'arch.bRelying': 'AI Agent 身份凭证 (PQ-ICCSA)、服务网格、dMsg 与 Web3 RPC 节点。',
      'arch.bCustody': '去中心化 9-of-13 / 11-of-16 门限 ML-DSA-65，由高额 QTN 质押罚没担保。',
      'arch.bVerify': '轻客户端离线校验 43-of-64 NTT 终局签名与紧凑 SMT 包含证明。',
      'arch.bExtra': 'PQ-vetKD：9-of-13 副本端 ZK 校验的 MLWE-KEM，彻底消除单点解密风险。',
      'arch.aRelying': '公共浏览器 (Chrome 164+ CQRS)、TLS 服务端与标准 ACME 客户端。',
      'arch.aCustody': 'QuantumTrust Authority 非营利基金会 + 现成 FIPS 140-3 Level 3 HSM 共签。',
      'arch.aFormat': 'IETF PLANTS 稠密默克尔树证书 (7 天短期 + ARI) 与 RFC 9881 X.509 回退。',
      'arch.aRevocation': 'ICA CRL (/pki/crl.pem) 与根签发的 ICA CRL (/pki/root-crl.pem)，单调 cRLNumber。',
      'crypto.title': '端到端可验证的离散格密码学',
      'crypto.lead': '全部签名、盲化矩阵、证明校验与共识算术均以纯 Rust 溢出检查整数实现，共识层零浮点数。',
      'crypto.plateTitle': '11-of-16 门限 ML-DSA-65',
      'crypto.plateMeta': '6×6 满秩 Pedersen 盲化 · ker(Bᵀ) = {0}',
      'crypto.lockTitle': '不可逆 pq_lock 单向棘轮',
      'crypto.lockDesc': '支持从古典 ES256 Passkey 或 ACME 账户平滑起步，经 keyChange 轮换为 ML-DSA-65 并开启 pq_lock。一旦锁定，全链状态变更路径永久拒绝 COSE -7。',
      'crypto.lockPolicy': '账户鉴权策略',
      'crypto.lockIdle': '点击右侧体验不可逆后量子锁定。',
      'crypto.lockEngaged': '已锁定 ML-DSA-65。现在试着点击 ES256。',
      'crypto.lockRejected': '已拒绝：pq_lock 禁止回退古典 ES256。',
      'crypto.lockReset': '重置演示',
      'crypto.smtTitle': '对数级 SMT 证明体积',
      'crypto.smtDesc': '256 层 SHA3-256 稀疏默克尔 CT 树（110 B 固定头 + 每非空兄弟 32 B）。以下为协议蓝图实测体积估算：',
      'crypto.smtAxis': '活跃证书规模（对数刻度）',
      'crypto.paramsTitle': '核心协议安全参数',
      'crypto.paramsDesc': '账本为唯一权威真相源。所有网关变更均封装为带类型的 SystemOp 写入区块，可从父状态逐块重放复现 V7 状态根。',
      'crypto.p1': '精确 U[-4, 4] 模 9 求和，仅导出 w₁ 截断值，被拒槽位立即 zeroize 清零。',
      'crypto.p2': '52-bit 素数 Q_C = 2⁵² − 4095，区块终局与 SMT 根认证严格域隔离。',
      'crypto.p3': '每个副本在释放解密份额前强制校验 Fiat-Shamir 短向量 MLWE 证明。',
      'crypto.p4': '由出块者 block_entropy 派生，远超 CA/B BR 64-bit 序列号熵值下限。',
      'econ.title': 'E-RoT 纯 BME 销毁铸造经济模型',
      'econ.lead': '无质押免费额度、无外部法币预言机、无 Gas 反向赎回。拖动滑块实时推演 QTN 净销毁、EMA 回收与五池收益。',
      'econ.slMtc': '日均 MTC 7 天短期证书',
      'econ.costMtc': '2 Gas / 张 · IETF PLANTS / CQRP 短期证书',
      'econ.slX509': '日均 X.509 90 天证书',
      'econ.costX509': '120 Gas / 张 · RFC 9881 门限 ML-DSA-65',
      'econ.slVetkd': '日均 PQ-vetKD 密钥派生',
      'econ.costVetkd': '50 Gas / 次 · 无单点风险机密派生',
      'econ.slRate': '假设铸造汇率 (QTN / 1,000 Gas)',
      'econ.costRate': '双层控制器：r_reserve 验证者底价 + 1h Stock-Flow',
      'econ.preEarly': '早期冷启动',
      'econ.preBal': '精确零通胀均衡',
      'econ.preScale': '50M 销毁规模',
      'econ.kpiBurn': '年销毁 QTN 总量 (100%)',
      'econ.kpiDelta': '年净供应量变化',
      'econ.kpiNetBurn': '永久净销毁量 (75%)',
      'econ.kpiNetSub': '自交易刷量销毁恒定净亏损',
      'econ.kpiBudget': '全网节点年安全预算',
      'econ.poolsTitle': '五池 Proof-of-Service 分配（永续尾部基准）',
      'pool.val': 'L1 验证者',
      'pool.sig': 'L2 签名者',
      'pool.arc': 'MTC 归档镜像',
      'pool.tre': '合规国库',
      'pool.ins': '误签保险*',
      'econ.insNote': '*保险池超出总供应量 5% 的部分自动永久销毁（不计入 EMA 回收）。',
      'qs.title': '60 秒启动本地持久化 Devnet',
      'qs.lead': '编译 qtn-core 与 qtn-cli 两个 Rust 工作区二进制，开箱即用原子 CBOR 持久化、39 个 HTTP 路由与标准 ACME v2。',
      'qs.tabBuild': '1. 编译与测试',
      'qs.tabNode': '2. 启动节点',
      'qs.tabCli': '3. 生成密钥与铸 Gas',
      'qs.tabProof': '4. 校验轻客户端证明',
      'road.title': '诚实的原型边界与主网门禁',
      'road.lead': '密码学信任始于拒绝夸大宣传。当前 qtn-core 为单机持久化本地测试网原型，严禁用于生产环境或托管真实资产。',
      'road.shippedTag': 'DEVNET v0.5.0 已验证实现',
      'road.gatesTag': '主网上线前置门禁',
      'road.s1t': '完整 ACME v2 与 WebPKI 闭环',
      'road.s1d': '支持 ML-DSA-65 与 ES256 账户、带 SSRF 屏蔽的 HTTP-01、DNS-01 泛域名、keyChange + pqLock、RFC 8659 CAA、动态 ARI 与根签发 ICA CRL。',
      'road.s2t': '区块封装 SystemOps 与 V7 重放',
      'road.s2d': '所有账本变更均通过终局区块落盘。replay_block 可端到端复现 V7 状态根，并支持轻客户端账户包含证明。',
      'road.s3t': '原子 CBOR 快照与 WAL 墓碑日志',
      'road.s3d': '整数键规范 RFC 8949 快照 (state.cbor)、0600 权限测试网密钥与每副本 fsync 防重放墓碑日志，支持冷重启恢复。',
      'road.s4t': '全链路自动化验证套件',
      'road.s4d': '48 项 release 工作区测试、39 个 HTTP 端点、独立 OpenSSL 4.1+ X.509/CRL 验证器与 16 阶段实机 E2E 套件。',
      'road.g1t': '多主机分布式 BFT 共识',
      'road.g1d': '将单机守护进程升级为跨地域 Malachite / CometBFT 网络，并接入 mTLS / X25519MLKEM768 加密传输层。',
      'road.g2t': '抗恶意参与方交互式 MPC DKG',
      'road.g2d': '替换当前进程内可信发牌方，实现可验证门限密钥生成、绑定性盲化承诺与可识别中止 (identifiable abort)。',
      'road.g3t': '多视点 CAA 与域名控制权核验',
      'road.g3d': '将单视点 DNS 校验升级为多 ASN 共识验证，满足 CA/B Forum MPIC 多视角签发规范。',
      'road.g4t': 'FIPS 140-3 Level 3 HSM 与形式化证明',
      'road.g4d': '集成认证 HSM 共签与 WebTrust/ETSI 审计，迁移至稠密 PLANTS MTC 存储，补全 ROS 与 vetKD 噪声淹没证明。',
      'foot.github': 'GitHub 仓库',
      'foot.api': 'API 参考 (39)',
      'foot.guide': '用户指南',
      'foot.acct': 'AccountId 规范',
      'foot.brand': '品牌资产',
    },
  };

  let currentLang = detectInitialLang();
  let quorumState = [...CANONICAL_QUORUM];
  let pqLocked = false;
  let lastAnnouncedCopyMsg = '';
  const copyTimers = new WeakMap();

  function detectInitialLang() {
    const param = new URLSearchParams(window.location.search).get('lang');
    if (param === 'zh' || param === 'en') return param;
    try {
      const saved = window.localStorage.getItem('qtn_lang');
      if (saved === 'zh' || saved === 'en') return saved;
    } catch {
      // ignore storage failure in private browsing
    }
    return (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  }

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function formatInt(n) {
    return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  function formatCompactQtn(n) {
    const abs = n < 0n ? -n : n;
    const sign = n < 0n ? '-' : '';
    if (abs >= 1_000_000n) {
      const whole = abs / 1_000_000n;
      const hundredths = ((abs % 1_000_000n) * 100n + 500_000n) / 1_000_000n;
      if (hundredths === 100n) return `${sign}${whole + 1n}.00M QTN`;
      return `${sign}${whole}.${hundredths.toString().padStart(2, '0')}M QTN`;
    }
    if (abs >= 1_000n) {
      const whole = abs / 1_000n;
      const tenths = ((abs % 1_000n) * 10n + 500n) / 1_000n;
      if (tenths === 10n) return `${sign}${whole + 1n}.0K QTN`;
      return `${sign}${whole}.${tenths}K QTN`;
    }
    return `${sign}${abs} QTN`;
  }

  /* 1. Countdown to Chrome 164+ P-256 CA sunset (2027-03-15 UTC) */
  function renderCountdown() {
    const el = document.getElementById('deadline-text');
    if (!el) return;
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const targetUtc = Date.UTC(2027, 2, 15); // March 15, 2027
    const days = Math.ceil((targetUtc - todayUtc) / 86_400_000);
    if (currentLang === 'zh') {
      el.textContent = days > 0
        ? `CHROME 164+ P-256 CA 停信倒计时 · 剩余 ${days} 天 (2027-03-15)`
        : 'CHROME 164+ P-256 CA 停信已生效 (2027-03-15)';
    } else {
      el.textContent = days > 0
        ? `CHROME 164+ P-256 CA SUNSET · T-${days} DAYS (2027-03-15)`
        : 'CHROME 164+ P-256 CA SUNSET ACTIVE (2027-03-15)';
    }
  }

  /* 2. Hero headline (two-line structure with single-family gold emphasis) */
  function renderHeroTitle() {
    const h1 = document.getElementById('hero-title');
    if (!h1) return;
    h1.textContent = '';
    if (currentLang === 'zh') {
      h1.append('无单点私钥。', document.createElement('br'), '零浮点');
      const span = document.createElement('span');
      span.className = 'accent-word';
      span.textContent = '信任根。';
      h1.append(span);
    } else {
      h1.append('No single key.', document.createElement('br'), 'No ');
      const span = document.createElement('span');
      span.className = 'accent-word';
      span.textContent = 'floating point.';
      h1.append(span);
    }
  }

  /* 3. Zero-Gas revocation banner (preserves <strong> tag safely) */
  function renderZeroGasBanner() {
    const el = document.querySelector('[data-i18n="econ.zeroGas"]');
    if (!el) return;
    el.textContent = '';
    const strong = document.createElement('strong');
    if (currentLang === 'zh') {
      strong.textContent = '证书吊销恒为 0 GAS';
      el.append(strong, ' · 签发时预付并豁免出块限速，受损私钥永远不会被计费阻塞。');
    } else {
      strong.textContent = 'REVOCATION = 0 GAS';
      el.append(strong, ' · Prepaid at issuance and exempt from block rate limits so compromised keys are never blocked.');
    }
  }

  /* 4. Update external doc links for bilingual versions */
  function updateDocLinks() {
    const suffix = currentLang === 'zh' ? '.zh-CN.md' : '.md';
    const bp = document.querySelector('[data-i18n="cta.blueprint"]');
    if (bp) bp.href = `https://github.com/quantumtrust-network/qtn/blob/main/docs/QUANTUMTRUST_BLUEPRINT${suffix}`;
    const guide = document.querySelector('[data-i18n="foot.guide"]');
    if (guide) guide.href = `https://github.com/quantumtrust-network/qtn/blob/main/docs/USER_GUIDE${suffix}`;
    const acct = document.querySelector('[data-i18n="foot.acct"]');
    if (acct) acct.href = `https://github.com/quantumtrust-network/qtn/blob/main/docs/ACCOUNT_ID_DESIGN${suffix}`;
  }

  function applyLanguage(lang) {
    currentLang = lang === 'zh' ? 'zh' : 'en';
    document.documentElement.lang = currentLang === 'zh' ? 'zh-CN' : 'en';
    document.title = t('pageTitle');

    document.querySelectorAll('[data-lang-btn]').forEach((btn) => {
      btn.setAttribute('aria-pressed', String(btn.dataset.langBtn === currentLang));
    });

    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key === 'econ.zeroGas') return;
      if (I18N[currentLang][key] !== undefined) {
        el.textContent = I18N[currentLang][key];
      }
    });

    const menuBtn = document.getElementById('mobile-menu-btn');
    const drawer = document.getElementById('mobile-drawer');
    if (menuBtn && drawer) {
      menuBtn.textContent = drawer.hidden ? t('nav.menu') : t('nav.close');
    }

    renderHeroTitle();
    renderCountdown();
    renderZeroGasBanner();
    updateDocLinks();
    renderQuorum();
    renderRatchet();
    renderErot();

    try {
      window.localStorage.setItem('qtn_lang', currentLang);
    } catch {
      // ignore storage errors
    }
  }

  /* 5. Interactive 11-of-16 Quorum Q Lattice */
  function initQuorum() {
    const grid = document.getElementById('quorum-grid');
    if (!grid) return;

    for (let i = 0; i < 16; i += 1) {
      const r = Math.floor(i / 4);
      const c = i % 4;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'share-btn';
      btn.dataset.index = String(i);
      if (i === 10 || i === 15) btn.dataset.tail = 'true';
      btn.setAttribute('aria-label', `Share (${r},${c})`);
      btn.addEventListener('click', () => {
        quorumState[i] = quorumState[i] > 0 ? 0 : (i === 10 || i === 15 ? 2 : 1);
        renderQuorum();
      });
      grid.append(btn);
    }

    document.getElementById('quorum-reset')?.addEventListener('click', () => {
      quorumState = [...CANONICAL_QUORUM];
      renderQuorum();
    });

    document.getElementById('quorum-fault')?.addEventListener('click', () => {
      const activeIdx = quorumState.findIndex((v) => v > 0);
      if (activeIdx !== -1) {
        quorumState[activeIdx] = 0;
        renderQuorum();
      }
    });
  }

  function renderQuorum() {
    const grid = document.getElementById('quorum-grid');
    const pill = document.getElementById('quorum-pill');
    const statusText = document.getElementById('quorum-state-text');
    if (!grid || !pill || !statusText) return;

    const active = quorumState.filter((v) => v > 0).length;
    const valid = active >= QUORUM_THRESHOLD;
    const hasBridge = quorumState[10] > 0 && quorumState[15] > 0;

    grid.dataset.valid = String(valid);
    grid.dataset.bridge = String(hasBridge);

    grid.querySelectorAll('.share-btn').forEach((btn) => {
      const idx = Number(btn.dataset.index);
      const on = quorumState[idx] > 0;
      const r = Math.floor(idx / 4);
      const c = idx % 4;
      btn.setAttribute('aria-pressed', String(on));
      btn.setAttribute(
        'aria-label',
        currentLang === 'zh'
          ? `签名份额 (${r},${c})：${on ? '在线' : '离线'}`
          : `Signer share (${r},${c}): ${on ? 'active' : 'offline'}`
      );
    });

    pill.dataset.valid = String(valid);
    if (currentLang === 'zh') {
      pill.textContent = valid ? `门限达成 ${active}/16` : `门限不足 ${active}/16`;
      statusText.textContent = valid
        ? `有效 · ${active} 份额在线`
        : `阻断 · 还差 ${QUORUM_THRESHOLD - active} 份额`;
    } else {
      pill.textContent = valid ? `QUORUM ${active}/16` : `UNMET ${active}/16`;
      statusText.textContent = valid
        ? `VALID · ${active} ACTIVE`
        : `BLOCKED · NEED ${QUORUM_THRESHOLD - active} MORE`;
    }
    statusText.dataset.state = valid ? 'ok' : 'err';
  }

  /* 6. RFC 8659 DNS CAA Record Builder */
  function initCaaBuilder() {
    const input = document.getElementById('caa-domain');
    const wild = document.getElementById('caa-wild');
    const out = document.getElementById('caa-output');
    if (!input || !wild || !out) return;

    const update = () => {
      const raw = input.value
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '')
        .replace(/^\*\./, '')
        .replace(/\.+$/, '');
      const clean = raw.replace(/[^a-z0-9.-]/g, '') || 'example.com';
      const tag = wild.checked ? 'issuewild' : 'issue';
      out.textContent = `${clean}. IN CAA 0 ${tag} "quantumtrust.network"`;
    };

    input.addEventListener('input', update);
    wild.addEventListener('change', update);
    update();
  }

  /* 7. Copy Button via Invoker Commands + single-path fallback (modern-web-guidance: copy-button) */
  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = Object.assign(document.createElement('textarea'), { value: text });
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true });
      }
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');

    let message = ok ? t('btn.copied') : t('btn.copyFail');
    if (message === lastAnnouncedCopyMsg) message += '\u00A0'; // VoiceOver repeat announcement fix
    lastAnnouncedCopyMsg = message;

    if (tip) tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    button.textContent = ok ? `✓ ${t('btn.copied')}` : t('btn.copyFail');
    if (tip) {
      requestAnimationFrame(() => {
        tip.textContent = message;
      });
    }

    copyTimers.set(
      button,
      window.setTimeout(() => {
        button.removeAttribute('data-copied');
        button.removeAttribute('data-failed');
        button.textContent = t('btn.copy');
        if (tip) tip.textContent = '';
      }, 1800)
    );
  }

  async function executeCopy(button, target) {
    const text = target.matches('input, textarea')
      ? target.value
      : (target.innerText || target.textContent || '').trim();
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error('copy-unavailable');
      }
      reportCopy(button, true);
    } catch {
      try {
        if (legacyCopy(text)) {
          reportCopy(button, true);
          return;
        }
      } catch {
        // fall through to error status
      }
      reportCopy(button, false);
    }
  }

  function initCopyButtons() {
    // Register only ONE listener path so a click never copies twice
    if ('CommandEvent' in window) {
      document.addEventListener(
        'command',
        (event) => {
          if (event.command === '--copy' && event.source && event.target) {
            executeCopy(event.source, event.target);
          }
        },
        true
      );
    } else {
      document.addEventListener('click', (event) => {
        if (event.defaultPrevented) return;
        const button = event.target.closest('button[command="--copy"]');
        if (!button) return;
        const target = document.getElementById(button.getAttribute('commandfor') || '');
        if (target) executeCopy(button, target);
      });
    }
  }

  /* 8. Accessible Tabs (focusgroup + hidden="until-found" + beforematch + keyboard fallback) */
  function initTabs() {
    const hasNativeFocusgroup = Object.hasOwn(HTMLElement.prototype, 'focusGroup');

    document.querySelectorAll('[data-tabs]').forEach((root) => {
      const tablist = root.querySelector('[role="tablist"]');
      const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
      const panels = Array.from(root.querySelectorAll(':scope > .tabpanels-stack > [role="tabpanel"]'));

      function selectTab(selected, { scroll = true } = {}) {
        const idx = tabs.indexOf(selected);
        if (idx === -1) return;

        tabs.forEach((tab, i) => {
          const isCurrent = i === idx;
          tab.setAttribute('aria-selected', String(isCurrent));
          tab.toggleAttribute('focusgroupstart', isCurrent);
          if (!hasNativeFocusgroup) {
            tab.tabIndex = isCurrent ? 0 : -1;
          }
        });

        panels.forEach((panel, i) => {
          const isCurrent = i === idx;
          if (isCurrent) {
            panel.hidden = false;
            panel.tabIndex = 0;
          } else {
            panel.hidden = 'until-found';
            panel.removeAttribute('tabindex');
          }
        });

        if (scroll) {
          try {
            selected.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
          } catch {
            selected.scrollIntoView({ block: 'nearest', inline: 'nearest' });
          }
        }
      }

      tabs.forEach((tab) => {
        tab.addEventListener('click', () => selectTab(tab));
        // Selection follows focus when arrowing through tabs
        tab.addEventListener('focus', () => selectTab(tab));
      });

      if (!hasNativeFocusgroup) {
        const initial = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true') || tabs[0];
        tabs.forEach((tab) => {
          tab.tabIndex = tab === initial ? 0 : -1;
        });
        tablist.addEventListener('keydown', (event) => {
          const idx = tabs.indexOf(document.activeElement);
          if (idx === -1) return;
          let next = -1;
          if (event.key === 'ArrowRight') next = (idx + 1) % tabs.length;
          else if (event.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
          else if (event.key === 'Home') next = 0;
          else if (event.key === 'End') next = tabs.length - 1;
          if (next !== -1) {
            event.preventDefault();
            tabs[next].focus();
          }
        });
      }

      // Sync tab selection when native Find-in-Page matches inside hidden="until-found" panel
      panels.forEach((panel, i) => {
        panel.addEventListener('beforematch', () => {
          selectTab(tabs[i]);
        });
      });
    });
  }

  /* 9. pq_lock One-Way Ratchet Micro-Demo */
  function initRatchet() {
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const reset = document.getElementById('ratchet-reset');
    if (!btnEs || !btnMl || !reset) return;

    btnMl.addEventListener('click', () => {
      pqLocked = true;
      renderRatchet('engaged');
    });

    btnEs.addEventListener('click', () => {
      if (!pqLocked) return;
      btnEs.classList.remove('ratchet-shake');
      void btnEs.offsetWidth;
      btnEs.classList.add('ratchet-shake');
      renderRatchet('rejected');
    });

    reset.addEventListener('click', () => {
      pqLocked = false;
      renderRatchet('idle');
    });
  }

  function renderRatchet(mode) {
    const status = document.getElementById('ratchet-status');
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const row = document.getElementById('ratchet-msg-row');
    const msg = document.getElementById('ratchet-msg');
    const reset = document.getElementById('ratchet-reset');
    if (!status || !btnEs || !btnMl || !row || !msg || !reset) return;

    if (!pqLocked) {
      status.dataset.locked = 'false';
      status.textContent = 'DUAL-ALG';
      btnEs.dataset.active = 'true';
      btnEs.dataset.disabledVisual = 'false';
      btnMl.dataset.active = 'false';
      row.dataset.tone = 'idle';
      msg.textContent = t('crypto.lockIdle');
      reset.hidden = true;
    } else {
      status.dataset.locked = 'true';
      status.textContent = 'PQ-LOCKED';
      btnEs.dataset.active = 'false';
      btnEs.dataset.disabledVisual = 'true';
      btnMl.dataset.active = 'true';
      reset.hidden = false;
      if (mode === 'rejected') {
        row.dataset.tone = 'err';
        msg.textContent = t('crypto.lockRejected');
      } else {
        row.dataset.tone = 'ok';
        msg.textContent = t('crypto.lockEngaged');
      }
    }
  }

  /* 10. Pure-Integer BigInt E-RoT Pure-BME Economics Simulator */
  const PRESETS = {
    early:    { mtc: 20_000,  x509: 1_000,  vetkd: 2_000,  rate: 10 },
    balanced: { mtc: 100_000, x509: 3_000,  vetkd: 8_000,  rate: 15 }, // exact 5,256,000 burn -> 0 net delta!
    scale:    { mtc: 250_000, x509: 10_000, vetkd: 20_000, rate: 50 }, // 49,275,000 burn/yr (~50M blueprint example)
  };

  function syncRangeFallback(slider) {
    if (CSS.supports('accent-color', 'auto')) return;
    const min = Number(slider.min) || 0;
    const max = Number(slider.max) || 100;
    const val = Number(slider.value) || 0;
    const pct = max > min ? ((val - min) / (max - min)) * 100 : 0;
    slider.style.setProperty('--progress', `${pct}%`);
  }

  function initErot() {
    const ids = ['sl-mtc', 'sl-x509', 'sl-vetkd', 'sl-rate'];
    ids.forEach((id) => {
      const sl = document.getElementById(id);
      if (!sl) return;
      syncRangeFallback(sl);
      sl.addEventListener('input', () => {
        syncRangeFallback(sl);
        renderErot();
      });
    });

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = PRESETS[btn.dataset.preset];
        if (!p) return;
        const map = { 'sl-mtc': p.mtc, 'sl-x509': p.x509, 'sl-vetkd': p.vetkd, 'sl-rate': p.rate };
        Object.entries(map).forEach(([id, v]) => {
          const sl = document.getElementById(id);
          if (sl) {
            sl.value = String(v);
            syncRangeFallback(sl);
          }
        });
        renderErot();
      });
    });
  }

  function renderErot() {
    const mtcEl = document.getElementById('sl-mtc');
    const x509El = document.getElementById('sl-x509');
    const vetkdEl = document.getElementById('sl-vetkd');
    const rateEl = document.getElementById('sl-rate');
    if (!mtcEl || !x509El || !vetkdEl || !rateEl) return;

    const mtc = BigInt(mtcEl.value);
    const x509 = BigInt(x509El.value);
    const vetkd = BigInt(vetkdEl.value);
    const ratePer1k = BigInt(rateEl.value);

    const perDaySuffix = currentLang === 'zh' ? ' / 日' : ' / day';
    document.getElementById('val-mtc').textContent = `${formatInt(mtc)}${perDaySuffix}`;
    document.getElementById('val-x509').textContent = `${formatInt(x509)}${perDaySuffix}`;
    document.getElementById('val-vetkd').textContent = `${formatInt(vetkd)}${perDaySuffix}`;
    document.getElementById('val-rate').textContent = `${formatInt(ratePer1k)} QTN`;

    // Deterministic integer consensus math (matching crates/qtn-core/src/chain_kernel.rs)
    const dailyGas = mtc * 2n + x509 * 120n + vetkd * 50n;
    const annualGas = dailyGas * DAYS_PER_YEAR;
    const annualBurnQtn = (annualGas * ratePer1k) / 1000n;
    const recycledQtn = (annualBurnQtn * 2500n) / 10000n; // alpha = 25% EMA recycle
    const permanentNetBurn = annualBurnQtn - recycledQtn; // 75% net burn
    const securityBudget = PERPETUAL_TAIL_YEAR_QTN + recycledQtn;
    const netSupplyDelta = securityBudget - annualBurnQtn;

    document.getElementById('out-burn').textContent = formatInt(annualBurnQtn);
    document.getElementById('out-gas-day').textContent = `${formatInt(dailyGas)} Gas${perDaySuffix}`;

    const deltaEl = document.getElementById('out-delta');
    const deltaSign = netSupplyDelta > 0n ? '+' : '';
    deltaEl.textContent = `${deltaSign}${formatInt(netSupplyDelta)}`;
    deltaEl.dataset.tone = netSupplyDelta <= 0n ? 'deflate' : 'idle';

    const deltaNote = document.getElementById('out-delta-note');
    if (currentLang === 'zh') {
      if (netSupplyDelta < 0n) deltaNote.textContent = '净通缩 · 销毁超过尾部 3.942M + 25% 回收';
      else if (netSupplyDelta === 0n) deltaNote.textContent = '精确零通胀 · 75% 净销毁恰好抵消永续尾部';
      else deltaNote.textContent = '净增发 · 尾部 3.942M + 25% 回收 − 销毁';
    } else {
      if (netSupplyDelta < 0n) deltaNote.textContent = 'Net deflation · burn exceeds tail + 25% EMA';
      else if (netSupplyDelta === 0n) deltaNote.textContent = 'Exact equilibrium · 75% net burn = 3.942M tail';
      else deltaNote.textContent = 'Tail 3.942M + 25% EMA − Burn';
    }

    document.getElementById('out-net75').textContent = formatInt(permanentNetBurn);
    document.getElementById('out-budget').textContent = formatInt(securityBudget);
    document.getElementById('out-recycle').textContent = currentLang === 'zh'
      ? `含 25% 销毁回收 ${formatInt(recycledQtn)} QTN`
      : `Includes ${formatInt(recycledQtn)} recycled QTN`;

    // Five-pool split: 35 / 40 / 15 / 7 / 3
    document.getElementById('pool-val-qtn').textContent = formatCompactQtn((securityBudget * 35n) / 100n);
    document.getElementById('pool-sig-qtn').textContent = formatCompactQtn((securityBudget * 40n) / 100n);
    document.getElementById('pool-arc-qtn').textContent = formatCompactQtn((securityBudget * 15n) / 100n);
    document.getElementById('pool-tre-qtn').textContent = formatCompactQtn((securityBudget * 7n) / 100n);
    document.getElementById('pool-ins-qtn').textContent = formatCompactQtn((securityBudget * 3n) / 100n);
  }

  /* 11. Mobile Drawer + Language Switcher */
  function initChrome() {
    document.querySelectorAll('[data-lang-btn]').forEach((btn) => {
      btn.addEventListener('click', () => applyLanguage(btn.dataset.langBtn));
    });

    const menuBtn = document.getElementById('mobile-menu-btn');
    const drawer = document.getElementById('mobile-drawer');
    if (menuBtn && drawer) {
      menuBtn.addEventListener('click', () => {
        const opening = drawer.hidden;
        drawer.hidden = !opening;
        menuBtn.setAttribute('aria-expanded', String(opening));
        menuBtn.textContent = opening ? t('nav.close') : t('nav.menu');
      });
      drawer.querySelectorAll('a').forEach((link) => {
        link.addEventListener('click', () => {
          drawer.hidden = true;
          menuBtn.setAttribute('aria-expanded', 'false');
          menuBtn.textContent = t('nav.menu');
        });
      });
    }
  }

  initQuorum();
  initCaaBuilder();
  initCopyButtons();
  initTabs();
  initRatchet();
  initErot();
  initChrome();
  applyLanguage(currentLang);
})();
