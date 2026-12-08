/* QuantumTrust Network — Static Landing Page Interactions
 * Zero external runtime dependencies.
 * Implements:
 * - Bilingual EN / ZH-CN i18n switcher (?lang=, localStorage, navigator.language)
 * - Live UTC countdown to Chrome's ECDSA P-256 CA key distrust (2027-03-15)
 * - All user-facing copy lives in the I18N dictionary ({name} placeholders via fmt())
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
      pageTitle: 'QuantumTrust Network | The Post-Quantum CA With No Single Key',
      skip: 'Skip to content',
      'nav.arch': 'Dual Roots',
      'nav.crypto': 'Cryptography',
      'nav.econ': 'Economics',
      'nav.roadmap': 'Roadmap',
      'nav.menu': 'Menu',
      'nav.close': 'Close',
      'cta.devnet': 'Run the Devnet',
      'cta.blueprint': 'Read the Blueprint',
      'deadline.days': 'CHROME STOPS TRUSTING P-256 CA KEYS IN {n} DAYS · 2027-03-15',
      'deadline.day': 'CHROME STOPS TRUSTING P-256 CA KEYS IN 1 DAY · 2027-03-15',
      'deadline.past': 'CHROME NO LONGER TRUSTS P-256 CA KEYS · SINCE 2027-03-15',
      'hero.line1': 'No single key.',
      'hero.line2': 'No ',
      'hero.accent': 'silent issuance.',
      'hero.sub': 'A post-quantum certificate authority run as a blockchain. Its ML‑DSA‑65 root is split among 16 signers and signs only when 11 agree. Every issuance and revocation lands in a replayable block, and the front door is standard ACME v2.',
      'hero.axis': '4×4 LATTICE · y = x',
      'hero.prompt': 'Try to break the quorum.',
      'hero.plateDesc': 'Click any cell to take a signer offline. Up to five can drop out and the root still signs; lose a sixth and signing halts. It fails closed.',
      'hero.reset': 'Restore 11/16',
      'hero.drop': 'Take one offline',
      'quorum.ok': 'QUORUM {n}/16',
      'quorum.unmet': 'UNMET {n}/16',
      'quorum.stateOk': 'SIGNING · {n} ONLINE',
      'quorum.stateErr': 'HALTED · NEED {m} MORE',
      'quorum.share': 'Signer ({r},{c}): {s}',
      'quorum.online': 'online',
      'quorum.offline': 'offline',
      'spec.org': 'O=QuantumTrust Authority · Devnet Prototype',
      'spec.alg': 'ALGORITHM',
      'spec.eku': 'EKU ISOLATION',
      'spec.slot': 'FINALITY SLOT',
      'spec.status': 'SIGNING STATE',
      'caa.label': 'Try it on a test domain (RFC 8659)',
      'caa.recordLabel': 'CAA record · checked within 8 h of issuance',
      'caa.wild': 'Wildcard (issuewild)',
      'caa.hint': 'Publish it alongside your current CA’s record: a CAA set that names only quantumtrust.network stops every other CA from renewing your certificates.',
      'caa.standards': 'BUILT ON OPEN STANDARDS',
      'btn.copy': 'Copy',
      'btn.copied': 'Copied',
      'btn.copyFail': 'Copy failed',
      'arch.title': 'Browser trust takes years. Machines can’t wait.',
      'arch.lead': 'Getting a new root into browsers takes years of audits. So QuantumTrust runs two roots on one chain: a sovereign root that machines verify for themselves, launching first, and a WebPKI root held to the browsers’ rulebook from its very first certificate.',
      'arch.caption': 'Silver channel, left: Track A, the public WebPKI root. Gold channel, right: Track B, the sovereign root. One PoS-BFT finality layer runs beneath both.',
      'arch.tabB': 'Track B · Sovereign Root',
      'arch.tabA': 'Track A · Public WebPKI',
      'arch.bSummary': 'Launches first, because machine-to-machine trust doesn’t need a browser’s permission. Any service that embeds the light client checks certificates against chain finality on its own. Built for AI agents, multi-cloud mTLS, encrypted messaging, IoT fleets and confidential key derivation.',
      'arch.aSummary': 'Held to the browsers’ rulebook from certificate one: serverAuth-only EKU, inclusive validity of 100 days or less, and independent mirror cosignatures, on the path toward Chrome’s MTC-only Quantum-resistant Root Program (CQRP), Mozilla and Apple. The audits take years. The discipline starts now.',
      'arch.relying': 'RELYING PARTIES',
      'arch.custody': 'KEY CUSTODY',
      'arch.verify': 'VERIFICATION',
      'arch.extra': 'CONFIDENTIAL PRIMITIVE',
      'arch.format': 'CERTIFICATE FORMAT',
      'arch.revocation': 'REVOCATION',
      'arch.bRelying': 'AI-agent networks (PQ-ICCSA), service meshes, encrypted messaging (dMsg), Web3 RPC nodes.',
      'arch.bCustody': 'Threshold ML-DSA-65 (11-of-16 root, 9-of-13 issuing CA), backed by slashable QTN stake.',
      'arch.bVerify': 'Fully offline: a light client checks 43-of-64 finality plus a Merkle proof that stays under 1 KB at 100M certificates.',
      'arch.bExtra': 'PQ-vetKD: 9-of-13 threshold MLWE-KEM. No single party can decrypt, and each replica checks a ZK proof before releasing its share. Experimental.',
      'arch.aRelying': 'Browsers (including Chrome’s quantum-resistant root store, CQRS), public TLS endpoints, standard ACME clients.',
      'arch.aCustody': 'Mainnet plan: the non-profit QuantumTrust Authority, t-of-n cosigning on certified FIPS 140-3 Level 3 HSMs. The devnet runs in software.',
      'arch.aFormat': 'Merkle Tree Certificates per IETF PLANTS (7-day + ARI), with RFC 9881 X.509 as fallback. The devnet uses a sparse-tree prototype.',
      'arch.aRevocation': 'Free and never rate-limited. Leaf revocations at /pki/crl.pem; the issuing CA itself is revocable through a Root-signed CRL at /pki/root-crl.pem.',
      'crypto.title': 'Post-quantum from root to leaf.',
      'crypto.lead': 'Root, issuing CA and leaf keys are all ML-DSA-65; block finality and node-to-node RPC run on lattices too. Consensus math is checked integer arithmetic only, because one floating-point rounding difference is a fork waiting to happen.',
      'crypto.plateTitle': '11-of-16 Threshold ML-DSA-65',
      'crypto.plateMeta': '6×6 full-rank Pedersen blinding · ker(Bᵀ) = {0}',
      'crypto.lockTitle': 'pq_lock: a one-way door',
      'crypto.lockDesc': 'Start with an ES256 passkey or the ACME client you already run. Rotate to ML-DSA-65 with keyChange, then engage pq_lock: from that block on, classical ES256 signatures are rejected on every state-changing path. There is no unlock.',
      'crypto.lockPolicy': 'ACCOUNT AUTH POLICY',
      'crypto.lockIdle': 'Click “ML-DSA-65 + lock” to close the door.',
      'crypto.lockEngaged': 'Locked. Now try going back to ES256.',
      'crypto.lockRejected': 'Rejected. Once locked, ES256 can never sign for this account again.',
      'crypto.lockReset': 'Reset demo',
      'crypto.smtTitle': '100M certificates, under 1 KB of proof',
      'crypto.smtDesc': 'Proofs grow with the log of the tree, not its size: a 110 B header plus 32 B per non-empty sibling in a 256-level SHA3-256 sparse Merkle tree. Expected sizes in the devnet prototype:',
      'crypto.smtAxis': 'ACTIVE CERTIFICATES (LOG SCALE)',
      'crypto.paramsTitle': 'Every parameter, on the table',
      'crypto.paramsDesc': 'The ledger is the single source of truth: every gateway action is a typed SystemOp sealed into a block, and replay reproduces every V7 state root. Security levels are our own core-SVP estimates, pending external audit.',
      'crypto.p1': 'Exact U[-4, 4] mod-9 sum, w₁-only truncation, rejected slots zeroized.',
      'crypto.p2': '52-bit prime Q_C = 2⁵² − 4095; finality and SMT-root signing never share masks or challenges.',
      'crypto.p3': 'Every replica verifies a Fiat-Shamir MLWE proof before it releases a share.',
      'crypto.p4': 'From a CSPRNG, never from public data: nearly twice the CA/B Forum’s 64-bit floor.',
      'econ.title': 'Usage burns. Service earns.',
      'econ.lead': 'Every operation is paid in Gas, and Gas is minted one way: by burning QTN. No fiat oracle, no free staking quota, no redemption. 75% of every burn is gone for good; the other 25% flows back to the five service pools over 30 days. Drag the sliders to see where supply lands.',
      'econ.slMtc': '7-day MTC certificates / day',
      'econ.costMtc': '2 Gas each · IETF PLANTS / CQRP short-lived',
      'econ.slX509': '90-day X.509 certificates / day',
      'econ.costX509': '120 Gas each · RFC 9881 threshold ML-DSA-65',
      'econ.slVetkd': 'PQ-vetKD derivations / day',
      'econ.costVetkd': '50 Gas each · no single point of decryption',
      'econ.slRate': 'Assumed mint rate (QTN per 1,000 Gas)',
      'econ.costRate': 'Set on-chain: validator-voted floor + hourly stock-flow controller',
      'econ.preEarly': 'Early network',
      'econ.preBal': 'Zero net inflation',
      'econ.preScale': '~50M burned / yr',
      'econ.kpiBurn': 'QTN BURNED / YEAR',
      'econ.kpiDelta': 'NET SUPPLY CHANGE / YEAR',
      'econ.kpiNetBurn': 'BURNED FOR GOOD (75%)',
      'econ.kpiNetSub': 'Wash-burning for rewards always loses QTN',
      'econ.kpiBudget': 'SECURITY BUDGET / YEAR',
      'econ.poolsTitle': 'FIVE-POOL PROOF-OF-SERVICE SPLIT',
      'econ.perDay': ' / day',
      'econ.deltaNeg': 'Net deflation · burn outpaces 3.942M tail + 25% recycling',
      'econ.deltaZero': 'Exact equilibrium · 75% net burn = 3.942M tail',
      'econ.deltaPos': 'Net issuance · 3.942M tail + 25% recycling − burn',
      'econ.recycled': 'Includes {n} recycled QTN',
      'econ.zeroGasStrong': 'REVOCATION COSTS 0 GAS',
      'econ.zeroGasText': ' · Prepaid at issuance and exempt from rate limits. A leaked key should never wait on a balance.',
      'pool.val': 'L1 Validators',
      'pool.sig': 'L2 Signers',
      'pool.arc': 'MTC Archive',
      'pool.tre': 'Treasury',
      'pool.ins': 'Insurance*',
      'econ.insNote': '*Insurance above 5% of supply is burned automatically (and never recycled).',
      'qs.title': 'Four steps to your own post-quantum CA',
      'qs.lead': 'Two Rust binaries. qtn-core runs the chain, the CA and 39 HTTP routes, ACME v2 included; qtn-cli holds your keys and signs your transactions. State survives restarts.',
      'qs.tabBuild': '1. Build & test',
      'qs.tabNode': '2. Start a node',
      'qs.tabCli': '3. Keys & Gas',
      'qs.tabProof': '4. Verify a proof',
      'road.title': 'What works today. What doesn’t, yet.',
      'road.lead': 'Trust infrastructure that overclaims fails its first audit. So, plainly: qtn-core v0.5.0 is a single-host devnet prototype. Don’t use it to protect anything real.',
      'road.shippedTag': 'WORKS TODAY · DEVNET v0.5.0',
      'road.gatesTag': 'NOT YET · GATES BEFORE MAINNET',
      'road.s1t': 'The full ACME v2 & WebPKI loop',
      'road.s1d': 'ML-DSA-65 and ES256 accounts, HTTP-01 with SSRF guard, DNS-01 wildcards, keyChange + pqLock, RFC 8659 CAA, dynamic ARI, and a Root-signed CRL for the issuing CA.',
      'road.s2t': 'Nothing changes off the record',
      'road.s2d': 'Every ledger mutation is sealed into a finalized block, as a signed transaction or a typed SystemOp. replay_block reproduces every state root, and light clients get account proofs.',
      'road.s3t': 'Survives a cold restart',
      'road.s3d': 'Atomic integer-keyed CBOR snapshots (state.cbor), 0600 devnet key files, and per-replica fsynced WAL tombstones.',
      'road.s4t': 'Checked by OpenSSL, not just by us',
      'road.s4d': '48 release workspace tests, an independent OpenSSL 4.1+ X.509/CRL verifier, and a 16-stage live ACME E2E suite with a cold restart.',
      'road.g1t': 'Multi-host BFT consensus',
      'road.g1d': 'Today finality is computed in-process on a single host. Mainnet needs independent validators on Malachite or CometBFT, linked by mTLS with X25519MLKEM768.',
      'road.g2t': 'Dealer-free key generation',
      'road.g2d': 'Today one process deals every share and coordinates signing, so the 11-of-16 split guards against compromised replicas, not a compromised gateway. Mainnet needs malicious-secure MPC DKG with identifiable abort.',
      'road.g3t': 'Multi-vantage domain validation',
      'road.g3d': 'CAA and challenges are checked from one network vantage point today. CA/B Forum MPIC requires corroboration from multiple networks (ASNs).',
      'road.g4t': 'Certified HSMs, audits & proofs',
      'road.g4d': 'FIPS 140-3 Level 3 HSM cosigning for Track A, WebTrust/ETSI audits, dense PLANTS MTC storage, an external cryptographic audit, and formal ROS / vetKD proofs.',
      'foot.github': 'GitHub',
      'foot.api': 'API Reference (39)',
      'foot.guide': 'User Guide',
      'foot.acct': 'AccountId Spec',
      'foot.brand': 'Brand Kit',
    },
    zh: {
      pageTitle: 'QuantumTrust Network | 无单点私钥的后量子证书颁发机构',
      skip: '跳至正文',
      'nav.arch': '双轨根',
      'nav.crypto': '密码学',
      'nav.econ': '经济模型',
      'nav.roadmap': '路线图',
      'nav.menu': '菜单',
      'nav.close': '关闭',
      'cta.devnet': '启动 Devnet',
      'cta.blueprint': '阅读协议蓝图',
      'deadline.days': '{n} 天后，Chrome 将停止信任 P-256 CA 密钥 · 2027-03-15',
      'deadline.day': '明天起，Chrome 将停止信任 P-256 CA 密钥 · 2027-03-15',
      'deadline.past': 'Chrome 已停止信任 P-256 CA 密钥 · 自 2027-03-15 起',
      'hero.line1': '无单点私钥。',
      'hero.line2': '无',
      'hero.accent': '暗箱签发。',
      'hero.sub': '一座以区块链为底座的后量子证书颁发机构。ML‑DSA‑65 根密钥一分为十六，凑齐任意十一份才能签名；每一次签发与吊销都写入可重放的区块；你熟悉的 ACME v2，就是它的入口。',
      'hero.axis': '4×4 整数格 · 关于 y = x 对称',
      'hero.prompt': '试着击穿这个门限。',
      'hero.plateDesc': '点击任意格点，让一个签名者离线。最多 5 个离线，根仍可签名；第 6 个离线，签名立即停止——宁可停摆，绝不降级。',
      'hero.reset': '恢复 11/16',
      'hero.drop': '离线一个',
      'quorum.ok': '门限达成 {n}/16',
      'quorum.unmet': '门限不足 {n}/16',
      'quorum.stateOk': '可签名 · {n} 个在线',
      'quorum.stateErr': '已停签 · 还差 {m} 个',
      'quorum.share': '签名者 ({r},{c})：{s}',
      'quorum.online': '在线',
      'quorum.offline': '离线',
      'spec.org': 'O=QuantumTrust Authority · Devnet 原型',
      'spec.alg': '签名算法',
      'spec.eku': 'EKU 隔离',
      'spec.slot': '终局槽位',
      'spec.status': '签名状态',
      'caa.label': '用测试域名试试 (RFC 8659)',
      'caa.recordLabel': 'CAA 记录 · 签发前 8 小时内核验',
      'caa.wild': '泛域名 (issuewild)',
      'caa.hint': '请与现有 CA 的记录并存：若 CAA 只授权 quantumtrust.network，其他 CA 将无法再为该域名续签证书。',
      'caa.standards': '基于开放标准',
      'btn.copy': '复制',
      'btn.copied': '已复制',
      'btn.copyFail': '复制失败',
      'arch.title': '浏览器信任要等几年，机器等不起。',
      'arch.lead': '一个新根要进入浏览器，往往要经历数年审计。所以 QuantumTrust 在同一条链上并行运行两个根：率先上线、由机器自行校验的主权根；以及从第一张证书起就严守浏览器规则的 WebPKI 根。',
      'arch.caption': '左侧银轨：Track A 公共 WebPKI 根。右侧金轨：Track B 主权根。两者之下，是同一层 PoS-BFT 终局。',
      'arch.tabB': 'Track B · 主权根',
      'arch.tabA': 'Track A · 公共 WebPKI',
      'arch.bSummary': '率先上线——机器之间的信任，无需浏览器批准。任何集成轻客户端的服务，都能自行对照链上终局校验证书。为 AI Agent、多云 mTLS、加密通信、IoT 设备群与机密密钥派生而生。',
      'arch.aSummary': '从第一张证书起就严守浏览器规则：纯 serverAuth EKU、含首尾不超过 100 天的有效期、独立镜像共签，朝着 Chrome 只收 MTC 的抗量子根计划 (CQRP) 以及 Mozilla、Apple 根库前进。审计要花数年，纪律从现在开始。',
      'arch.relying': '依赖方',
      'arch.custody': '密钥托管',
      'arch.verify': '校验方式',
      'arch.extra': '机密计算原语',
      'arch.format': '证书格式',
      'arch.revocation': '吊销机制',
      'arch.bRelying': 'AI Agent 网络 (PQ-ICCSA)、服务网格、加密通信 (dMsg)、Web3 RPC 节点。',
      'arch.bCustody': '门限 ML-DSA-65（根 11-of-16，签发 CA 9-of-13），以可罚没的 QTN 质押担保。',
      'arch.bVerify': '完全离线：轻客户端校验 43-of-64 终局签名，再加一份在一亿张证书规模下仍不足 1 KB 的默克尔证明。',
      'arch.bExtra': 'PQ-vetKD：9-of-13 门限 MLWE-KEM。任何单方都无法解密，每个副本先验 ZK 证明再释放份额。实验性功能。',
      'arch.aRelying': '浏览器（含 Chrome 抗量子根库 CQRS）、公网 TLS 服务端、标准 ACME 客户端。',
      'arch.aCustody': '主网规划：由非营利的 QuantumTrust Authority 运营，在经认证的 FIPS 140-3 Level 3 HSM 上 t-of-n 共签。Devnet 目前为纯软件实现。',
      'arch.aFormat': '遵循 IETF PLANTS 的默克尔树证书（7 天短期 + ARI），以 RFC 9881 X.509 兜底。Devnet 采用稀疏树原型。',
      'arch.aRevocation': '免费，且永不限速。叶证书吊销列表见 /pki/crl.pem；签发 CA 自身也可被吊销，由根签名的 CRL 见 /pki/root-crl.pem。',
      'crypto.title': '从根到叶，全程后量子。',
      'crypto.lead': '根、签发 CA 与叶证书密钥全部采用 ML-DSA-65；区块终局与节点间 RPC 同样构建在格密码之上。共识算术只用带溢出检查的整数——浮点数的一次舍入差异，就是一次潜伏的分叉。',
      'crypto.plateTitle': '11-of-16 门限 ML-DSA-65',
      'crypto.plateMeta': '6×6 满秩 Pedersen 盲化 · ker(Bᵀ) = {0}',
      'crypto.lockTitle': 'pq_lock：只进不退的单向门',
      'crypto.lockDesc': '先用 ES256 Passkey 或现有 ACME 客户端起步，经 keyChange 轮换到 ML-DSA-65，再开启 pq_lock：自该区块起，所有状态变更路径一律拒绝经典 ES256 签名。没有解锁键。',
      'crypto.lockPolicy': '账户鉴权策略',
      'crypto.lockIdle': '点击「ML-DSA-65 + lock」，关上这扇门。',
      'crypto.lockEngaged': '已锁定。现在，试着退回 ES256。',
      'crypto.lockRejected': '已拒绝。一旦锁定，ES256 再也无法为该账户签名。',
      'crypto.lockReset': '重置演示',
      'crypto.smtTitle': '一亿张证书，证明不到 1 KB',
      'crypto.smtDesc': '证明体积随树规模的对数增长：256 层 SHA3-256 稀疏默克尔树，110 B 固定头 + 每个非空兄弟节点 32 B。Devnet 原型的预期体积：',
      'crypto.smtAxis': '活跃证书数（对数刻度）',
      'crypto.paramsTitle': '所有参数，摊在桌面上',
      'crypto.paramsDesc': '账本是唯一的事实来源：每个网关动作都是写入区块的类型化 SystemOp，重放即可复现每一个 V7 状态根。安全强度为我们自行估算的 core-SVP 数值，尚待外部审计。',
      'crypto.p1': '精确 U[-4, 4] 模 9 求和，仅导出 w₁ 截断值，被拒槽位即刻清零。',
      'crypto.p2': '52-bit 素数 Q_C = 2⁵² − 4095；区块终局与 SMT 根认证互不共享掩码与挑战。',
      'crypto.p3': '每个副本先校验 Fiat-Shamir MLWE 证明，再释放解密份额。',
      'crypto.p4': '来自 CSPRNG，绝不取自公开数据，接近 CA/B Forum 64-bit 下限的两倍。',
      'econ.title': '用量即销毁，服务即收益。',
      'econ.lead': '每一次操作都以 Gas 支付，而 Gas 只有一种来源：销毁 QTN。没有法币预言机，没有质押白送的额度，也无法赎回。每笔销毁的 75% 永久消失，其余 25% 在 30 天内平滑回流五个服务池。拖动滑块，看看总供应量落在哪里。',
      'econ.slMtc': '每日 7 天期 MTC 证书',
      'econ.costMtc': '每张 2 Gas · IETF PLANTS / CQRP 短期证书',
      'econ.slX509': '每日 90 天期 X.509 证书',
      'econ.costX509': '每张 120 Gas · RFC 9881 门限 ML-DSA-65',
      'econ.slVetkd': '每日 PQ-vetKD 密钥派生',
      'econ.costVetkd': '每次 50 Gas · 无单点解密',
      'econ.slRate': '假设铸造汇率（QTN / 1,000 Gas）',
      'econ.costRate': '链上决定：验证者投票底价 + 每小时存量-流量控制器',
      'econ.preEarly': '早期网络',
      'econ.preBal': '净通胀为零',
      'econ.preScale': '年销毁约 5000 万',
      'econ.kpiBurn': '年销毁 QTN',
      'econ.kpiDelta': '年净供应变化',
      'econ.kpiNetBurn': '永久销毁 (75%)',
      'econ.kpiNetSub': '刷量销毁换奖励，注定亏损',
      'econ.kpiBudget': '年安全预算',
      'econ.poolsTitle': '五池 Proof-of-Service 分配',
      'econ.perDay': ' / 日',
      'econ.deltaNeg': '净通缩 · 销毁超过 3.942M 尾部 + 25% 回流',
      'econ.deltaZero': '精确均衡 · 75% 净销毁恰好抵消 3.942M 尾部',
      'econ.deltaPos': '净增发 · 3.942M 尾部 + 25% 回流 − 销毁',
      'econ.recycled': '含 25% 回流 {n} QTN',
      'econ.zeroGasStrong': '吊销恒为 0 GAS',
      'econ.zeroGasText': ' · 签发时已预付，且不受出块限速。私钥泄露时，绝不该卡在余额上。',
      'pool.val': 'L1 验证者',
      'pool.sig': 'L2 签名者',
      'pool.arc': 'MTC 归档镜像',
      'pool.tre': '合规国库',
      'pool.ins': '误签保险*',
      'econ.insNote': '*保险池超出总供应量 5% 的部分自动销毁（永不回流）。',
      'qs.title': '四步，跑起你自己的后量子 CA',
      'qs.lead': '两个 Rust 二进制：qtn-core 运行链、CA 与 39 个 HTTP 路由（含 ACME v2）；qtn-cli 管理你的密钥、签署你的交易。状态持久化，重启不丢。',
      'qs.tabBuild': '1. 编译与测试',
      'qs.tabNode': '2. 启动节点',
      'qs.tabCli': '3. 密钥与 Gas',
      'qs.tabProof': '4. 校验证明',
      'road.title': '今天能做什么，还不能做什么。',
      'road.lead': '夸大其词的信任基础设施，过不了第一次审计。所以直说：qtn-core v0.5.0 是单机 Devnet 原型，请勿用它保护任何真实资产。',
      'road.shippedTag': '今天可用 · DEVNET v0.5.0',
      'road.gatesTag': '尚未完成 · 主网门槛',
      'road.s1t': '完整的 ACME v2 与 WebPKI 闭环',
      'road.s1d': 'ML-DSA-65 与 ES256 账户、带 SSRF 防护的 HTTP-01、DNS-01 泛域名、keyChange + pqLock、RFC 8659 CAA、动态 ARI，以及由根签名、可吊销签发 CA 的 CRL。',
      'road.s2t': '没有一笔账外变更',
      'road.s2d': '每一次账本变更都以签名交易或类型化 SystemOp 的形式封入终局区块。replay_block 可复现每一个状态根，轻客户端可获取账户证明。',
      'road.s3t': '冷重启，状态不丢',
      'road.s3d': '原子化整数键 CBOR 快照 (state.cbor)、0600 权限的 Devnet 密钥文件，以及每个副本 fsync 落盘的 WAL 墓碑日志。',
      'road.s4t': '不止自证，也交给 OpenSSL 复核',
      'road.s4d': '48 项 release 工作区测试、独立的 OpenSSL 4.1+ X.509/CRL 校验器，以及含冷重启的 16 阶段实机 ACME E2E 套件。',
      'road.g1t': '多主机 BFT 共识',
      'road.g1d': '目前终局签名在单机进程内完成。主网需要运行在 Malachite 或 CometBFT 上的独立验证者，并以 X25519MLKEM768 mTLS 互联。',
      'road.g2t': '去掉可信发牌方',
      'road.g2d': '目前由单一进程分发全部份额并协调签名，因此 11-of-16 拆分只能防御副本被攻破，防不住网关被攻破。主网需要抗恶意的交互式 MPC DKG，并支持可识别中止。',
      'road.g3t': '多视角域名验证',
      'road.g3d': '目前 CAA 与挑战验证只来自单一网络视角。CA/B Forum 的 MPIC 规则要求跨多个网络 (ASN) 交叉印证。',
      'road.g4t': '认证 HSM、审计与形式化证明',
      'road.g4d': 'Track A 的 FIPS 140-3 Level 3 HSM 共签、WebTrust/ETSI 审计、稠密 PLANTS MTC 存储、外部密码学审计，以及 ROS / vetKD 形式化证明。',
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

  function fmt(key, vars = {}) {
    return t(key).replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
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

  /* 1. Countdown to Chrome's ECDSA P-256 CA key distrust (announced 2026-12-03, effective 2027-03-15 UTC) */
  function renderCountdown() {
    const el = document.getElementById('deadline-text');
    if (!el) return;
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const targetUtc = Date.UTC(2027, 2, 15); // March 15, 2027
    const days = Math.ceil((targetUtc - todayUtc) / 86_400_000);
    if (days > 1) el.textContent = fmt('deadline.days', { n: days });
    else if (days === 1) el.textContent = t('deadline.day');
    else el.textContent = t('deadline.past');
  }

  /* 2. Hero headline (two-line structure with single-family gold emphasis) */
  function renderHeroTitle() {
    const h1 = document.getElementById('hero-title');
    if (!h1) return;
    const span = document.createElement('span');
    span.className = 'accent-word';
    span.textContent = t('hero.accent');
    h1.replaceChildren(t('hero.line1'), document.createElement('br'), t('hero.line2'), span);
  }

  /* 3. Zero-Gas revocation banner (preserves <strong> tag safely) */
  function renderZeroGasBanner() {
    const el = document.querySelector('[data-i18n="econ.zeroGas"]');
    if (!el) return;
    const strong = document.createElement('strong');
    strong.textContent = t('econ.zeroGasStrong');
    el.replaceChildren(strong, t('econ.zeroGasText'));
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
      btn.setAttribute('aria-label', fmt('quorum.share', { r, c, s: t(on ? 'quorum.online' : 'quorum.offline') }));
    });

    pill.dataset.valid = String(valid);
    pill.textContent = fmt(valid ? 'quorum.ok' : 'quorum.unmet', { n: active });
    statusText.textContent = valid
      ? fmt('quorum.stateOk', { n: active })
      : fmt('quorum.stateErr', { m: QUORUM_THRESHOLD - active });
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

    const perDaySuffix = t('econ.perDay');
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
    if (netSupplyDelta < 0n) deltaNote.textContent = t('econ.deltaNeg');
    else if (netSupplyDelta === 0n) deltaNote.textContent = t('econ.deltaZero');
    else deltaNote.textContent = t('econ.deltaPos');

    document.getElementById('out-net75').textContent = formatInt(permanentNetBurn);
    document.getElementById('out-budget').textContent = formatInt(securityBudget);
    document.getElementById('out-recycle').textContent = fmt('econ.recycled', { n: formatInt(recycledQtn) });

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
