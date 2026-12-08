# QuantumTrust Network Landing Page (`apps/web/`)

Zero-dependency bilingual (**English / 简体中文**) static site for `https://quantumtrust.network`, implementing the **HSM Monolith × Quorum `Q`** brand identity (`../../brand/`).

## Highlights

- **Zero build step & zero external runtime CDNs**: plain semantic HTML5, modern CSS (`color-scheme: dark`, `accent-color` + `@supports not` fallback, `text-wrap: balance/pretty`, `@supports ((animation-timeline: view()) and (animation-range: entry))` entry reveals), and vanilla JS.
- **Interactive protocol demos**:
  - **11-of-16 Quorum `Q` lattice**: toggle any of the 16 threshold root shares offline/online to verify `f = 5` Byzantine fault tolerance live.
  - **RFC 8659 DNS `CAA` record builder**: enter a domain and optional `issuewild` flag to generate and copy `0 issue "quantumtrust.network"`.
  - **Dual-Track root tabs (`Track B` vs `Track A`)**: accessible `focusgroup="tablist nomemory"` + `hidden="until-found"` with `beforematch` and keyboard arrow fallback.
  - **`pq_lock` one-way ratchet**: upgrade `ES256 (COSE -7)` to `ML-DSA-65 (COSE -49)` and experience classical downgrade rejection.
  - **Pure-integer (`BigInt`) E-RoT BME simulator**: adjust daily `MTC 7d`, `X.509 90d`, `PQ-vetKD`, and mint rate to inspect 75% permanent net burn, 25% EMA recycling, perpetual tail equilibrium (`3.942M QTN/yr`), and `35 / 40 / 15 / 7 / 3` five-pool allocation.
- **Self-contained deployment**: all required favicons, OpenGraph card (`1200×630`), logo mark, and machined HSM raster plates live in `apps/web/assets/`.

## Local Preview

```bash
python3 -B -m http.server 8080 --directory apps/web
# Open http://127.0.0.1:8080 (append ?lang=zh or ?lang=en to force language)
```

## Static Hosting

Deploy `apps/web/` directly as the publish root on Cloudflare Pages, GitHub Pages, Vercel, Netlify, or Nginx with no build command required.
