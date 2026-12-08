# QuantumTrust Network Landing Page (`apps/web/`)

Zero-dependency bilingual (**English / 简体中文**) static site for `https://quantumtrust.network`, implementing the **HSM Monolith × Quorum `Q`** brand identity (`../../brand/`).

## Layout

```text
apps/web/
├── wrangler.jsonc          # Cloudflare Pages config (`pages_build_output_dir: "./public"`)
├── README.md               # Not uploaded to Pages
└── public/                 # Clean static deploy artifact root
    ├── _headers            # Cloudflare Pages security headers (CSP/HSTS) & cache policy
    ├── index.html
    ├── styles.css
    ├── app.js
    ├── llms.txt                # English protocol & Devnet v0.5.0 summary for AI/LLMs
    ├── llms-zh.txt             # Simplified Chinese protocol summary for AI/LLMs
    └── assets/                 # Self-contained favicons, logo-mark, OG card & HSM plates
```

Keeping static assets under `public/` prevents `wrangler.jsonc` and `README.md` from being published as public URLs.

## Local Preview

```bash
# Quick stdlib server
python3 -B -m http.server 8080 --directory apps/web/public

# Or Cloudflare Pages emulator (also applies public/_headers)
cd apps/web && npx wrangler pages dev
# Append ?lang=zh or ?lang=en to force language
```

## Deploy to Cloudflare Pages (`quantumtrust.network`)

### Option 1: Git Integration (Recommended)

1. In **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**, select `quantumtrust-network/qtn`.
2. Set:
   - **Project name**: `quantumtrust-web` (matches `wrangler.jsonc`)
   - **Production branch**: `main`
   - **Root directory**: `apps/web`
   - **Build command**: *(leave empty)*
   - **Build output directory**: `public`
3. Deploy.

### Option 2: Direct Upload via Wrangler CLI

```bash
cd apps/web
npx wrangler login
npx wrangler pages project create quantumtrust-web --production-branch main
npx wrangler pages deploy
```

### Bind Custom Domain (`quantumtrust.network`)

Cloudflare Pages does **not** accept `routes` / `custom_domain` inside `wrangler.jsonc`. Bind the domain in the dashboard after the first deployment:

1. Open **Workers & Pages → `quantumtrust-web` → Custom domains → Set up a custom domain**.
2. Add `quantumtrust.network` (and optionally `www.quantumtrust.network`, redirected to apex via a Cloudflare Redirect Rule).
3. If the `quantumtrust.network` zone is already on Cloudflare DNS, Cloudflare creates the apex `CNAME` (flattened) and provisions the TLS certificate automatically.

> **DNS `CAA` note for Universal SSL**: Do not publish *only* `0 issue "quantumtrust.network"` on the live `quantumtrust.network` zone until Track A is trusted by public browsers. While Cloudflare Universal SSL serves the site, allow Cloudflare's issuing CAs (e.g. `pki.goog` / `letsencrypt.org`) or let Cloudflare manage automatic `CAA` records when binding the domain.
