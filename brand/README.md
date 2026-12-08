# QuantumTrust Network Brand Assets

Visual direction: **HSM Monolith** (`NO BLUR · NO FLOAT · DISCRETE GRID`)  
Primary mark: **Quorum `Q`** (`11-of-16` threshold `ML-DSA-65` genesis root lattice)

## Geometry & Meaning

The mark lives on an exact `4 × 4` integer lattice (`16` nodes inside a `64 × 64` viewBox, `11×11` cells, `4`-unit gutters, `4`-unit outer margin):

```text
■ ■ ■ □   row 0: 3 active, 1 hollow
■ □ □ ■   row 1: 2 active, 2 hollow
■ □ ◆ ■   row 2: 3 active (1 gold tail), 1 hollow
□ ■ ■ ◆   row 3: 3 active (1 gold tail), 1 hollow
```

- **11 active shares** (`9` Bone Silver + `2` Gold Pin diagonal tail joined along `y = x`) map directly to the genesis **`11-of-16`** threshold `ML-DSA-65` root (`QuantumTrust Root G1`).
- **5 hollow slots** map to Byzantine fault tolerance **`f = 5`**.
- The pattern is **100% reflection-symmetric across `y = x`**.

## Color Palette

| Token | Hex | Role | Contrast vs `#0B0D10` |
| :--- | :--- | :--- | :---: |
| `basalt` | `#0B0D10` | Primary dark surface (anodized HSM body) | — |
| `basaltDeep` | `#07090B` | Terminal / code wells | — |
| `titanium` | `#14181F` | Machined card / panel surface | — |
| `border` | `#272D38` | 1 px hairline structural rule | — |
| `bone` | `#F0EFEA` | Primary text & active ring shares | `16.9:1` |
| `silver` | `#A4AAB6` | Secondary body copy | `8.3:1` |
| `slate` | `#8B93A3` | Muted metadata & coordinates | `6.3:1` |
| `goldPin` | `#D9A441` | Single brand accent (contact pins, CTAs, Q tail) | `8.7:1` |
| `coralSignal` | `#E05A47` | Semantic alert only (burn, revocation, unmet quorum, 2027 deadline) | `5.3:1` |

For light paper/documentation surfaces (`logo-mark-light.svg`, `wordmark-light.svg`), ink shifts to `#0E1116` and Gold Pin deepens to `#B58222` (`#946714` for small uppercase text, WCAG AA `5.0:1` on white).

## Asset Inventory

| File | Format / Size | Usage |
| :--- | :--- | :--- |
| `logo-mark.svg` | SVG (`64×64` viewBox) | Primary transparent mark on dark backgrounds |
| `logo-mark-light.svg` | SVG (`64×64` viewBox) | Transparent mark on light backgrounds |
| `logo-mark-mono.svg` | SVG (`currentColor`) | Single-color engraving, print, stamps |
| `logo-mark-1024.png` | PNG (`1024×1024`) | High-resolution transparent raster mark |
| `wordmark-dark.svg` | SVG (`460×88`) | Horizontal lockup for dark headers / GitHub dark mode |
| `wordmark-light.svg` | SVG (`460×88`) | Horizontal lockup for light headers / GitHub light mode |
| `favicon.svg` | SVG (`64×64`) | Dark basalt HSM badge icon for modern browsers |
| `favicon.ico` | ICO (`16, 32, 48`) | Legacy multi-resolution favicon |
| `favicon-16x16.png` | PNG (`16×16`) | Pixel-aligned browser tab icon |
| `favicon-32x32.png` | PNG (`32×32`) | HiDPI browser tab icon |
| `apple-touch-icon.png` | PNG (`180×180`) | iOS / iPadOS home-screen icon |
| `avatar-github.svg` / `github-avatar.png` | SVG / PNG (`512×512`) | Square & circular-crop-safe GitHub / social avatar |
| `og-card.svg` / `og-card.png` | SVG / PNG (`1200×630`) | OpenGraph & Twitter link preview card |
| `banner-ascii.txt` | UTF-8 text | Unicode & 7-bit ASCII terminal banners (`qtn-cli`) |
| `tokens.json` | JSON | Canonical color, radius, typography & lattice matrix tokens |

## Usage Rules

- Keep clear space around `logo-mark` equal to at least **1 lattice cell width** (`11/64` of the mark width).
- Use **`2px` sharp radius** across UI controls to stay faithful to the hardware aesthetic.
- **Do not** add neon glow, purple/cyan gradients, drop shadows, blur, or tilt/skew the `4×4` lattice.
- **Do not** alter the `11` active / `5` hollow count; it is a protocol constant, not arbitrary decoration.
