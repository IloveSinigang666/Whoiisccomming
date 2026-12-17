# Who is comming — Landing Page Design Specification

## Design System (matches Dashboard)

### Colors
```css
:root {
  --bg: #09090b;                    /* zinc-950 */
  --bg-elevated: #18181b;           /* zinc-900 */
  --glass: rgba(9, 9, 11, 0.25);    /* rgba(9,9,11,0.25) */
  --glass-border: rgba(255,255,255,0.06);
  --fg: #fafafa;                    /* zinc-50 */
  --fg-muted: #71717a;              /* zinc-500 */
  --fg-subtle: #52525b;             /* zinc-600 */
  --accent-red: #ef4444;            /* red-500 */
  --accent-yellow: #eab308;         /* yellow-500 */
  --accent-green: #10b981;          /* emerald-500 */
  --accent-blue: #3b82f6;           /* blue-500 */
}
```

### Typography
- **Font**: `Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`
- **Scale**: 
  - Display: `clamp(2.5rem, 5vw, 4rem)` / 1.1 / -0.02em
  - H1: `clamp(1.75rem, 3vw, 2.5rem)` / 1.2 / -0.01em
  - H2: `clamp(1.25rem, 2vw, 1.5rem)` / 1.3
  - Body: `1rem` / 1.6
  - Small: `0.8125rem` / 1.5
  - Mono: `ui-monospace, SFMono-Regular, "SF Mono", Menlo, monospace`

### Spacing
- Base unit: `8px`
- Scale: `4, 8, 12, 16, 24, 32, 48, 64, 96, 128`

### Effects
- Glass: `background: var(--glass); backdrop-filter: blur(14px); border: 1px solid var(--glass-border);`
- Border radius: `12px` (cards), `8px` (buttons), `4px` (badges)
- Transitions: `150ms ease-out` (hover), `300ms ease` (panel)

---

## Page Structure (Wireframes)

### 1. Hero (100vh min)
```
┌─────────────────────────────────────────────────────────────┐
│  [logo] Who is comming                          [Demo] [GH] │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│     Who is comming                                          │
│     Real-time network visibility,                           │
│     honest geolocation                                      │
│                                                             │
│     [View Live Demo]          [Deploy in 5 min]             │
│                                                             │
│     ┌─────────────────────────────────────────────────┐    │
│     │  [Animated canvas: world with real arcs]        │    │
│     │  ~300px tall, loops live traffic                │    │
│     └─────────────────────────────────────────────────┘    │
│                                                             │
│     "No fake coordinates. No simulated traffic.            │
│      Real bytes. Real RTT. Real threats."                  │
└─────────────────────────────────────────────────────────────┘
```

### 2. Problem/Solution (alternating cards)
```
┌──────────────────────────┐  ┌──────────────────────────┐
│  ❌  Typical Tools       │  ✅  Who is comming        │
├──────────────────────────┤  ├──────────────────────────┤
│  City dots from MaxMind  │  │  RTT-constrained arcs   │
│  Simulated traffic       │  │  Real bytes, real RTT   │
│  Red = "bad IP"          │  │  Red = measured volume  │
│  Cloud-only dashboards   │  │  Your hardware, your data│
└──────────────────────────┘  └──────────────────────────┘
```

### 3. Live Screenshot Carousel (3 panels, auto-advance 6s)
```
┌─────────────────────────────────────────────────────────────┐
│  ◄  1/3  ►                                                    │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  [Screenshot: Global view with arcs]                │    │
│  └─────────────────────────────────────────────────────┘    │
│  Global View — Real arcs, honest geo                      │
│  • Inbound attack (red)  • Outbound burst (yellow)        │
│  • Heavy traffic (red)   • RTT-impossible stubs (dashed)  │
└─────────────────────────────────────────────────────────────┘
```

### 4. Architecture Diagram (SVG, hover details)
```
[Windows Collector] ──raw IPv4──▶ [Ingestion API] ──TSDB──▶ [Redis] ──WS──▶ [Dashboard]
     │                               │                        ▲
     ▼                               ▼                        │
[eBPF Agent] ────────────────────────┘                        │
     │                                                       │
     └──────── Deep Inspect (ICMP burst) ───────────────────┘
```

### 5. Quick Start (code block + steps)
```
┌─────────────────────────────────────────────────────────────┐
│  Quick Start                                                 │
├─────────────────────────────────────────────────────────────┤
│  $ git clone github.com/... && cd whoiscomming              │
│  $ cp .env.example .env   # edit if needed                  │
│  $ docker compose up -d                                       │
│  $ ./netscope-collector.exe   # admin, double-click         │
│  $ open http://localhost:3000                                │
└─────────────────────────────────────────────────────────────┘
```

### 6. Differentiators (icon grid, 4 columns)
```
┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐
│  🔬     │ │  🛡     │ │  🏠     │ │  ⚡     │
│Physics  │ │Honest   │ │Air-gap  │ │Deep     │
│Checked  │ │Red      │ │Ready    │ │Inspect  │
│Geo      │ │         │ │         │ │On Demand│
└─────────┘ └─────────┘ └─────────┘ └─────────┘
```

---

## Interactive Behaviors

| Element | Hover | Click | Scroll |
|---------|-------|-------|--------|
| Hero CTA | Lift + glow | Navigate | Parallax canvas (10%) |
| Screenshot cards | Zoom 1.02x | Pause carousel | — |
| Architecture nodes | Tooltip + highlight | Scroll to section | — |
| Code block | Line highlight | Copy button | — |
| Differentiator icons | Scale 1.1x | — | Fade-in on viewport |

---

## Responsive Breakpoints
- **Desktop**: ≥1024px (full layout)
- **Tablet**: 768–1023px (2-col grids → 1-col, carousel dots)
- **Mobile**: <768px (stacked, hamburger nav, reduced hero canvas)

---

## Performance Budget
- **HTML + CSS + JS**: < 50 KB gzipped
- **Fonts**: Inter variable (WOFF2, ~50 KB)
- **Hero canvas**: < 10 KB JS, 60fps on 5yr-old hardware
- **LCP**: < 1.5s on 3G
- **No external deps** (no analytics, no CDN fonts)