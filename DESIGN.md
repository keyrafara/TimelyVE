# Shaq Cloud design direction

Rewritten 2026-12-20 late evening at Yar's direction: "semua komponen
keyrafara dipake kecuali logo, semua komponen web punya UI sendiri
seperti dropdown, scrollbar, popup dan komponen lainnya" and "kalau
bisa jadi satu aplikasi aja jangan dipisah". So: ONE application —
the design system (app.css v14 layer) and component library
(src/assets/ui/components.js) are embedded in the same Rust binary
that serves the API. No separate frontend service, domain, or deploy
step. A full React rewrite was deliberately not done: it would have
discarded the proven console/wizard/event logic (210 API call sites)
for presentation gain; instead keyrafara's React components were
ported 1:1 in behaviour to the embedded component library.

## Identity (keyrafara.com, logo/mascot excluded)

- Monochrome neo-brutalism: ink `#111111` on paper `#ffffff`, smoke
  `#efefef`, mist dotted ground (`radial-gradient` 1.3px dots, 24px).
- Baloo 2 display + Nunito body, subset woff2 embedded in the binary
  (`/assets/baloo2.woff2`, `/assets/nunito.woff2`); mono system stack
  with tabular numbers for IPs/sizes/percent.
- Panels: surface fill, 3px border, 16px radius, hard shadow
  `4px 4px 0` (keyrafara `.panel`). Buttons `.btn`/`.btn-ink`:
  2.5-3px border, 10px radius, `2px 2px 0` shadow, hover lift,
  active press-into-shadow. Fields `.field`: 3px border, 10px radius,
  paper fill. Tags `.tag`: 2px border, 6px radius, smoke fill.
- Every atom has its own UI: custom select listbox popup
  (components.js, native select kept hidden for form semantics —
  same principle as keyrafara Checkbox), themed tooltip replacing
  native title, dropdown/context menu, modal/dialog popup, toast,
  drawer, tabs/chips, badge/status tag, progress bar, scrollbar
  (12px pill thumb), checkbox (drawn box + SVG tick), radio, switch,
  range, file button, disclosure chevron, pagination, breadcrumb,
  table with dashed row separators (FormatList pattern).
- Dark: keyrafara token swap — bg `#141414`, surface `#1b1b1b`,
  border `#3a3a3a`, shadow `#050505`, ink text `#e4e4e4`. Light is
  default. Status/danger colors are the one addition (a hypervisor
  must show running/stopped/error), kept as bordered tags.
- Console stays dark and readable inside its panel; mobile terminal
  toolbar and prompt-on-attach unchanged.

## Rules that stay

- Function never changes for style; default guest bridge is vmbr1.
- Mobile 360/390: one-row navbar, uniform 44px controls, zero
  overflow, nothing clipped (More included).
- CSS: v14 layer at the end of app.css is the single authority for
  theme surfaces and component visuals; earlier layers keep layout
  mechanics only. Do not stack a new layer over a conflict.
- Status colours always pair with a text label.

## Previous direction (superseded)

AgentCake cream/pink (v11-v13) below, kept for history.

## What this product is

A hypervisor panel for one operator running his own home server and a
shared Batam VPS, opened at odd hours, often from a phone. It should
feel friendly and unmistakable, not like Proxmox and not like a generic
SaaS dashboard.

## Identity (copied from the reference)

- Warm cream ground `#fbf3e4`, ink text `#2a1c10`.
- Every surface is a card: white/cream fill, **2px ink border**,
  **16-24px radius**, **hard offset shadow** (`4px 4px 0 ink`, no blur).
- Hero/first metric card is peach `#fbe3d3`; login card is peach too.
- Primary CTA is pink `#f04e7e` pill with ink border and hard shadow;
  buttons press down (translate 2px, shadow collapses) on active and
  lift 1px on hover.
- Data bars are thick (16px) pill tracks with ink border; fills are
  orange `#f06423` for usage and blue `#2563eb` for progress — the
  orange/blue segmentation of the reference.
- Chips, badges, status tags and tabs are pills with 2px ink borders;
  the active nav/tab pill is white with hard shadow, siblings plain.
- Navbar is cream with a thick 2px bottom rule, logo left, pill
  controls right. One row on mobile.
- Typography is bold rounded system sans (`ui-rounded` first), giant
  metric numerals (2rem, weight 800), small bold labels above numbers,
  metric cards in a clean grid.
- Detail panels are stacked rounded cards; tables live inside cards
  with hairline row rules; form controls are white, 12px radius, 2px
  ink border, hard-shadow focus. No native browser rendering.
- Console terminal stays dark brown-black and readable inside its
  rounded card; terminal keys are pills with hard shadows.

## Dark variant

Same language on **neutral charcoal** (v13: Yar judged v12 dark
"tetep jelek dark mode kok kuning" — brown surfaces with glowing
cream borders). Bg `#101012`, cards `#1d1d21`, measured light-grey
2px borders `#b9b9c0`, **black** hard shadows, muted rose-grey hero
`#2c2027`, warm-white text `#f6f3ee`, pink/orange/blue accents stay
alive, controls inset darker than cards. The AgentCake character in
dark comes from shape, radius, firm borders and accents — never a
yellow/brown cast. Cream light remains the primary face and default.

Layout proportions (v12): tree pane 208px, context pane 168px, content
gets the room; a panel framing metric cards is a plain section (no
double border/shadow nesting), metric cards carry the card treatment;
mobile metrics are a compact 2-column grid, never tall slabs; tasks
dock header 40px desktop / 44px mobile.

## Rules that stay

- Function never changes for style; default guest bridge is vmbr1.
- Mobile 360/390: one-row navbar, uniform 44px controls, zero
  overflow, nothing clipped at the edge.
- CSS: one authority per property. The v12 layer at the end of `app.css` owns theme
  surfaces, shell proportions, metric grids and dock; v11 owns the
  AgentCake tokens; v10 owns atomic controls.
  Do not stack a new layer over a conflict — restate in place.
- Status colours always pair with a text label.
