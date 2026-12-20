# Shaq Cloud design direction

Rewritten 2026-12-20 at Yar's direction. He supplied two AgentCake
dashboard screenshots and asked for that design language copied
exactly ("plek ketiplek copy paste total") — the language, not the
AgentCake name or logo. This replaces the graphite/amber direction.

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
