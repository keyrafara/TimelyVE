# Shaq Cloud design direction

Written 2026-12-20 for the Shaq Cloud fork, filtered through antislop
(miqdadbadjuber/anti-slop: core + antislop-ui + antislop-layoutmobile).
Antislop is the filter. This file is the direction.

## What this product is

A hypervisor panel for one operator running his own home server in
Probolinggo. It is opened at odd hours, often from a phone on a mobile
network, to answer one question fast: is everything running, and if not,
which guest needs attention. Every screen is a working surface, not a
showcase. Density is a feature. Decoration that slows scanning is a bug.

Dials: ENERGY 1 (calm), RHYTHM 2 (structured, some variation),
MOTION 1 (state feedback only, nothing loops, nothing floats).

## Identity

The panel should feel like well-kept equipment: a rack unit, a workshop
bench, a logbook. Warm graphite and paper tones instead of the default
blue-black tech palette. One signal colour, amber, borrowed from the
status lamp on hardware: it marks the single action or state that needs
the operator, and nothing else. If amber appears everywhere it stops
being a signal, so most of the interface is neutral ink on graphite or
paper, separated by hairline rules.

Swap test: with the logo removed, the warm neutral palette, the amber
signal, the ruled sections, and tabular mono metrics should still read
as this panel and not as a generic SaaS dashboard.

## Palette

Two core neutrals plus one accent. Status colours are functional, never
decorative, and always paired with a text label.

Dark (default, because the operator works at night and the console is
dark by nature):

- bg `#131518`, surface `#1a1d21`, surface-alt `#22262c`
- border `#2e333b`, border-control `#7a828e`
- text `#ece9e2`, text-muted `#a7adb8`
- accent (signal amber) `#e0a458`, accent-text `#1a1408`
- ok `#8fbf7f`, warn `#e0a458` with label, danger `#e06c5f`

Light (designed, not inverted: warm paper, ink text, deeper amber so
white text on the accent passes AA):

- bg `#f3f0e9`, surface `#fbfaf7`, surface-alt `#e9e4d8`
- border `#d8d2c4`, border-control `#6f6a5e`
- text `#1d1f23`, text-muted `#55534c`
- accent `#9a5b13`, accent-text `#ffffff`
- ok `#3f6d2e`, warn `#9a5b13` with label, danger `#b42318`

No gradients as colour treatment. No glow. No aurora or orb backgrounds.
No glassmorphism: surfaces are solid; the only translucency is the modal
backdrop dimming what is behind it, which is its job.

## Shape and elevation

Radius is a hierarchy tool, kept small and deliberate:

- 4px: inputs, tags, tree rows, table-adjacent controls
- 6px: buttons, menus, metric blocks
- 8px: panels, modals, login card, console frame
- Full round only where the shape is the meaning: avatar, status dot,
  toggle switch, progress track

Shadow exists only where a surface genuinely floats above another:
dropdowns, context menus, modals, the mobile drawer, toasts. Panels,
cards, and buttons sit flat on the page, separated by borders. Buttons
do not lift on hover; they change surface tone. Pressed state is a tone
change, not a scale animation.

## Typography

System sans for interface text: it loads instantly on a mobile network,
matches the operator's device, and carries no fashion statement.
Monospace only where the content is machine data: metrics, IDs, IP
addresses, console, log output. Numbers that change live use tabular
figures so columns do not jitter. Headings are sentence case, sized by
hierarchy, never wide-tracked uppercase decoration. Small section
labels may be uppercase at 11px because they label a region of a dense
screen, the way equipment is labelled.

## Layout

Structure follows the data:

- The three-pane shell (tree, context nav, workspace) stays, because it
  mirrors how the operator thinks: datacenter, node, guest.
- Summary metrics are a ruled table of readings, not identical stat
  cards with icons. A reading is label, value, capacity, bar.
- Panels are flat sections with a ruled header. One container layer per
  group; no card inside a card inside a card.
- Tables keep deciding fields early, rows separated by hairlines, hover
  is a quiet tone shift.
- Context navigation is a plain list on desktop and a scrollable row of
  rectangular tabs on mobile, not pills.
- Mobile is its own layout: one-row navbar (hamburger, brand, search,
  create, profile), drawer for the tree, stacked readings, action rows
  that scroll sideways instead of wrapping. Tap targets 44px on touch,
  with gaps between them.

## Motion

Motion answers one question: what just changed. Menus appear, the drawer
slides, a toggle flips. 120 to 180ms, ease-out, no bounce, no fade-up
on scroll, no pulsing dots. A status dot is solid because the state is
a fact, not an animation. All motion stops under
`prefers-reduced-motion`.

## Decisions and reasons (R-31)

- Amber accent: hardware status-lamp signal, one focal colour, distinct
  from the teal and indigo every generated dashboard ships with.
- Warm neutrals: separates the panel from blue-black defaults and keeps
  long night sessions easy on the eyes.
- Small radius: controls read as equipment, and radius differences mark
  hierarchy instead of decorating everything equally.
- Flat panels, shadow only for floating surfaces: elevation means
  "above the page", so it must be rare to mean anything.
- System sans plus mono for machine data: zero font download on mobile
  data, and the mono marks what the machine said.
- Ruled metric table over stat cards: readings are compared down a
  column, which cards prevent.
- Rectangular tabs over chips: navigation is structure, not a badge.
- Dark default with a real light theme: night operator plus a dark
  console, and the toggle ships both themes finished.
