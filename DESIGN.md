# Timely Cloud design system

Rewritten 2026-12-21 at Yar's direction: "semua komponen keyrafara
dipake kecuali logo, semua komponen web punya UI sendiri seperti
dropdown, scrollbar, popup dan komponen lainnya" and "kalau bisa jadi
satu aplikasi aja jangan dipisah".

ONE application: the design system (`src/assets/app.css`) and the
component library (`src/assets/ui/components.js`) are embedded in the
same Rust binary that serves the API — no separate frontend service,
domain or deploy step. A full React rewrite was deliberately not done:
it would have discarded the proven console/wizard/event logic (210 API
call sites) for presentation gain. keyrafara's React components were
ported 1:1 in behaviour to the embedded component library instead.

Logo and mascot are the only things not taken from keyrafara; everything
else — palette, type, geometry, shadows, controls, popups, scrollbars —
follows keyrafara.com.

## 1. Tokens (keyrafara, light is default)

| role | value |
| --- | --- |
| paper / bg / surface | `#ffffff` |
| smoke (fills, hovers) | `#efefef` |
| mist (dotted ground) | `#d4d4d4` |
| ink / border / shadow | `#111111` |
| radius | card `16px`, field `10px`, tag `6px`, pill `999px` |
| shadow pop | `2px 2px 0` (sm) · `4px 4px 0` (md) · `7px 7px 0` (lg) |
| display font | Baloo 2 (`/assets/baloo2.woff2`, embedded — no external fonts) |
| body font | Nunito (`/assets/nunito.woff2`, embedded) |
| mono | system stack, tabular numbers for IPs / sizes / percent |

Monochrome primary (ink on paper) is the whole brand. Status colour is
the one addition a hypervisor needs — `--ok/--warn/--danger` plus their
tag backgrounds — and a status colour always pairs with a text label.

Dark mode is a pure token swap on `<html data-theme="dark">`
(section 7): paper `#141414`, surface `#1b1b1b`, smoke `#222222`, mist
`#262626`, ink `#e4e4e4`, border `#3a3a3a`, shadow `#050505`. Both
states declare `color-scheme` so native widgets (scrollbar, date
picker, autofill, form controls) follow automatically.

## 2. One file, eight sections, in this order

`src/assets/app.css` is the single authority for every visual property.
Each property is defined exactly once; a later section may only restate
a token or add a state, never fight an earlier rule.

```
1. TOKENS          @font-face, :root palette, geometry, control scale, fonts
2. BASE            reset, body + mist dot ground, type, focus, scrollbar
3. ATOMS           buttons, fields, checkbox/radio/switch/range, tags, progress
4. MOLECULES       panel, metric, table, form, menu, modal, wizard, login,
                   console, dock, toast, kf-select, kf-tooltip
5. LAYOUT          3-pane shell, top bar, tree, context, main, dock
6. RESPONSIVE      >=1280 · <=900 · <=480 · <=380 · pointer:coarse
7. DARK MODE       [data-theme="dark"] token swap + native widget fixes
8. REDUCED MOTION  prefers-reduced-motion + the one entrance animation
```

Do not stack a new layer over a conflict — restate in place, in the
section that owns the property.

Class hooks with no visual rule are intentional and must stay:
`bm-check`, `role-administrator`, `role-pveadmin`, `net-table-wrap`
(used alongside `.table-wrap`). Everything else the JS references is
styled here; grep both directions after any change.

## 3. Components — every control has its own UI

| component | markup / class | UI lives in |
| --- | --- | --- |
| select (listbox) | native `<select>` (visually hidden) + `.kf-select-*` | `ui/components.js` |
| tooltip | replaces native `title` → `.kf-tooltip` | `ui/components.js` |
| toast | `showToast()` → `.toast` in `#toast-slot` | `ui/components.js` |
| dropdown | `<details class="action-menu">` + `.action-menu-pop` | markup `app.js`, paint `app.css` |
| context menu | `#tree-ctx-menu` (`.ctx-menu`, `.ctx-menu-item`) | markup `app.js`, paint `app.css` |
| modal | `<dialog class="modal">` + `.modal-card/-header/-footer` | markup `app.js`, paint `app.css` |
| wizard | `.modal-wizard` + `.wiz-tab` / `.wiz-panel` | markup `ui/wizards.js`, paint `app.css` |
| drawer | `.drawer` + `.drawer-form` / `.field-group` | markup `app.js`, paint `app.css` |
| form controls | input / select / textarea / checkbox / radio / switch / range / file | native semantics, painted `app.css` |
| tabs & chips | `.tab`, `.chip`, `.dock-tab`, `.wiz-tab` | `app.css` |
| status tag | `.status-tag` + `status-running/stopped/paused/hibernated/error` | `app.css` |
| progress | `.bar`/`.bar-fill`, `.progress-bar`/`.progress-fill`, `.tree-usage` | `app.css` |
| scrollbar | `::-webkit-scrollbar` 12px pill thumb + `scrollbar-width: thin` | `app.css` |

The native `<select>` stays in the DOM so form submission, `.value`
reads and `change` listeners keep working exactly as before — only the
presentation is replaced (the same principle as keyrafara's
Checkbox/Disclosure components).

## 4. Responsive breakpoints

| width | what changes |
| --- | --- |
| ≥1280 | more generous padding, metric grid `minmax(240px,1fr)`, gauge `210px` |
| ≤900 | drawer nav, one-row top bar, 44px controls, `--ctl-font:16px` (no iOS zoom), stacked panel heads, action row wraps without clipping **More**, tables scroll horizontally with a short edge fade, dock columns ellipsis (Message folded), modals fit the viewport, wizard footer never covers fields |
| ≤480 | compact metric/gauge cards, 2-column metric grid, tighter modal width |
| ≤380 | grid gap `8px`, smaller gauge numerals and brand |
| `pointer: coarse` | 44px rows for tree items, dropdown and context-menu items |

The 3-pane shell collapses to a single column at ≤900; splitters hide;
the tree becomes a backdrop drawer (`.pve-tree-pane.open`).

## 5. Rules that never change

- Function never changes for style. Default guest bridge stays `vmbr1`.
- Console prompt appears immediately on attach, no Enter required.
- Polling re-renders never flicker, reset scroll/focus, or replay
  animation — `.view-enter` runs on view change only, never on a poll.
- Typed values and focus survive re-render.
- No external font or CDN request: both woff2 are embedded in the binary.
- Cache-bust every asset import with `?v=<date><letter>` in
  `index.html` (stylesheet + module entry) and in each JS `import`
  (currently `20261221c`); bump the letter everywhere at once.
- Mobile 360/390: one-row navbar, uniform 44px controls, nothing
  clipped at the edge.
- Keep changes uncommitted for Yar's review unless he says otherwise.


Logo Timely Cloud: maskot jam bulat ramah dengan ring C dan monogram T solid, digambar ulang sendiri sebagai SVG orisinal monochrome; adaptasi terinspirasi maskot jam untuk pemakaian pribadi, bukan komersial, bukan aset Marvel.
