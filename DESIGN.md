# Keyhold design system: Graphite

Dark only, calm and dense. One accent.

## Colour tokens (`ui/styles.css` `:root`)
| Token | Value | Use |
| --- | --- | --- |
| `--bg` | `#0e0f10` | Window background, inputs |
| `--surface` | `#17191b` | Sidebar, cards |
| `--surface-2` | `#1e2124` | Hover, avatars |
| `--border` | `#26292c` | Dividers |
| `--text` | `#ecedee` | Primary text |
| `--muted` | `#9ba1a6` | Labels, secondary text |
| `--accent` | `#3ddc97` | Primary button, 2FA codes, focus ring |
| `--danger` | `#f2555a` | Errors, delete hover, code about to expire |
| `--warning` | `#f2c14e` | Approval warnings (lookalike host, unknown service) |

## Type and icons
- Geist Variable for UI, Geist Mono Variable for passwords and 2FA keys. Codes use tabular figures.
- Lucide icons, 1.75 stroke, 14-16 px.

## Motion
- `--dur-fast` 120 ms (hover, press), `--dur` 180 ms (screens, toasts), easing `cubic-bezier(0.2, 0, 0, 1)`.
- Screens and toasts rise 6 px and fade in. Buttons scale to 0.97 when pressed. `prefers-reduced-motion` removes movement.

## Behaviour
- Value moment: the first live 2FA code after saving a login.
- Delete has an Undo toast, not a confirm dialog. At most two toasts on screen, at the bottom right of the content pane (clear of the sidebar); the same message again replaces the old one. Screens keep room at the bottom to scroll their last buttons clear of toasts.
- Agent requests waiting for approval come first on the Agent access screen, with a badge in the sidebar and a taskbar flash.
- Forms keep no draft between sessions on purpose: drafts would put secrets on disk unencrypted.
