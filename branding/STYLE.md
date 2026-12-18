# Visual identity — 01 (approved direction)

![Approved identity board](identity-board.png)

**CtrlAltDek** is the product name (case-sensitive in display). Use `ctrlaltdek` for repository/package/CLI identifiers. The three-key mark reads **Ctrl · Alt · Dek**. Deksy is the Scottish wildcat mascot. Deksy's Midnight Runners is a playful name for background workers, not a security or protocol term.

**Tagline:** Give your agents a screen of their own without giving them control of yours.

## Palette

| Token | Hex | Intent |
|---|---|---|
| Ink | #101820 | Dark shell and text on light surfaces |
| Ivory | #F5F1E8 | Light shell and text on dark surfaces |
| Mint | #52E3BC | Brand highlight, focus, primary action, healthy state |
| Persimmon | #FF6542 | Warning/attention accent |
 
Use explicit labels, icons and contrast to distinguish allowed, denied, pending, failed, unavailable and stale. Mint is not universal approval; a teal button in a simulated view cannot authorise an operation. Use ink text on bright mint/persimmon. On light backgrounds choose an accessible dark accent for small coloured text or use an ink label with a coloured marker. Design and test WCAG 2.2 AA contrast, keyboard focus, accessible names and non-colour status cues. The core's semantic red/amber/status shades may be extended with tested contrast; do not hard-code colour as policy.

## Type and style

- **Space Grotesk** for wordmark, headings and application text. Use system sans fallback.
- **IBM Plex Mono** for identifiers, timestamps, logs, commands and policy evidence. Use system monospace fallback.
- Self-host verified licensed font files when implementing; no runtime third-party font or tracking requests.
- Editorial engineering style: flat surfaces, warm ivory and near-black navy, thin dividers, assertive compact headings, generous hierarchy, restrained emphasis. Light and dark should share the same visual identity.
- Adopt the approved three keycaps as the mark. The supplied SVGs are starter vector interpretations for real UI and package use, while the approved raster board is the design reference. Do not treat raster approximations of typefaces as exact typography.
- Deksy: banded tail, striped fur, confident raised eyebrow, red/orange tartan scarf, mint trainers and a raised paw. Use as a sticker, small consent avatar, onboarding or empty state. Keep serious actions plainly labelled; mascot humour must not diminish consequences. The approved illustration remains in the board for now; extract or commission clean separate mascot assets as needed.
- Prioritise the TweetDeck-inspired information layout (independent full-height columns, horizontally scrollable, clear live status), with this distinct CtrlAltDek design.

## Assets

- `identity-board.png`: approved concept and reference.
- `logo.svg`: scalable keycap mark for light backgrounds.
- `logo-dark.svg`: scalable keycap mark for dark backgrounds.
- `app-icon.svg`: mint D keycap in an ink square.
- `wordmark.svg`: Space Grotesk-based outlined wordmark for dark backgrounds.
- `logo.png`, `logo-dark.png`, `app-icon.png`, `wordmark.png`: transparent raster exports of the starter vectors for README/web usage.
- `tokens.json` and `tokens.css`: starter design tokens, consumed by the real UI.

Keycap marks and wordmark paths use unmodified Space Grotesk glyph outlines; the font itself is not distributed here. See notices. Logo variants should be previewed at small sizes and contrast tested before release.

## Brand usage

Apache License 2.0 applies to repository assets unless otherwise noted, subject to its terms (including Section 6's treatment of trademarks). Permission to use the code does not imply affiliation or endorsement or grant rights to use a mark as the identity of an unrelated service or fork. Identify independently maintained distributions accurately. Do not imply registered trademark status; formal clearance and any registration remain outstanding. Provider marks mentioned in the product remain their respective owners' marks.
