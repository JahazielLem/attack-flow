# Fork synchronization — 4 December 2026

Merged upstream `center-for-threat-informed-defense/attack-flow` at `5f904bb7`
(19 commits since `0bd4a2d4`).

## Integration decisions

- Take upstream's chat pane, LiteLLM / AI SDK providers, red-team tests, presentation
  themes, horizontal layout and TLP warning.
- Follow upstream in moving D3FEND from the TTP selector to countermeasure objects.
  Existing `D3F` TTP selections on actions are no longer offered.
- Merge upstream's D3FEND `countermeasure` and the fork's card into one template. It
  stays blue and exports as `course-of-action`; `x-countermeasure` is still imported.
- Keep SPARTA, Space Shield, subtechniques, RF observables, red action cards,
  Catppuccin (now covering red-team tests) and the fork's splash screen.
- `config/providers.yml` is now untracked; copy it from `providers.yml.example`.

## Space frameworks in AI generation

The shared prompt (`config/ai-prompts.json`) now allows SPARTA and ESA Space Shield.
It embeds the Space Shield ID catalog because models otherwise invent IDs; SPARTA
works from tactic IDs and ID format alone.
