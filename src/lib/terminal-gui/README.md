# Terminal.Gui, checked in

The terminal UI library (decision 496, ADR-0002 rule 5c). Loaded only by
`src/adapters/TerminalUi.ps1`; no other file in `src/` loads it. An upgrade is a decision.

| File | Package | Taken from | SHA-256 |
|---|---|---|---|
| `Terminal.Gui.dll` | Terminal.Gui 1.19.0 (MIT) | `lib/net8.0/` of https://api.nuget.org/v3-flatcontainer/terminal.gui/1.19.0/terminal.gui.1.19.0.nupkg | `05984557F5850A66A0F7EA26570FE905963AD7AD9F0D73FD4F50567797F107A5` |
| `NStack.dll` | NStack.Core 1.1.1 (MIT) | `lib/netstandard2.0/` of https://api.nuget.org/v3-flatcontainer/nstack.core/1.1.1/nstack.core.1.1.1.nupkg | `6741B4DDD62FD34A8E688C50E0EE20FADE1B467A841C42ECD2B42C4760CD8EDC` |
| `LICENSE-Terminal.Gui.txt` | | `LICENSE` of github.com/gui-cs/Terminal.Gui at tag v1.19.0 | `2A7331C273B7C121F5E1F6F10E13D279A739AC310C49B56F2FB251D0490988D0` |
| `LICENSE-NStack.txt` | | `LICENSE.md` of github.com/migueldeicaza/NStack, main | `CE9D75E04A9C29DF0479D167ED80DD98FBEE7432B78E0C2DE8BD5BEEEF188146` |

Loaded only by `src/adapters/TerminalUi.ps1` (ADR-0002 rule 5c).
