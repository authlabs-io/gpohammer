# powershell-yaml, checked in

The YAML module GPOHammer needs (AGENTS.md, pinned version), carried by the installer so setup
does not fetch it (decision 497 item 7). It is third-party code under the Apache-2.0 licence
(`0.4.12/LICENSE`; YamlDotNet's MIT notice is in `lib/*/LICENSE.txt`), kept byte for byte as
PSGallery publishes it, and never linted (`tooling/lint.ps1` skips `installer/lib/`;
`.gitattributes` marks the folder binary so no line-ending rewrite changes a hash). An upgrade is a
decision. `tests/installer/powershellyaml.Tests.ps1` pins every hash below and refuses an unlisted file.

Taken from https://www.powershellgallery.com/api/v2/package/powershell-yaml/0.4.12 (a zip); the
package's `[Content_Types].xml`, `_rels/`, `package/` and `.nuspec` are dropped, as `Save-Module`
drops them. Each file below is identical to this PC's installed 0.4.12 copy.

All paths are under `0.4.12/`.

| File | SHA-256 |
|---|---|
| `build.ps1` | `1B239ED96F566421B9AD8B49EF36B2586D3DAD41D4555397B539C4691B729124` |
| `LICENSE` | `929F1557083885C9EA16BE5EF9112B55C415E6B3867279B996ED4ABC5D93B271` |
| `powershell-yaml.psd1` | `B17D30F63EEE0FD5E5BB074043045C499E87B254C044CE5B1A5E71DF2DD8C469` |
| `powershell-yaml.psm1` | `415B0DE1B4D5AF6980EC50316D3267FA19663B7DBF809D219783B41ED39B2E5D` |
| `README.md` | `D64F022A08CF7F406F38F6CE69F1DD0DE2155BA393E39E1609772BBABD0831EF` |
| `lib/net47/LICENSE.txt` | `DAEA8B7F1B2BAB48EA12AD50B0CE91634669D99D7DD0CB64AED8DFFEEEF69ED3` |
| `lib/net47/PowerShellYamlSerializer.dll` | `A5BDD33675629CA88CF05CD08150A19A69BC20B21CBE1D1E5E55FE63A332062A` |
| `lib/net47/YamlDotNet.dll` | `D35C770D92632BD94BBA4203DB05EEE5EBCE6E6EA6D92E7EBE8997A942B5321C` |
| `lib/net47/YamlDotNet.xml` | `9A39A8C9122B6C146AD39CCC373F596F277F4B4B998BC2D4DFC18C8368A2F555` |
| `lib/netstandard2.1/LICENSE.txt` | `DAEA8B7F1B2BAB48EA12AD50B0CE91634669D99D7DD0CB64AED8DFFEEEF69ED3` |
| `lib/netstandard2.1/PowerShellYamlSerializer.dll` | `C9193F2FB5AFA40AF61D908589FDD0929AB58472BE215FC2AFB692194D53210D` |
| `lib/netstandard2.1/YamlDotNet.dll` | `D7543A03A69F14CA1E302AA2BBB09777200B72E0C6DB0D0EB7614593F5C33E0F` |
| `lib/netstandard2.1/YamlDotNet.xml` | `9A39A8C9122B6C146AD39CCC373F596F277F4B4B998BC2D4DFC18C8368A2F555` |
| `Tests/powershell-yaml.Tests.ps1` | `29602F1E025EA0986C5286718E4E5F090F3B813BFD81A7876AEFAFCF943DEABD` |
