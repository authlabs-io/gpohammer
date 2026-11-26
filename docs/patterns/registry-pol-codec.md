# Pattern: the `Registry.pol` codec

Implements **ADR-0005** (Sysvol write model, rules 1–4), **ADR-0006** (output and errors) and
**PRD-0001**. Source: `src/codecs/RegistryPol.ps1`, `src/types/GpoHammerException.ps1`. Spec:
`tests/codecs/registrypol.Tests.ps1`.

Copy these verbatim. The byte layout they encode is in
`docs/reference/gpo-data-sources.md`, verified against `tests/fixtures/pol/`.

## The record

One record is one `GpoHammer.RegistryPolRecord`. It is a typed object, not a string, not a
hashtable, not a dictionary (ADR-0006 rule 1). The codec derives `Size` from `Data` and never carries
it independently of `Data`. That makes a round-trip impossible to corrupt silently.

```powershell
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.RegistryPolRecord'
                Position   = $Position
                Key        = $Key
                Value      = $Value
                Type       = $Type
                TypeName   = $typeName
                Size       = [uint32]$Data.Length
                Data       = $Data
            }
```

`Position` is 1-based and is the record's index in the file. The record carries it so a failure
can name the record that caused it.

## The file

```powershell
        [pscustomobject]@{
            PSTypeName = 'GpoHammer.RegistryPolFile'
            Signature  = [System.Text.Encoding]::ASCII.GetString($script:RegistryPolSignature)
            Version    = $Version
            Path       = $Path
            Record     = $Record
        }
```

`Path` is empty when the caller gave the codec bytes. `Record` is always an array, including when the
file holds no records.

## The typed failure

Every codec failure is a `GpoHammerException` with `Category = 'Codec'` and the ADR it enforces.
The message names the record by position and states the observed bytes.

```powershell
        if ($version -ne $script:RegistryPolFileVersion) {
            $text = "Registry.pol version $version is not 1"
            throw [GpoHammerException]::new($text, 'Codec', $script:RegistryPolAdr)
        }
```

## Decode: one record per call, cursor by reference

```powershell
        $version = Get-RegistryPolHeader -Byte $bytes
        $records = [System.Collections.Generic.List[object]]::new()
        $cursor = $script:RegistryPolHeaderLength
        $position = 0

        while ($cursor -lt $bytes.Length) {
            $position++
            $record = Get-RegistryPolRecord -Position $position -Byte $bytes -Cursor ([ref]$cursor)
            $null = $records.Add($record)
        }

        Get-RegistryPolFile -Version $version -Record @($records.ToArray()) -Path $sourcePath
```

`-Cursor ([ref]$cursor)` is how the record parser advances the file reader. A record parser that
returns a new offset as a value invites an off-by-one at every call site.

## Encode: re-validate, then frame

The encoder calls the **same** `Get-RegistryPolRecord` the decoder uses, in its `Build` parameter
set, before it writes a single byte. There is no second validator.

```powershell
            # $built, never $record: PowerShell variable names are case-insensitive, so $record is
            # this command's -Record parameter, and assigning it mid-loop replaces the input.
            $built = Get-RegistryPolRecord -Position $position -Key $key -Value $value -Type $type -Data $data

            $bytes.Add($script:RegistryPolOpenByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($built.Key))
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange([System.Text.Encoding]::Unicode.GetBytes($built.Value))
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)

            # BitConverter emits little-endian on every platform this project targets (ADR-0002).
            $bytes.AddRange([System.BitConverter]::GetBytes([uint32]$built.Type))
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange([System.BitConverter]::GetBytes([uint32]$built.Data.Length))
            $bytes.Add($script:RegistryPolSeparatorByte)
            $bytes.Add($script:RegistryPolNullByte)
            $bytes.AddRange($built.Data)
            $bytes.Add($script:RegistryPolCloseByte)
            $bytes.Add($script:RegistryPolNullByte)
```

## Allowed variants

- **Decode and encode are equally strict**, because both use one validator. Both accept
  the type values the corpus contains (`0, 1, 2, 3, 4, 5, 7, 11`) and refuse any other. (An
  earlier version of this file called decode "permissive". It is not.)
- A record may have an empty `Value` and empty `Data`. That is a real shape (key-only creation),
  not an error.
- `Set-RegistryPol` takes `-Record` as a parameter, not from the pipeline. Codecs never declare
  `SupportsShouldProcess`: they change nothing, so `-WhatIf` would only hide their output.
  `-WhatIf` belongs to the adapters that write SYSVOL (ADR-0001 rule 8, enforced both ways by
  `ShouldProcessForStateChanging`).
- `Get-RegistryPol` has two parameter sets: `-Byte` (the pure form the specs use) and `-Path` (a
  read-only convenience, `-AsByteStream`). The codec reads files. It never opens one for writing.

## What people get wrong

1. **Three separators, not four.** The fourth `3B 00` sits between `Size` and `Data`. A parser that
   reads `Size` and then the data bytes fails on the first record with a non-empty value. It
   takes two bytes for the start of `Data`, and they are `3B 00`.
2. **Reading names as ASCII.** Key and value names are UTF-16LE, null-terminated. Reading them as
   ASCII yields `S.o.f.t.w.a.r.e.` and a codec that then re-encodes it produces a file nothing
   reads.
3. **`$record` as a local.** PowerShell variable names are case-insensitive. Inside
   `Set-RegistryPol`, `$record` **is** the `-Record` parameter, and assigning it inside the
   `foreach` replaces the input with the record just built. The loop then runs once.
4. **Sorting, deduping, renumbering.** The encoder emits records in the order it is given. Order is
   data: it is the order the CSE applies them.
5. **Trusting `Size`.** Both paths check `Size` against `Data.Length`. A file whose `Size`
   lies is a typed failure. Do not repair it on the way out.
6. **Writing the file here.** This codec returns bytes. It never opens a file on SYSVOL, never
   touches `gpt.ini`, and never bumps a version. That is `Set-GpoRegistry`'s job (ADR-0005 rules
   1–2), and it comes after this.
