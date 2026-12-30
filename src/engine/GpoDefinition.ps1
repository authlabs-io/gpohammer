# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO definition mapping - project decision 42, PRD-0006.
#
# Two directions over one GPO definition's content (the values Get-Declaration reads):
#   ConvertTo-GpoDefinition:   the value layers' state of one GPO -> content, for import;
#   ConvertFrom-GpoDefinition: content -> the value layers' typed state, for plan.
# Built one part at a time, each proved by a round trip over the domain: permissions (PRD-0006
# decision 6, ADR-0010); the security template (decision 5, ADR-0009); ADMX policies and raw
# registry settings (decisions 3 and 4, ADR-0008); and the head, which is name, status and WMI
# filter (decisions 8 and 9, ADR-0003).
#
# Pure: no lookups, no files; the central store is passed in, already read. Content is what the
# schema has already accepted; these functions add the checks a schema cannot make, as declaration
# errors (Category Schema).

$script:GpoDefinitionPermissionAdr = 'docs/adr/0010-gpo-permissions.md'
$script:GpoDefinitionPermissionList = @('securityFiltering', 'delegation', 'denyApply')
$script:GpoDefinitionCreatorOwner = 'S-1-3-0'
$script:GpoDefinitionCustomPattern = '^(?:\([^()]*\))*$'
$script:GpoDefinitionTemplateAdr = 'docs/adr/0009-security-template-settings.md'

# The Security Options by registry path, matched in any case, each with the type Windows fixes for it in
# sceregvl.inf (decision 481).
$script:GpoDefinitionSecurityOption = @{}
$script:GpoDefinitionOptionPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data'
(Get-Content -Raw -LiteralPath (
    Join-Path -Path $script:GpoDefinitionOptionPath -ChildPath 'security-options.json') | ConvertFrom-Json
).options | ForEach-Object -Process { $script:GpoDefinitionSecurityOption[$_.key] = $_ }

# The security template's sections and their content keys, in the order content lists them
# (PRD-0006 decision 5).
$script:GpoDefinitionTemplateSection = [ordered]@{
    'System Access'           = 'systemAccess'
    'Kerberos Policy'         = 'kerberosPolicy'
    'Event Audit'             = 'eventAudit'
    'Privilege Rights'        = 'privilegeRights'
    'Group Membership'        = 'groupMembership'
    'Registry Values'         = 'registryValues'
    'Application Log'         = 'applicationLog'
    'Security Log'            = 'securityLog'
    'System Log'              = 'systemLog'
    'Service General Setting' = 'services'
    'Registry Keys'           = 'registryKeys'
    'File Security'           = 'fileSecurity'
}
$script:GpoDefinitionIntegerSection = @(
    'System Access', 'Kerberos Policy', 'Event Audit', 'Application Log', 'Security Log', 'System Log')
# A protected file's or key's mode in GPMC's words (decision 232): 1 is Do not allow, 2 Replace.
$script:GpoDefinitionPropagation = @{ 0 = 'Propagate'; 1 = 'DoNotReplace'; 2 = 'Replace' }
# Keyed by number, so plain hashtables: an ordered dictionary indexed by an integer reads by position.
$script:GpoDefinitionRegistryType = @{ 1 = 'REG_SZ'; 3 = 'REG_BINARY'; 4 = 'REG_DWORD'; 7 = 'REG_MULTI_SZ' }
$script:GpoDefinitionStartMode = @{ 2 = 'Automatic'; 3 = 'Manual'; 4 = 'Disabled' }
$script:GpoDefinitionRelation = [ordered]@{ Members = 'members'; Memberof = 'memberOf' }

$script:GpoDefinitionDeclarationAdr = 'docs/adr/0003-declaration-model.md'

# GPO status names, $script:GpoStatusName, are owned by src/engine/GpoStatus.ps1.

# A definition name (ADR-0004), as a GPO definition's wmiFilter field holds one (project decision 61).
$script:GpoDefinitionNamePattern = '^[a-z0-9-]{1,64}$'

# A definition's side blocks and the resolver's sides (PRD-0006 decision 1).
$script:GpoDefinitionSide = [ordered]@{ computer = 'Machine'; user = 'User' }

# Orders ADMX policies by GPMC path, ordinal ignoring case, then by name: the same order for the same
# policies in every GPO, whatever order GPMC wrote their records in.
$script:GpoDefinitionAdmxOrder = [Comparison[object]] {
    param ($Left, $Right)

    $compare = [StringComparer]::OrdinalIgnoreCase
    $order = $compare.Compare($Left.Display, $Right.Display)

    if ($order -eq 0) {
        $order = $compare.Compare($Left.Name, $Right.Name)
    }

    $order
}

# One side's ADMX policies as content entries, ordered by GPMC path: policy, display and state, and
# elements keyed by id when the policy has values. Values keep their YAML form: a string, a number,
# true or false, a list of strings, or a map for an explicit-value list.
$script:GpoDefinitionAdmxContent = {
    [CmdletBinding()]
    param ([object[]]$Policy)

    $sorted = [List[object]]::new()
    $sorted.AddRange($Policy)
    $sorted.Sort($script:GpoDefinitionAdmxOrder)

    foreach ($item in $sorted) {
        $entry = [ordered]@{ policy = $item.Name; display = $item.Display; state = $item.State }

        if ($item.Element.Count -gt 0) {
            $elements = [ordered]@{}

            # Assigned in each branch: an if expression would unroll a one-entry list to its string.
            foreach ($id in $item.Element.Keys) {
                if ($item.Element[$id] -is [uint32]) {
                    $elements[$id] = [long]$item.Element[$id]
                } else {
                    $elements[$id] = $item.Element[$id]
                }
            }

            $entry.elements = $elements
        }

        $overrideProperty = $item.PSObject.Properties['ClientExtensionOverride']

        if ($null -ne $overrideProperty -and [string]$overrideProperty.Value -ne '') {
            $entry.clientExtension = [string]$overrideProperty.Value
        }

        $entry
    }
}

# The raw registry setting types a definition states, by raw type value (PRD-0006 decision 4).
$script:GpoDefinitionRawType = @{
    1  = 'REG_SZ'
    2  = 'REG_EXPAND_SZ'
    3  = 'REG_BINARY'
    4  = 'REG_DWORD'
    7  = 'REG_MULTI_SZ'
    11 = 'REG_QWORD'
}

# How a raw registry setting names its key's default value, which a record writes with no value name
# (decision 556, as registry preferences do in decision 149).
$script:GpoDefinitionRawDefault = '(Default)'

# A REG_MULTI_SZ record's lines (each null-terminated, then a final null), or $null unless the data is
# one or more non-empty lines in that shape, or exactly two zero bytes, which GPMC writes for an empty
# list (decision 565 item 7) and which gives no lines.
$script:GpoDefinitionMultiLine = {
    [CmdletBinding()]
    param ([byte[]]$Data)

    $lines = $null

    if ($Data.Length -eq 2 -and $Data[0] -eq 0 -and $Data[1] -eq 0) {
        $lines = [string[]]@()
    } elseif ($Data.Length -ge 4 -and $Data.Length % 2 -eq 0) {
        $decoded = [System.Text.Encoding]::Unicode.GetString($Data)

        if ($decoded.EndsWith("`0`0", [StringComparison]::Ordinal)) {
            $parts = $decoded.Substring(0, $decoded.Length - 2).Split([char]0)

            if ($parts.Count -gt 0 -and @($parts | Where-Object -FilterScript { $_.Length -eq 0 }).Count -eq 0) {
                $lines = [string[]]$parts
            }
        }
    }

    # The comma keeps an empty or one-line list whole.
    if ($null -eq $lines) { $null } else { , $lines }
}

# The content entry for a raw record's data, or the reason the record is refused: Entry is the
# entry, Problem the refusal to throw, which names the record by Where and carries its reason code.
$script:GpoDefinitionRawEntry = {
    # TypeName is an [object] because a [string] would turn the $null of an unknown type into ''.
    [CmdletBinding()]
    param ([object]$Item, [object]$TypeName, [string]$Where)

    # Builds, but does not throw, the refusal for one reason (decision 579).
    $rawWhere = $Where
    $rawProblem = {
        [CmdletBinding()]
        param ([Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$Code)

        [GpoHammerException]::new("$rawWhere $Text", 'Precondition', $script:AdmxPolicyAdr, $Code, $null)
    }

    $entry = $null
    $problem = $null
    $tidy = $null
    $data = $null
    $bytes = [byte[]]$Item.Data
    $marker = & $script:AdmxDataString -Data $bytes
    $ignoreCase = [StringComparison]::OrdinalIgnoreCase

    if ($Item.Value -eq '' -and $Item.Type -eq 0 -and $bytes.Length -eq 0) {
        $entry = [ordered]@{ key = $Item.Key }
    } elseif ($Item.Value.Equals($script:GpoDefinitionRawDefault, $ignoreCase)) {
        $problem = & $rawProblem -Code 'raw.default-named-value' -Text (
            "is a value named '$($Item.Value)', which a declaration cannot tell from the key's " +
            'default value')
    } elseif ($Item.Value.Equals($script:AdmxDeletePrefix, $ignoreCase)) {
        $problem = & $rawProblem -Code 'raw.default-delete' -Text (
            'deletes the key''s default value, which no capture shows; what a client does with it ' +
            'is not known')
    } elseif ($Item.Value.StartsWith('**') -and -not (& $script:AdmxRawInstruction -Value $Item.Value)) {
        $problem = & $rawProblem -Code 'raw.instruction' -Text (
            'is a Registry.pol instruction, which no capture shows as a raw registry setting')
    } elseif ($Item.Value.StartsWith('**') -and $Item.Value.Equals($script:AdmxDeleteKeysValue, $ignoreCase)) {
        $names = @(if ($Item.Type -eq 1 -and $null -ne $marker) { $marker.Split(';') })
        $path = @($names | Where-Object -FilterScript {
                $_.Contains('\') -and -not (& $script:RegistryPolEffectSubkeyPath -Key $Item.Key -Name $_)
            })

        if ($names.Count -eq 0 -or @($names | Where-Object -FilterScript { $_.Length -eq 0 }).Count -gt 0) {
            $problem = & $rawProblem -Code 'raw.delete-keys-data' -Text (
                "is a subkey delete but its data is not one or more subkey names, REG_SZ, separated by ';'")
        } elseif ($path.Count -gt 0) {
            $problem = & $rawProblem -Code 'raw.delete-keys-path' -Text (
                "is a subkey delete naming '$($path[0])', a path that is not a subkey of its own key; " +
                'what a client does with it is not known')
        } else {
            $entry = [ordered]@{ key = $Item.Key; deleteSubkeys = [string[]]$names }
        }
    } elseif ($Item.Value.StartsWith('**')) {
        # GPMC writes REG_SZ ' ' here; other data reads the same, and apply writes the space.
        if ($Item.Type -ne 1 -or $marker -cne ' ') {
            $tidy = "holds data GPMC does not write; apply writes ' '"
        }

        if ($Item.Value.Equals($script:AdmxClearValue, $ignoreCase)) {
            $entry = [ordered]@{ key = $Item.Key; clearValues = $true }
        } else {
            $name = $Item.Value.Substring($script:AdmxDeletePrefix.Length)
            $entry = [ordered]@{ key = $Item.Key; value = $name; delete = $true }
        }
    } elseif ($Item.Type -in 0, 5) {
        $problem = & $rawProblem -Code 'raw.none-type' -Text (
            "is $($Item.TypeName), which is not supported until a GPO has one")
    } elseif ($null -eq $TypeName) {
        $problem = & $rawProblem -Code 'raw.type-unsafe' -Text (
            "has type $($Item.TypeName), and the Group Policy service on Windows 11 stops with an " +
            'error on it; a raw registry setting is REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_QWORD, ' +
            'REG_MULTI_SZ or key-only')
    } elseif ($TypeName -eq 'REG_DWORD' -and $bytes.Length -eq 0) {
        $problem = & $rawProblem -Code 'raw.dword-empty' -Text (
            'is REG_DWORD with no data (0 bytes), and Windows stops reading this GPO''s ' +
            'Registry.pol here, so no later setting in it applies')
    } elseif ($TypeName -eq 'REG_DWORD' -and $bytes.Length -ne 4) {
        $problem = & $rawProblem -Code 'raw.dword-size' -Text (
            "is REG_DWORD but its data is $($bytes.Length) bytes, not 4 bytes; the client's reading " +
            'of that size is not known, so import will not guess')
    } elseif ($TypeName -eq 'REG_QWORD' -and $bytes.Length -ne 8) {
        $problem = & $rawProblem -Code 'raw.qword-size' -Text (
            "is REG_QWORD but its data is $($bytes.Length) bytes, not 8 bytes; the client's reading " +
            'of that size is not known, so import will not guess')
    } elseif ($TypeName -in 'REG_SZ', 'REG_EXPAND_SZ', 'REG_MULTI_SZ' -and $bytes.Length % 2 -ne 0) {
        $problem = & $rawProblem -Code 'raw.text-odd-length' -Text (
            "is $TypeName but its data is $($bytes.Length) bytes, an odd length, so it is not UTF-16 " +
            'text and import will not guess what it holds')
    } else {
        switch ($TypeName) {
            'REG_DWORD' {
                $data = [long][System.BitConverter]::ToUInt32($bytes, 0)
            }
            'REG_QWORD' {
                $data = [System.BitConverter]::ToUInt64($bytes, 0)
            }
            'REG_MULTI_SZ' {
                $closed = $bytes
                $decoded = [System.Text.Encoding]::Unicode.GetString($bytes)

                $isEmptyList = $bytes.Length -eq 2 -and $bytes[0] -eq 0 -and $bytes[1] -eq 0

                if (-not $isEmptyList -and -not $decoded.EndsWith("`0`0", [StringComparison]::Ordinal)) {
                    $closing = if ($decoded.EndsWith([char]0)) { "`0" } else { "`0`0" }
                    $closed = [System.Text.Encoding]::Unicode.GetBytes($decoded + $closing)
                    $tidy = 'is missing its closing null character; apply writes it'
                }

                $lines = & $script:GpoDefinitionMultiLine -Data $closed

                if ($null -eq $lines) {
                    $problem = & $rawProblem -Code 'raw.multi-sz-shape' -Text (
                        'is REG_MULTI_SZ but its data is not two null bytes (an empty list) or one or ' +
                        'more non-empty lines, each null-terminated, then a final null')
                } else {
                    $data = [string[]]@($lines)
                }
            }
            { $_ -in 'REG_SZ', 'REG_EXPAND_SZ' } {
                $data = $marker

                if ($null -eq $data) {
                    $decoded = [System.Text.Encoding]::Unicode.GetString($bytes)

                    if ($decoded.IndexOf([char]0) -lt 0) {
                        $data = $decoded
                        $tidy = 'is missing its closing null character; apply writes it'
                    } else {
                        $problem = & $rawProblem -Code 'raw.text-nulls' -Text (
                            "is $TypeName but its data is not one null-terminated string")
                    }
                }
            }
            default {
                $data = [System.Convert]::ToHexString($bytes)
            }
        }

        if ($null -eq $problem) {
            # A key's default value has no name in the record (decision 556).
            $valueName = if ($Item.Value -eq '') { $script:GpoDefinitionRawDefault } else { $Item.Value }
            $entry = [ordered]@{ key = $Item.Key; value = $valueName; type = $TypeName; data = $data }
        }
    }

    # The client extension the setting needs, written last (decision 543 item 7).
    $itemExtension = $Item.PSObject.Properties['ClientExtension']

    if ($null -ne $entry -and $null -ne $itemExtension -and -not [string]::IsNullOrEmpty($itemExtension.Value)) {
        # The catalog places data after every other key, so a value's clientExtension goes before it.
        $withData = $entry.Contains('data')
        $dataValue = $entry['data']
        $entry.Remove('data')
        $entry['clientExtension'] = [string]$itemExtension.Value

        if ($withData) {
            $entry['data'] = $dataValue
        }
    }

    [pscustomobject]@{ Entry = $entry; Problem = $problem; Cleanup = $tidy }
}

# One side's raw registry settings as content entries, in the canonical write order (ADR-0008 rule
# 10, decision 543 item 5): key, value, type and data, or the key alone for a key-only record, a value
# delete, a clear and a subkey delete in their own forms. A value with no name but with a type or data
# is the key's default value, value (Default) (decision 556); a value named (Default), and a delete of
# the default value, are refused. A subkey delete names bare subkeys or full paths of direct subkeys of
# its key (decision 555). A record in a shape no capture shows is
# refused by name (rule 14, Category Precondition), with the client's effect where one is known: a
# type not listed in GpoDefinitionRawType, REG_NONE or REG_DWORD_BIG_ENDIAN with a value name, a
# Registry.pol instruction other than those three, string data that is not one string, a REG_DWORD
# that is not 4 bytes (0 bytes stops the client), a REG_QWORD that is not 8, an odd-length string,
# REG_MULTI_SZ data with an empty line. Data one way readable is written normalised and added to
# Cleanup (decision 543 item 6): a string without its closing null, and a delete or clear whose data
# is not REG_SZ ' '.
$script:GpoDefinitionRawContent = {
    [CmdletBinding()]
    param ([object[]]$Record, [string]$Side, [string]$Block, [List[object]]$Cleanup)

    $items = [List[object]]::new()

    foreach ($item in $Record) {
        $group = & $script:AdmxRawGroup -Value $item.Value
        $items.Add((& $script:AdmxWriteItem -Record $item -Group $group -Sequence 0))
    }

    $items.Sort($script:AdmxWriteOrder)

    foreach ($placed in $items) {
        $item = $placed.Record
        $where = "$Side Registry.pol record $($item.Position) '$($item.Key)\$($item.Value)'"
        $typeName = $script:GpoDefinitionRawType[[int]$item.Type]
        $read = & $script:GpoDefinitionRawEntry -Item $item -TypeName $typeName -Where $where

        if ($null -ne $read.Problem) {
            throw $read.Problem
        }

        if ($null -ne $read.Cleanup) {
            $Cleanup.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Cleanup'
                    Part       = "$Block.registry"
                    Subject    = "$($item.Key)\$($item.Value)"
                    Reason     = $read.Cleanup
                })
        }

        $read.Entry
    }
}

# A raw registry setting's refusal as a declaration error.
$script:GpoDefinitionRawRefusal = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Value, [string]$Text)

    $message = "Raw registry setting '$Key\$Value' $Text"
    throw [GpoHammerException]::new($message, 'Schema', $script:AdmxPolicyAdr, 'raw.declared', $null)
}

# The bytes of a REG_QWORD entry's data: an unsigned number up to 18446744073709551615.
$script:GpoDefinitionQwordData = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Value, [object]$Data)

    $number = [System.Numerics.BigInteger]::Zero
    $style = [System.Globalization.NumberStyles]::None
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $isNumber = [System.Numerics.BigInteger]::TryParse(([string]$Data), $style, $culture, [ref]$number)

    if (-not $isNumber -or $number -gt [System.Numerics.BigInteger][uint64]::MaxValue) {
        & $script:GpoDefinitionRawRefusal -Key $Key -Value $Value -Text (
            "holds REG_QWORD data '$Data', which is not a number from 0 to 18446744073709551615")
    }

    [System.BitConverter]::GetBytes([uint64]$number)
}

# One raw registry setting entry as the Registry.pol record it declares, built by the codec. The
# schema has already typed the data; text holding a null character is refused, since it would not
# be one null-terminated string, and so are a value name that is an instruction, a delete with no
# value name or of (Default), a value with no name, and a multi string line or subkey name the record
# cannot hold. Value (Default) is written with no value name (decision 556). A value delete is
# '**del.' and the name, a clear '**delvals.', both REG_SZ ' ' as GPMC writes them; a subkey delete
# is '**DeleteKeys' holding the names separated by ';': bare names, or full paths of direct subkeys
# of the entry's key (decision 555).
$script:GpoDefinitionRawRecord = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [int]$Position)

    $key = [string]$Entry['key']
    $recordArgs = @{ Position = $Position; Key = $key; Value = ''; Type = 0; Data = [byte[]]@() }
    $declaredRefuse = $script:GpoDefinitionRawRefusal

    if ($Entry.Contains('clearValues')) {
        $recordArgs.Value = $script:AdmxClearValue
        $recordArgs.Type = $script:AdmxMarkerType
        $recordArgs.Data = $script:AdmxMarkerData.Clone()
    } elseif ($Entry.Contains('deleteSubkeys')) {
        $names = @($Entry['deleteSubkeys'] | ForEach-Object -Process { [string]$_ })
        $recordArgs.Value = $script:AdmxDeleteKeysValue

        foreach ($name in $names) {
            $bad = $name -eq '' -or $name.IndexOfAny([char[]]@(';', [char]0)) -ge 0 -or
            ($name.Contains('\') -and -not (& $script:RegistryPolEffectSubkeyPath -Key $key -Name $name))

            if ($bad) {
                & $declaredRefuse -Key $key -Value $recordArgs.Value -Text (
                    "names the subkey '$name', which is empty, holds ';' or a null character, or is a path " +
                    "that is not a subkey of '$key'")
            }
        }

        $recordArgs.Type = $script:AdmxMarkerType
        $recordArgs.Data = & $script:AdmxStringData -Text ($names -join ';')
    } elseif ($Entry.Contains('delete')) {
        $name = [string]$Entry['value']

        if ($name -eq '') {
            & $declaredRefuse -Key $key -Value '' -Text 'is a value delete with no name'
        }

        if ($name.Equals($script:GpoDefinitionRawDefault, [StringComparison]::OrdinalIgnoreCase)) {
            & $declaredRefuse -Key $key -Value $name -Text (
                'deletes the key''s default value, which no capture shows; what a client does with it is ' +
                'not known')
        }

        $recordArgs.Value = $script:AdmxDeletePrefix + $name
        $recordArgs.Type = $script:AdmxMarkerType
        $recordArgs.Data = $script:AdmxMarkerData.Clone()
    } elseif ($Entry.Contains('value')) {
        $recordArgs.Value = [string]$Entry['value']
        $recordArgs.Type = & $script:GpoDefinitionKeyOf -Map $script:GpoDefinitionRawType -Value $Entry['type']

        # The key's default value is written with no value name (decision 556).
        $isDefault = [string]::Equals($recordArgs.Value, $script:GpoDefinitionRawDefault, 'OrdinalIgnoreCase')

        if ($recordArgs.Value -eq '') {
            & $declaredRefuse -Key $key -Value '' -Text (
                "has no value name; a key's default value is declared as (Default)")
        } elseif ($isDefault) {
            $recordArgs.Value = ''
        }

        if ($recordArgs.Value.StartsWith('**')) {
            $text = 'is a Registry.pol instruction, which is declared with delete, clearValues or ' +
            'deleteSubkeys'
            & $declaredRefuse -Key $key -Value $recordArgs.Value -Text $text
        }

        switch ([string]$Entry['type']) {
            'REG_DWORD' {
                $recordArgs.Data = [System.BitConverter]::GetBytes([uint32]$Entry['data'])
            }
            'REG_QWORD' {
                $qwordArgs = @{ Key = $key; Value = $recordArgs.Value; Data = $Entry['data'] }
                $recordArgs.Data = & $script:GpoDefinitionQwordData @qwordArgs
            }
            'REG_MULTI_SZ' {
                $lines = @($Entry['data'] | ForEach-Object -Process { [string]$_ })
                $isBad = $false

                foreach ($line in $lines) {
                    $isBad = $isBad -or $line.Length -eq 0 -or $line.Contains([char]0)
                }

                if ($isBad) {
                    & $declaredRefuse -Key $key -Value $recordArgs.Value -Text (
                        'holds REG_MULTI_SZ lines that are not non-empty lines without a null character')
                }

                # An empty list is one null character, as GPMC writes it (decision 565 item 7).
                $listText = if ($lines.Count -eq 0) { '' } else { ($lines -join [char]0) + [char]0 }
                $recordArgs.Data = & $script:AdmxStringData -Text $listText
            }
            { $_ -in 'REG_SZ', 'REG_EXPAND_SZ' } {
                $text = [string]$Entry['data']

                if ($text.Contains([char]0)) {
                    & $declaredRefuse -Key $key -Value $recordArgs.Value -Text (
                        "holds a null character in its $_ text")
                }

                $recordArgs.Data = & $script:AdmxStringData -Text $text
            }
            default {
                $recordArgs.Data = [System.Convert]::FromHexString([string]$Entry['data'])
            }
        }
    }

    $record = Get-RegistryPolRecord @recordArgs
    $extension = ''

    if ($Entry.Contains('clientExtension')) {
        $extension = ([string]$Entry['clientExtension']).ToUpperInvariant()
    }

    Add-Member -InputObject $record -NotePropertyName ClientExtension -NotePropertyValue $extension
    $record
}

# A definition's Registry.pol content on one side: its ADMX policies, each validated by the
# resolver against the store, and its raw registry settings as records, both in content order; and
# the side's file, built by New-RegistryPolFile, which checks what one entry alone cannot: a policy
# whose class does not take this side, anything declared twice, two policies writing one value, and
# a raw setting an ADMX policy claims.
$script:GpoDefinitionRegistry = {
    [CmdletBinding()]
    param ([pscustomobject]$CentralStore, [object]$Block, [string]$Side,
        [System.Collections.IDictionary]$CertificateFile)

    $entries = $null
    $rawEntries = $null
    $certificateEntries = $null

    if ($Block -is [System.Collections.IDictionary]) {
        $entries = $Block['policies']
        $rawEntries = $Block['registry']
        $certificateEntries = $Block['certificates']
    }

    $policies = @(
        foreach ($entry in @(if ($null -ne $entries) { $entries })) {
            $element = @{}

            if ($entry.Contains('elements')) {
                $element = $entry['elements']
            }

            $policyArgs = @{
                CentralStore = $CentralStore
                Name         = [string]$entry['policy']
                Display      = [string]$entry['display']
                State        = [string]$entry['state']
                Element      = $element
            }

            if ($entry.Contains('clientExtension')) {
                $policyArgs.ClientExtensionOverride = [string]$entry['clientExtension']
            }

            New-AdmxPolicy @policyArgs
        }
    )

    $raw = @(
        $position = 0

        foreach ($entry in @(if ($null -ne $rawEntries) { $rawEntries })) {
            $position++
            & $script:GpoDefinitionRawRecord -Entry $entry -Position $position
        }
    )

    $certificateArgs = @{
        Entry           = @(if ($null -ne $certificateEntries) { $certificateEntries })
        Side            = $Side
        CertificateFile = $CertificateFile
    }
    $certificates = & $script:GpoDefinitionCertificate @certificateArgs
    $written = [HashSet[string]]::new([StringComparer]::Ordinal)

    foreach ($item in $certificates.Record) {
        $null = $written.Add((& $script:CertificateRecordName -Record $item))
    }

    foreach ($item in $raw) {
        if ($written.Contains((& $script:CertificateRecordName -Record $item))) {
            $text = "Raw registry setting '$($item.Key)\$($item.Value)' is a record the $Side side's " +
            'certificates write; remove it from registry:'
            throw [GpoHammerException]::new($text, 'Schema', $script:CertificateAdr,
                'definition.certificate-record', $null)
        }
    }

    $fileArgs = @{
        CentralStore       = $CentralStore
        Side               = $Side
        AdmxPolicy         = $policies
        RawRegistrySetting = @($raw) + @($certificates.Record)
    }
    $file = New-RegistryPolFile @fileArgs

    # PRD-0017: computer.firewall owns the Machine WindowsFirewall key; no policy or raw setting
    # may write under it (decisions 239 and 254).
    if ($Side -ceq 'Machine') {
        & $script:FirewallDeclaredOther -Record @($file.Record)
        # PRD-0023: computer.applocker owns the Machine SrpV2 key likewise (ADR-0008 rule 20).
        & $script:RuleCollectionDeclaredOther -Record @($file.Record)
    }

    [pscustomobject]@{
        Policy            = $policies
        Raw               = $raw
        Certificate       = $certificates.Certificate
        CertificateRecord = $certificates.Record
        File              = $file
    }
}

# One side's certificates as content entries (project decision 118), in Get-Certificate's order:
# store, file, thumbprint, an EFS agent's owner and keyProvider when it has them, then the settings
# of GPMC's Properties dialog a trust store certificate holds (decision 608), in the order apply
# writes them. An owner whose SID is dead is left out and added to Cleanup, as a dead SID is
# elsewhere (decision 56).
$script:GpoDefinitionCertificateContent = {
    [CmdletBinding()]
    param ([object[]]$Certificate, [string]$Block, [List[object]]$Cleanup)

    foreach ($one in $Certificate) {
        if ([string]::IsNullOrEmpty($one.File)) {
            $text = "Certificate $($one.Store) $($one.Thumbprint) has no certificate file name; import names it"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CertificateAdr,
                'definition.certificate-file-name', $null)
        }

        $entry = [ordered]@{ store = $one.Store; file = $one.File; thumbprint = $one.Thumbprint }

        if ($null -ne $one.Owner) {
            if ([string]::IsNullOrEmpty($one.Owner.Name)) {
                $Cleanup.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Cleanup'
                        Part       = "$Block.certificates"
                        Subject    = "$($one.Store) $($one.Thumbprint)"
                        Reason     = & $script:SettingDeadSidReason -Sid $one.Owner.Sid
                    })
            } else {
                $entry.owner = & $script:GpoDefinitionPrincipal -Principal $one.Owner
            }
        }

        if ($null -ne $one.KeyProvider) {
            $entry.keyProvider = [ordered]@{
                container = $one.KeyProvider.Container
                provider  = $one.KeyProvider.Provider
            }
        }

        foreach ($setting in $script:CertificateDialog) {
            $held = $one.($setting.Field)

            if ($null -ne $held) {
                $word = $setting.Field.Substring(0, 1).ToLowerInvariant() + $setting.Field.Substring(1)

                # A list is written one item per line, a text or a true as it is.
                if ($held -is [string] -or $held -is [bool]) {
                    $entry[$word] = $held
                } else {
                    $entry[$word] = [string[]]@($held)
                }
            }
        }

        $entry
    }
}

# A definition's certificates on one side (project decision 118), each built by New-Certificate from
# its certificate file, EFS agents numbered in the order listed; and the records they are written
# as. Refuses a file CertificateFile does not hold, a certificate listed twice in a store, and a
# second WIP agent, which GPMC does not allow.
$script:GpoDefinitionCertificate = {
    [CmdletBinding()]
    param ([object[]]$Entry, [string]$Side, [System.Collections.IDictionary]$CertificateFile)

    $built = [List[object]]::new()
    $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $efsOrder = 0

    foreach ($item in $Entry) {
        $file = [string]$item['file']
        $der = $null

        # Names compare ignoring case, as Windows compares file names.
        foreach ($pair in $CertificateFile.GetEnumerator()) {
            if ([string]$pair.Key -eq $file) {
                $der = [byte[]]$pair.Value
            }
        }

        if ($null -eq $der) {
            $text = "Certificate $($item['store']) '$file' names a certificate file policy/certificates/ does " +
            'not hold'
            throw [GpoHammerException]::new($text, 'Schema', $script:CertificateAdr,
                'definition.certificate-file', $null)
        }

        $owner = $null

        if ($item.Contains('owner')) {
            $owner = New-Principal -Sid ([string]$item['owner']['sid']) -Name ([string]$item['owner']['name'])
        }

        $keyProvider = $null

        if ($item.Contains('keyProvider')) {
            $keyProvider = [pscustomobject]@{
                Container = [string]$item['keyProvider']['container']
                Provider  = [string]$item['keyProvider']['provider']
            }
        }

        $buildArgs = @{
            Side        = $Side
            Store       = [string]$item['store']
            Thumbprint  = [string]$item['thumbprint']
            Der         = $der
            File        = $file
            Owner       = $owner
            KeyProvider = $keyProvider
            Order       = 0
        }

        # The Properties dialog's settings (decision 608): text, 'none' or a list of strings, or true.
        foreach ($setting in $script:CertificateDialog) {
            $word = $setting.Field.Substring(0, 1).ToLowerInvariant() + $setting.Field.Substring(1)

            if ($item.Contains($word)) {
                $given = $item[$word]

                if ($given -is [System.Collections.IEnumerable] -and $given -isnot [string]) {
                    $given = [string[]]@($given | ForEach-Object -Process { [string]$_ })
                }

                $buildArgs[$setting.Field] = $given
            }
        }

        if ($buildArgs.Store -eq 'EFS') {
            $buildArgs.Order = $efsOrder
        }
        $one = New-Certificate @buildArgs

        if ($one.Store -eq 'EFS') {
            $efsOrder++
        }

        if (-not $seen.Add("$($one.Store) $($one.Thumbprint)")) {
            $text = "Certificate $($one.Store) $($one.Thumbprint) is listed twice on the $Side side"
            throw [GpoHammerException]::new($text, 'Schema', $script:CertificateAdr,
                'definition.certificate-duplicate', $null)
        }

        $built.Add($one)
    }

    $agents = @($built | Where-Object -Property Store -EQ -Value 'DPNGRA')

    if ($agents.Count -gt 1) {
        $text = "The $Side side lists $($agents.Count) DPNGRA certificates; GPMC allows one Windows Information " +
        'Protection recovery agent'
        throw [GpoHammerException]::new($text, 'Schema', $script:CertificateAdr,
            'definition.certificate-agents', $null)
    }

    [pscustomobject]@{
        Certificate = $built.ToArray()
        Record      = @(& $script:CertificateRecordOf -Side $Side -Certificate $built.ToArray())
    }
}

# A principal as the schema spells it.
$script:GpoDefinitionPrincipal = {
    [CmdletBinding()]
    param ([object]$Principal)

    [ordered]@{ sid = $Principal.Sid; name = $Principal.Name }
}

# A security template principal as the schema spells it: { sid, name }, or { name } for a bare name
# (ADR-0009 rule 5).
$script:GpoDefinitionTemplatePrincipal = {
    [CmdletBinding()]
    param ([object]$Principal)

    if ([string]::IsNullOrEmpty($Principal.Sid)) {
        [ordered]@{ name = $Principal.Name }
    } else {
        & $script:GpoDefinitionPrincipal -Principal $Principal
    }
}

# The key of a dictionary whose value is $Value; dictionaries here are small and fixed.
$script:GpoDefinitionKeyOf = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Map, [string]$Value)

    foreach ($entry in $Map.GetEnumerator()) {
        if ($entry.Value -ceq $Value) {
            $entry.Key
        }
    }
}

# One GPO's security template settings as content: one map per section, sections in the fixed order;
# a section's named keys in security-template-keys.json's order, the catalog's (decision 339), the
# rest in file order. A restricted group's two lines become one entry: group, members, memberOf.
# Each dead SID the value layer stripped is added to Cleanup (PRD-0005 decision 6).
$script:GpoDefinitionTemplateContent = {
    [CmdletBinding()]
    param ([object[]]$Setting, [List[object]]$Cleanup)

    $sections = @{}
    $groups = [ordered]@{}

    foreach ($item in $Setting) {
        foreach ($sid in $item.DeadSid) {
            $Cleanup.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Cleanup'
                    Part       = 'computer.securityTemplate'
                    Subject    = "[$($item.Section)] $($item.Key)"
                    Reason     = & $script:SettingDeadSidReason -Sid $sid
                })
        }

        # A dead restricted group is left out whole (project decision 57).
        if ($item.DeadGroup) {
            continue
        }

        $key = $script:GpoDefinitionTemplateSection[$item.Section]
        $principals = @(if ($item.Kind -in 'PrincipalList', 'GroupMembership') {
                $item.Value | ForEach-Object -Process { & $script:GpoDefinitionTemplatePrincipal -Principal $_ }
            })

        if ($item.Kind -eq 'GroupMembership') {
            $groupId = & $script:SettingPrincipalId -Principal $item.Group

            if (-not $groups.Contains($groupId)) {
                $group = & $script:GpoDefinitionTemplatePrincipal -Principal $item.Group
                $groups[$groupId] = [ordered]@{ group = $group }
            }

            $groups[$groupId][$script:GpoDefinitionRelation[$item.Relation]] = $principals
            continue
        }

        if (-not $sections.ContainsKey($key)) {
            $sections[$key] = [ordered]@{}
        }

        $sections[$key][$item.Key] = switch ($item.Kind) {
            { $_ -in 'Integer', 'Text' } {
                $item.Value
            }
            'PrincipalList' {
                , $principals
            }
            'RegistryValue' {
                [ordered]@{ type = $script:GpoDefinitionRegistryType[$item.RegistryType]; data = $item.Value }
            }
            'ObjectSecurity' {
                $propagation = $script:GpoDefinitionPropagation[$item.Value.Propagation]
                [ordered]@{ propagation = $propagation; sddl = $item.Value.Sddl }
            }
            default {
                $mode = $script:GpoDefinitionStartMode[$item.Value.StartMode]
                [ordered]@{ startMode = $mode; sddl = $item.Value.Sddl }
            }
        }
    }

    if ($groups.Count -gt 0) {
        $sections['groupMembership'] = @(foreach ($group in $groups.Values) {
                $entry = [ordered]@{ group = $group['group'] }

                foreach ($relation in $script:GpoDefinitionRelation.Values) {
                    if ($group.Contains($relation)) {
                        $entry[$relation] = $group[$relation]
                    }
                }

                $entry
            })
    }

    foreach ($section in $script:GpoDefinitionTemplateSection.Keys) {
        $key = $script:GpoDefinitionTemplateSection[$section]
        $named = if ($section -ceq 'Privilege Rights') {
            $script:SettingKeys.privilegeRights
        } elseif ($null -ne $script:SettingKeys.integer.PSObject.Properties[$section]) {
            $texts = $script:SettingKeys.string.PSObject.Properties[$section]
            @($script:SettingKeys.integer.$section) + @(if ($null -ne $texts) { $texts.Value })
        }

        if ($null -ne $named -and $sections.ContainsKey($key)) {
            $rank = @{}

            for ($index = 0; $index -lt @($named).Count; $index++) {
                $rank[@($named)[$index]] = $index
            }

            $held = $sections[$key]
            $sorted = [ordered]@{}
            $byRank = { if ($rank.ContainsKey($_)) { $rank[$_] } else { [int]::MaxValue } }

            foreach ($name in @($held.Keys | Sort-Object -Property @{ Expression = $byRank } -Stable)) {
                $sorted[$name] = $held[$name]
            }

            $sections[$key] = $sorted
        }
    }

    $template = [ordered]@{}

    foreach ($key in $script:GpoDefinitionTemplateSection.Values) {
        if ($sections.ContainsKey($key)) {
            $template[$key] = $sections[$key]
        }
    }

    $template
}

# A definition's security template content as settings, each built by the value layer from declared
# values, so a declaration is judged by exactly the rules a file is (ADR-0009). Refuses the same
# setting twice, and a restricted group that declares neither relation.
$script:GpoDefinitionTemplateSetting = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Template)

    $adr = $script:GpoDefinitionTemplateAdr
    $settings = [List[object]]::new()
    $principalOf = {
        param ([System.Collections.IDictionary]$Item)

        New-Principal -Sid ([string]$Item['sid']) -Name ([string]$Item['name'])
    }

    foreach ($section in $script:GpoDefinitionTemplateSection.Keys) {
        $map = $Template[$script:GpoDefinitionTemplateSection[$section]]

        if ($null -eq $map) {
            continue
        }

        if ($section -eq 'Group Membership') {
            foreach ($entry in $map) {
                $group = & $principalOf -Item $entry['group']
                $relations = @($script:GpoDefinitionRelation.Keys | Where-Object -FilterScript {
                        $entry.Contains($script:GpoDefinitionRelation[$_])
                    })

                if ($relations.Count -eq 0) {
                    $text = "Restricted group '$($group.Name)' declares neither members nor memberOf"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.group-relation', $null)
                }

                foreach ($relation in $relations) {
                    $members = @($entry[$script:GpoDefinitionRelation[$relation]] | ForEach-Object -Process {
                            & $principalOf -Item $_
                        })
                    $buildArgs = @{ Group = $group; Relation = $relation; Principal = $members }
                    $settings.Add((New-SecurityTemplateSetting @buildArgs))
                }
            }

            continue
        }

        foreach ($entry in $map.GetEnumerator()) {
            $value = $entry.Value
            $buildArgs = switch ($section) {
                { $_ -in $script:GpoDefinitionIntegerSection } {
                    $isText = $null -ne $script:SettingKeys.string.PSObject.Properties[$section] -and
                    @($script:SettingKeys.string.$section) -contains $entry.Key

                    if ($isText) {
                        @{ Section = $section; Key = $entry.Key; TextValue = $value }
                    } else {
                        @{ Section = $section; Key = $entry.Key; Integer = $value }
                    }
                }
                'Privilege Rights' {
                    $holders = @($value | ForEach-Object -Process { & $principalOf -Item $_ })
                    @{ Right = $entry.Key; Principal = $holders }
                }
                'Registry Values' {
                    $types = $script:GpoDefinitionRegistryType
                    $type = & $script:GpoDefinitionKeyOf -Map $types -Value $value['type']
                    $option = $script:GpoDefinitionSecurityOption[$entry.Key]

                    if ($null -ne $option -and $option.type -cne $value['type']) {
                        $text = "'$($entry.Key)' is the Security Option '$($option.name)', which Windows keeps " +
                        "as $($option.type); it is declared as $($value['type'])."
                        throw [GpoHammerException]::new($text, 'Schema', $script:GpoDefinitionTemplateAdr,
                            'definition.security-option-type', $null)
                    }

                    @{ RegistryKey = $entry.Key; RegistryType = $type; RegistryData = $value['data'] }
                }
                { $_ -in 'Registry Keys', 'File Security' } {
                    $propagations = $script:GpoDefinitionPropagation
                    $objectArgs = @{
                        Propagation = & $script:GpoDefinitionKeyOf -Map $propagations -Value $value['propagation']
                        Sddl        = [string]$value['sddl']
                    }

                    if ($section -eq 'File Security') {
                        $objectArgs.FileSecurity = $entry.Key
                    } else {
                        $objectArgs.RegistryKeySecurity = $entry.Key
                    }

                    $objectArgs
                }
                default {
                    $modes = $script:GpoDefinitionStartMode
                    $mode = & $script:GpoDefinitionKeyOf -Map $modes -Value $value['startMode']
                    @{ Service = $entry.Key; StartMode = $mode; Sddl = [string]$value['sddl'] }
                }
            }

            $settings.Add((New-SecurityTemplateSetting @buildArgs))
        }
    }

    $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($item in $settings) {
        if (-not $seen.Add($item.Identity)) {
            $text = "Security template setting '$($item.Key)' in [$($item.Section)] is declared twice"
            throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.template-duplicate', $null)
        }
    }

    $settings.ToArray()
}


# A preference item's declaration with its own named targets, from ConvertTo-PreferenceTarget, put
# directly before its targets: (decision 486 item 7); none when it has no targets.
$script:GpoDefinitionItemTarget = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [System.Collections.IDictionary]$Content)

    if ($Content.Count -eq 0) {
        $Entry
    } else {
        $withTarget = [ordered]@{}

        foreach ($key in @($Entry.Keys)) {
            if ($key -ceq 'targets') {
                $withTarget['preferenceTargets'] = $Content
            }

            $withTarget[$key] = $Entry[$key]
        }

        $withTarget
    }
}

# One preference drive map as its declaration (project decisions 126, 130 and 131), fields in the
# schema's order; a delete has none of the fields GPMC greys out. Expression is its targets: text,
# from ConvertTo-PreferenceTarget.
$script:GpoDefinitionDriveMapContent = {
    [CmdletBinding()]
    param ([object]$DriveMap, [string]$Expression)

    $entry = [ordered]@{}

    if ($null -ne $DriveMap.Letter) {
        $entry.letter = $DriveMap.Letter
    } else {
        $entry.firstAvailableFrom = $DriveMap.FirstAvailableFrom
    }

    $entry.action = $DriveMap.Action

    if ($DriveMap.Action -cne 'delete') {
        $entry.location = $DriveMap.Location
    }

    $entry.label = $DriveMap.Label

    if ($DriveMap.Action -cne 'delete') {
        $entry.reconnect = $DriveMap.Reconnect
        $entry.thisDrive = $DriveMap.ThisDrive
        $entry.allDrives = $DriveMap.AllDrives
    }

    # Project decision 151: the one optional field, present only when the item has one.
    if ($null -ne $DriveMap.Description) {
        $entry.description = $DriveMap.Description
    }

    $entry.options = [ordered]@{
        stopOnError          = $DriveMap.StopOnError
        runAsUser            = $DriveMap.RunAsUser
        removeWhenNotApplied = $DriveMap.RemoveWhenNotApplied
        applyOnce            = $DriveMap.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One preference registry item as its declaration (project decisions 148-151), fields in the
# schema's order: a key on its own has no value fields, a delete no valueType or valueData. A number
# is the value Get-PreferenceRegistryItem read, or its hex text; REG_MULTI_SZ a list.
$script:GpoDefinitionRegistryItemContent = {
    [CmdletBinding()]
    param ([object]$RegistryItem, [string]$Expression)

    $entry = [ordered]@{}

    # Decision 529: the collection an item sits in, first, as the schema lists it; none at the top.
    if (@($RegistryItem.Collection).Count -gt 0) {
        $entry.collection = [string[]]@($RegistryItem.Collection)
    }

    $entry.action = $RegistryItem.Action
    $entry.hive = $RegistryItem.Hive
    $entry.keyPath = $RegistryItem.KeyPath

    if ($null -ne $RegistryItem.ValueName) {
        $entry.valueName = $RegistryItem.ValueName
    }

    if ($null -ne $RegistryItem.ValueType) {
        $entry.valueType = $RegistryItem.ValueType
        $entry.valueData = $RegistryItem.ValueData
    }

    if ($null -ne $RegistryItem.Description) {
        $entry.description = $RegistryItem.Description
    }

    $entry.options = [ordered]@{
        stopOnError          = $RegistryItem.StopOnError
        runAsUser            = $RegistryItem.RunAsUser
        removeWhenNotApplied = $RegistryItem.RemoveWhenNotApplied
        applyOnce            = $RegistryItem.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One registry collection as its declaration (decisions 529, 531), fields in the schema's order, each
# but its name only when not at GPMC's default (decision 210): the path of the collection it sits in
# when nested, disabled when disabled, the options ticked, description when it has one, and targets
# when it has any. Its name is its key, so the second of one name is written by its new name.
$script:GpoDefinitionRegistryCollectionContent = {
    [CmdletBinding()]
    param ([object]$RegistryCollection, [string]$Expression)

    $entry = [ordered]@{}

    if (@($RegistryCollection.Path).Count -gt 0) {
        $entry.collection = [string[]]@($RegistryCollection.Path)
    }

    $entry.name = $RegistryCollection.Name

    if ($RegistryCollection.Disabled) {
        $entry.disabled = $true
    }

    $ticked = [ordered]@{}

    if ($RegistryCollection.StopOnError) {
        $ticked.stopOnError = $true
    }

    if ($RegistryCollection.RunAsUser) {
        $ticked.runAsUser = $true
    }

    if ($ticked.Count -gt 0) {
        $entry.options = $ticked
    }

    if ($null -ne $RegistryCollection.Description) {
        $entry.description = $RegistryCollection.Description
    }

    if ($Expression.Length -gt 0) {
        $entry.targets = $Expression
    }

    $entry
}

# One preference managed file as its declaration (project decisions 153-155), fields in the schema's
# order: a delete has deleteFiles alone, a create no suppressErrors. A path held with whitespace at an
# edge is written trimmed and added to Cleanup (decision 154), so plan shows it and apply fixes it.
$script:GpoDefinitionManagedFileContent = {
    [CmdletBinding()]
    param ([object]$ManagedFile, [string]$Expression, [string]$Block, [List[object]]$Cleanup)

    $entry = [ordered]@{ action = $ManagedFile.Action }
    $trimmed = $false

    foreach ($name in 'SourceFiles', 'DestinationFile', 'DestinationFolder', 'DeleteFiles', 'SuppressErrors',
        'ReadOnly', 'Hidden', 'Archive') {
        $held = $ManagedFile.$name

        if ($null -ne $held) {
            if ($held -is [string] -and $held.Trim() -cne $held) {
                $held = $held.Trim()
                $trimmed = $true
            }

            $entry[$name.Substring(0, 1).ToLowerInvariant() + $name.Substring(1)] = $held
        }
    }

    if ($trimmed) {
        $Cleanup.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.Cleanup'
                Part       = "$Block.preferences.files"
                Subject    = & $script:PreferenceManagedFileSubject -ManagedFile $ManagedFile
                Reason     = (
                    'A path starts or ends with whitespace; apply writes it trimmed')
            })
    }

    if ($null -ne $ManagedFile.Description) {
        $entry.description = $ManagedFile.Description
    }

    $entry.options = [ordered]@{
        stopOnError          = $ManagedFile.StopOnError
        runAsUser            = $ManagedFile.RunAsUser
        removeWhenNotApplied = $ManagedFile.RemoveWhenNotApplied
        applyOnce            = $ManagedFile.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One preference managed folder as its declaration (project decisions 154 and 156), fields in the
# schema's order: the delete options on replace and delete, the attributes but on delete. A path
# held with whitespace at an edge is written trimmed and added to Cleanup (decision 154).
$script:GpoDefinitionManagedFolderContent = {
    [CmdletBinding()]
    param ([object]$ManagedFolder, [string]$Expression, [string]$Block, [List[object]]$Cleanup)

    $entry = [ordered]@{ action = $ManagedFolder.Action; path = $ManagedFolder.Path.Trim() }

    if ($entry.path -cne $ManagedFolder.Path) {
        $Cleanup.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.Cleanup'
                Part       = "$Block.preferences.folders"
                Subject    = & $script:PreferenceManagedFolderSubject -ManagedFolder $ManagedFolder
                Reason     = (
                    'A path starts or ends with whitespace; apply writes it trimmed')
            })
    }

    foreach ($name in @($script:PreferenceManagedFolderDeleteOption.Keys) + @('readOnly', 'hidden', 'archive')) {
        $held = $ManagedFolder.(& $script:PreferenceManagedFolderKey -Name $name)

        if ($null -ne $held) {
            $entry[$name] = $held
        }
    }

    if ($null -ne $ManagedFolder.Description) {
        $entry.description = $ManagedFolder.Description
    }

    $entry.options = [ordered]@{
        stopOnError          = $ManagedFolder.StopOnError
        runAsUser            = $ManagedFolder.RunAsUser
        removeWhenNotApplied = $ManagedFolder.RemoveWhenNotApplied
        applyOnce            = $ManagedFolder.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One preference shortcut as its declaration (project decisions 158, 163 and 165), fields in the
# schema's order, each one GPMC does not grey out for the action and target type. A path held with
# whitespace at an edge is written trimmed and added to Cleanup, once for the shortcut (decision 154).
$script:GpoDefinitionShortcutContent = {
    [CmdletBinding()]
    param ([object]$Shortcut, [string]$Expression, [string]$Block, [List[object]]$Cleanup)

    $entry = [ordered]@{ action = $Shortcut.Action }
    $trimmed = $false

    foreach ($name in $script:PreferenceShortcutField[1..10]) {
        $held = $Shortcut.(& $script:PreferenceShortcutKey -Name $name)

        if ($null -ne $held) {
            if ($name -cin 'shortcutPath', 'targetPath', 'iconFilePath') {
                $trimmed = $trimmed -or $held.Trim() -cne $held
                $held = $held.Trim()
            }

            $entry[$name] = $held
        }
    }

    if ($trimmed) {
        $Cleanup.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.Cleanup'
                Part       = "$Block.preferences.shortcuts"
                Subject    = & $script:PreferenceShortcutSubject -Shortcut $Shortcut
                Reason     = (
                    'A path starts or ends with whitespace; apply writes it trimmed')
            })
    }

    if ($null -ne $Shortcut.Description) {
        $entry.description = $Shortcut.Description
    }

    $entry.options = [ordered]@{
        stopOnError          = $Shortcut.StopOnError
        runAsUser            = $Shortcut.RunAsUser
        removeWhenNotApplied = $Shortcut.RemoveWhenNotApplied
        applyOnce            = $Shortcut.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One preference scheduled task as its declaration (PRD-0012, project decisions 182 and 184), fields
# in the schema's order: type, name, action, the Common tab's description if it has one, task as
# held reads give it (a held duration's spelling kept; decision 180), options and targets. A task
# description of only whitespace is written '' (decision 186).
$script:GpoDefinitionScheduledTaskContent = {
    [CmdletBinding()]
    param ([object]$ScheduledTask, [string]$Expression)

    $entry = [ordered]@{ type = $ScheduledTask.Type; name = $ScheduledTask.Name; action = $ScheduledTask.Action }

    if ($null -ne $ScheduledTask.Description) {
        $entry.description = $ScheduledTask.Description
    }

    # Project decision 188: a delete states no task.
    if ($ScheduledTask.Action -cne 'delete') {
        $task = [ordered]@{}

        foreach ($key in $ScheduledTask.Task.Keys) {
            $task[$key] = $ScheduledTask.Task[$key]
        }

        if ($task['description'].Trim().Length -eq 0) {
            $task['description'] = ''
        }

        $entry.task = $task
    }

    $entry.options = [ordered]@{
        stopOnError          = $ScheduledTask.StopOnError
        runAsUser            = $ScheduledTask.RunAsUser
        removeWhenNotApplied = $ScheduledTask.RemoveWhenNotApplied
        applyOnce            = $ScheduledTask.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One preference local group as its declaration (PRD-0013, project decisions 194 and 197), fields in
# the schema's order: action, groupName, groupSid, the Common tab's description if it has one, the
# group: block but on a delete, options and targets.
$script:GpoDefinitionLocalGroupContent = {
    [CmdletBinding()]
    param ([object]$LocalGroup, [string]$Expression)

    $entry = [ordered]@{ action = $LocalGroup.Action; groupName = $LocalGroup.GroupName }
    $entry.groupSid = $LocalGroup.GroupSid

    if ($null -ne $LocalGroup.Description) {
        $entry.description = $LocalGroup.Description
    }

    if ($null -ne $LocalGroup.Group) {
        $entry.group = $LocalGroup.Group
    }

    $entry.options = [ordered]@{
        stopOnError          = $LocalGroup.StopOnError
        runAsUser            = $LocalGroup.RunAsUser
        removeWhenNotApplied = $LocalGroup.RemoveWhenNotApplied
        applyOnce            = $LocalGroup.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# One preference local user as its declaration (PRD-0013, project decisions 193, 194 and 196),
# fields in the schema's order: action, userName, builtInAccount, the Common tab's description if
# it has one, the user: block but on a delete, options and targets.
$script:GpoDefinitionLocalUserContent = {
    [CmdletBinding()]
    param ([object]$LocalUser, [string]$Expression)

    $entry = [ordered]@{ action = $LocalUser.Action; userName = $LocalUser.UserName }
    $entry.builtInAccount = $LocalUser.BuiltInAccount

    if ($null -ne $LocalUser.Description) {
        $entry.description = $LocalUser.Description
    }

    if ($null -ne $LocalUser.User) {
        $entry.user = $LocalUser.User
    }

    $entry.options = [ordered]@{
        stopOnError          = $LocalUser.StopOnError
        runAsUser            = $LocalUser.RunAsUser
        removeWhenNotApplied = $LocalUser.RemoveWhenNotApplied
        applyOnce            = $LocalUser.ApplyOnce
    }
    $entry.targets = $Expression
    $entry
}

# Each side's script events, as GPMC names them and as the definition's keys spell them (PRD-0014).
$script:GpoDefinitionScriptEvent = @{
    Machine = [ordered]@{ startup = 'Startup'; shutdown = 'Shutdown' }
    User    = [ordered]@{ logon = 'Logon'; logoff = 'Logoff' }
}

# A side's declared scripts (PRD-0014, decisions 201-203), in the shapes Get-GroupPolicyTemplate
# reads, so drift compares them directly: ScriptsIni and PsScriptsIni (GpoHammer.ScriptsIni, Path
# null, every script event listed), and StoredScript (GpoHammer.StoredScript, in the reader's order),
# each a file: entry's bytes from ScriptFile. A side without a scripts block declares none.
$script:GpoDefinitionScripts = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Name, [string]$Side, [System.Collections.IDictionary]$ScriptFile,
        [System.Collections.IDictionary]$ScriptFolder)

    $adr = $script:GpoDefinitionDeclarationAdr
    $folderOf = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    $events = $script:GpoDefinitionScriptEvent[$Side]
    $tabEvents = @{ scripts = [List[object]]::new(); powerShellScripts = [List[object]]::new() }
    $order = @{ StartPowerShellOrder = 'NotConfigured'; EndPowerShellOrder = 'NotConfigured' }
    $stored = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    $sourceOf = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    $declared = $Block -is [System.Collections.IDictionary] -and $Block.Contains('scripts')
    $bytesOf = [Dictionary[string, byte[]]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($pair in $ScriptFile.GetEnumerator()) {
        $bytesOf[[string]$pair.Key] = [byte[]]$pair.Value
    }

    $foldersOf = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

    if ($null -ne $ScriptFolder) {
        foreach ($pair in $ScriptFolder.GetEnumerator()) {
            $inside = [Dictionary[string, byte[]]]::new([StringComparer]::OrdinalIgnoreCase)

            foreach ($inner in $pair.Value.GetEnumerator()) {
                $inside[[string]$inner.Key] = [byte[]]$inner.Value
            }

            $foldersOf[[string]$pair.Key] = $inside
        }
    }

    if ($declared -and $Block['scripts'] -isnot [System.Collections.IDictionary]) {
        $text = "$Name.scripts is not a map of script events"
        throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.scripts-shape', $null)
    }

    $eventIndex = 0

    foreach ($key in $events.Keys) {
        $eventName = $events[$key]
        $orderKey = if ($eventIndex -eq 0) { 'StartPowerShellOrder' } else { 'EndPowerShellOrder' }
        $eventIndex++
        $declaredEvent = if ($declared) { $Block['scripts'][$key] } else { $null }

        if ($declared -and $declaredEvent -isnot [System.Collections.IDictionary]) {
            $text = "$Name.scripts has no $key script event; each is written in full"
            throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.scripts-shape', $null)
        }

        if ($null -ne $declaredEvent) {
            $order[$orderKey] = [string]$declaredEvent['powerShellOrder']
        }

        foreach ($tab in 'scripts', 'powerShellScripts') {
            $entries = [List[object]]::new()
            $position = 0

            foreach ($item in @(if ($null -ne $declaredEvent) { $declaredEvent[$tab] })) {
                $where = "$Name.scripts.$key.$tab[$position]"
                $position++

                if ($item -isnot [System.Collections.IDictionary]) {
                    $text = "$where is not a script entry"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.scripts-shape', $null)
                }

                $commandLine = [string]$item['commandLine']

                if ($item.Contains('folder')) {
                    $repoFolder = [string]$item['folder']
                    $commandLine = [string]$item['name']
                    $segment = @($commandLine -split '\\')
                    $first = $segment[0]
                    $rest = ($segment | Select-Object -Skip 1) -join '\'
                    $folderFile = [Dictionary[string, byte[]]]::new([StringComparer]::OrdinalIgnoreCase)

                    if ($foldersOf.ContainsKey($repoFolder)) {
                        $folderFile = $foldersOf[$repoFolder]
                    }

                    if ($folderFile.Count -eq 0) {
                        $text = "$where names the folder '$repoFolder', which policy/scripts/ does not hold"
                        throw [GpoHammerException]::new($text, 'Precondition', $adr,
                            'definition.scripts-folder', $null)
                    }

                    if ($segment.Count -lt 2 -or -not $folderFile.ContainsKey($rest)) {
                        $text = "$where names '$commandLine', which is not a file in the folder '$repoFolder'"
                        throw [GpoHammerException]::new($text, 'Precondition', $adr,
                            'definition.scripts-folder', $null)
                    }

                    $folderKey = "$eventName\$first"

                    if ($folderOf.ContainsKey($folderKey) -and $folderOf[$folderKey] -ne $repoFolder) {
                        $text = "$where stores '$first' in $eventName from the folder '$repoFolder', which" +
                        " another entry stores from '$($folderOf[$folderKey])'; one folder in the GPT holds one" +
                        ' repo folder'
                        throw [GpoHammerException]::new($text, 'Precondition', $adr,
                            'definition.scripts-folder-clash', $null)
                    }

                    if (-not $folderOf.ContainsKey($folderKey)) {
                        $folderOf[$folderKey] = $repoFolder

                        foreach ($pair in $folderFile.GetEnumerator()) {
                            $storedName = "$first\$($pair.Key)"
                            $held = "$Side\Scripts\$eventName\$storedName"
                            $stored[$held] = [pscustomobject]@{
                                PSTypeName  = 'GpoHammer.StoredScript'
                                ScriptEvent = $eventName
                                Name        = $storedName
                                File        = $held
                                Content     = $pair.Value
                            }
                        }
                    }
                } elseif ($item.Contains('file')) {
                    $file = [string]$item['file']
                    $commandLine = [string]$item['name']
                    $held = "$Side\Scripts\$eventName\$commandLine"

                    if (-not $bytesOf.ContainsKey($file)) {
                        $text = "$where names the file '$file', which policy/scripts/ does not hold"
                        throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.scripts-file', $null)
                    }

                    if ($sourceOf.ContainsKey($held) -and $sourceOf[$held] -ne $file) {
                        $text = "$where stores '$commandLine' in $eventName from '$file', which another entry" +
                        " stores from '$($sourceOf[$held])'; one file in the GPT holds one script"
                        throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.scripts-file', $null)
                    }

                    if (-not $stored.ContainsKey($held)) {
                        $sourceOf[$held] = $file
                        $stored[$held] = [pscustomobject]@{
                            PSTypeName  = 'GpoHammer.StoredScript'
                            ScriptEvent = $eventName
                            Name        = $commandLine
                            File        = $held
                            Content     = $bytesOf[$file]
                        }
                    }
                }

                try {
                    $parameters = [string]$item['parameters']
                    $entries.Add((Get-ScriptEntry -CommandLine $commandLine -Parameters $parameters))
                } catch [GpoHammerException] {
                    $text = "$($where): $($_.Exception.Message)"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.wrapped', $_.Exception)
                }
            }

            $tabEvents[$tab].Add((Get-ScriptEvent -Name $eventName -ScriptEntry $entries.ToArray()))
        }
    }

    # In Get-GroupPolicyTemplate's order: by script event, then by name, ordinal.
    $eventOrder = @($events.Values)
    $files = [List[object]]::new($stored.Values)
    $files.Sort([System.Comparison[object]] {
            param ($Left, $Right)

            $byEvent = $eventOrder.IndexOf($Left.ScriptEvent) - $eventOrder.IndexOf($Right.ScriptEvent)

            if ($byEvent -ne 0) {
                $byEvent
            } else {
                [string]::CompareOrdinal($Left.Name, $Right.Name)
            }
        })
    $ini = {
        param ([object[]]$Of, [string]$Start, [string]$End)

        [pscustomobject]@{
            PSTypeName           = 'GpoHammer.ScriptsIni'
            Path                 = $null
            StartPowerShellOrder = $Start
            EndPowerShellOrder   = $End
            ScriptEvent          = $Of
        }
    }

    [pscustomobject]@{
        ScriptsIni   = & $ini -Of $tabEvents['scripts'].ToArray() -Start 'NotConfigured' -End 'NotConfigured'
        PsScriptsIni = & $ini -Of $tabEvents['powerShellScripts'].ToArray() -Start (
            $order['StartPowerShellOrder']) -End $order['EndPowerShellOrder']
        StoredScript = $files.ToArray()
    }
}

# A side's scripts as import writes them (PRD-0014, decisions 201-203): every script event in full
# (decision 164), each entry a file: one when the event's GPT folder holds a file its command line
# names, ignoring case, else commandLine:. Null for a side with no entry and no PowerShell order. A
# stored script no entry names is listed as a cleanup (decision 200), as is one stored in another
# case than the ini spells it.
$script:GpoDefinitionScriptsContent = {
    [CmdletBinding()]
    param ([object]$ScriptsIni, [object]$PsScriptsIni, [object[]]$StoredScript,
        [System.Collections.IDictionary]$ScriptFileName, [string]$Block, [string]$Side, [object]$Cleanup,
        [System.Collections.IDictionary]$ScriptFolderName = @{}, [object[]]$ScriptFolder = @(),
        [string]$GpoId = '')

    $adr = $script:GpoDefinitionDeclarationAdr
    $ownedFolder = [System.Collections.Generic.List[string]]::new()
    $ownGuid = $null

    if ($GpoId.Length -gt 0) {
        $ownGuid = $GpoId.Trim('{', '}')
    }
    $ignoreCase = [StringComparer]::OrdinalIgnoreCase
    $fileOf = [Dictionary[string, string]]::new($ignoreCase)
    $storedOf = [Dictionary[string, object]]::new($ignoreCase)
    $spelling = [Dictionary[string, string]]::new($ignoreCase)
    $tabIni = @{ scripts = $ScriptsIni; powerShellScripts = $PsScriptsIni }
    $sideScripts = [ordered]@{}
    $anyScripts = $false
    $eventIndex = 0

    foreach ($pair in $ScriptFileName.GetEnumerator()) {
        $fileOf[[string]$pair.Key] = [string]$pair.Value
    }

    foreach ($one in $StoredScript) {
        $storedOf[$one.File] = $one
    }

    foreach ($key in $script:GpoDefinitionScriptEvent[$Side].Keys) {
        $eventName = $script:GpoDefinitionScriptEvent[$Side][$key]
        $orderKey = if ($eventIndex -eq 0) { 'StartPowerShellOrder' } else { 'EndPowerShellOrder' }
        $eventIndex++
        $eventScripts = [ordered]@{}

        foreach ($tab in 'scripts', 'powerShellScripts') {
            $heldEvents = @(if ($null -ne $tabIni[$tab]) { $tabIni[$tab].ScriptEvent })
            $entries = @(foreach ($heldEvent in $heldEvents) {
                    if ($heldEvent.Name -ne $eventName) {
                        continue
                    }

                    foreach ($entry in @($heldEvent.ScriptEntry)) {
                        $gptFile = "$Side\Scripts\$eventName\$($entry.CommandLine)"

                        if (-not $storedOf.ContainsKey($gptFile)) {
                            [ordered]@{ commandLine = $entry.CommandLine; parameters = $entry.Parameters }
                            continue
                        }

                        $stored = $storedOf[$gptFile]

                        # Decision 616 item 1: a held file under a folder in the name is a folder: entry.
                        if ($stored.Name.Contains('\')) {
                            $prefix = $stored.File.Substring(0, $stored.File.Length - $stored.Name.Length)
                            $owned = $prefix + $stored.Name.Split('\')[0]

                            if (@($ScriptFolderName.Keys) -notcontains $owned) {
                                $text = "Stored script folder $owned has no script folder name; import names it"
                                throw [GpoHammerException]::new($text, 'Precondition', $adr,
                                    'definition.scripts-name', $null)
                            }

                            if (-not $ownedFolder.Contains($owned)) {
                                $ownedFolder.Add($owned)
                            }

                            [ordered]@{
                                folder     = [string]$ScriptFolderName[$owned]
                                name       = $entry.CommandLine
                                parameters = $entry.Parameters
                            }
                            continue
                        }

                        if (-not $fileOf.ContainsKey($stored.File)) {
                            $text = "Stored script $($stored.File) has no script file name; import names it"
                            throw [GpoHammerException]::new($text, 'Precondition', $adr,
                                'definition.scripts-name', $null)
                        }

                        if (-not $spelling.ContainsKey($stored.File)) {
                            $spelling[$stored.File] = $entry.CommandLine
                        }

                        [ordered]@{
                            file       = $fileOf[$stored.File]
                            name       = $entry.CommandLine
                            parameters = $entry.Parameters
                        }
                    }
                })

            # Decision 616 item 7: a full UNC path into the GPO's own script folder stays a commandLine:.
            if ($null -ne $ownGuid) {
                $unc = '^\\\\[^\\]+\\SysVol\\[^\\]+\\Policies\\\{' + [regex]::Escape($ownGuid) + '\}\\' +
                [regex]::Escape($Side) + '\\Scripts\\'

                foreach ($entry in $entries) {
                    if ($entry.Contains('commandLine') -and $entry['commandLine'] -match $unc) {
                        $Cleanup.Add([pscustomobject]@{
                                PSTypeName = 'GpoHammer.Cleanup'
                                Part       = "$Block.scripts.$($eventName.ToLowerInvariant())"
                                Subject    = $entry['commandLine']
                                Reason     = 'a full path into the GPO''s own script folder stays a ' +
                                'commandLine; the file it names is drift, and apply removes it'
                            })
                    }
                }
            }

            if ($entries.Count -gt 0) {
                $anyScripts = $true
            }

            $eventScripts[$tab] = $entries
        }

        $order = 'NotConfigured'

        if ($null -ne $PsScriptsIni) {
            $order = [string]$PsScriptsIni.$orderKey
        }

        if ($order -cne 'NotConfigured') {
            $anyScripts = $true
        }

        $eventScripts.powerShellOrder = $order
        $sideScripts[$key] = $eventScripts
    }

    foreach ($one in $StoredScript) {
        $reason = $null
        $under = $false

        foreach ($owned in $ownedFolder) {
            if ($one.File.StartsWith("$owned\", [System.StringComparison]::OrdinalIgnoreCase)) {
                $under = $true
            }
        }

        if ($under) {
            continue
        }

        if (-not $spelling.ContainsKey($one.File)) {
            $reason = 'no script entry names it; apply removes it'
        } elseif ($spelling[$one.File] -cne $one.Name) {
            $reason = "the ini names it '$($spelling[$one.File])'; apply stores it under that name"
        }

        if ($null -ne $reason) {
            $Cleanup.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Cleanup'
                    Part       = "$Block.scripts.$($one.ScriptEvent.ToLowerInvariant())"
                    Subject    = $one.Name
                    Reason     = $reason
                })
        }
    }

    # Decision 616 item 6: a folder with no file at any depth cannot be held in git; apply removes it.
    foreach ($empty in $ScriptFolder) {
        $Cleanup.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.Cleanup'
                Part       = "$Block.scripts.$($empty.ScriptEvent.ToLowerInvariant())"
                Subject    = $empty.Folder
                Reason     = 'an empty script folder cannot be held in the repo; apply removes it'
            })
    }

    if ($anyScripts) {
        $sideScripts
    }
}

# A side's declared preferences (project decisions 124 and 486): each type's items in order, each
# naming its own targets. Emits the side's drive maps, registry items and collections, managed files,
# managed folders, shortcuts, scheduled tasks, local groups, local users and preference settings, and
# Target: each
# item's declared targets as { Part, Target }, for plan's directory checks. A side's own
# preferenceTargets block is refused by its path (decision 486 item 6).
$script:GpoDefinitionPreference = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Name, [string]$Side)

    $driveMaps = @()
    $registryItems = @()
    $registryCollections = @()
    $managedFiles = @()
    $managedFolders = @()
    $shortcuts = @()
    $scheduledTasks = @()
    $localGroups = @()
    $localUsers = @()
    $settings = @()
    $itemTargets = @()

    $isMap = $Block -is [System.Collections.IDictionary]

    if ($isMap -and $Block['preferences'] -is [System.Collections.IDictionary]) {
        $preferences = $Block['preferences']

        if ($preferences.Contains('preferenceTargets')) {
            $text = "$Name.preferences.preferenceTargets is no longer read: move each target into the items" +
            ' whose targets: name it, or import again'
            throw [GpoHammerException]::new($text, 'Schema', $script:PreferenceTargetAdr,
                'definition.preference-targets', $null)
        }

        $position = 0
        $driveMaps = @(foreach ($entry in @($preferences['driveMaps'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceDriveMap -Content $entry -Position $position
                }
            })
        $position = 0
        $registryItems = @(foreach ($entry in @($preferences['registry'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceRegistryItem -Content $entry -Position $position -Side $Side
                }
            })
        # Decisions 529 and 531: the side's registry collections, each path once, each path a
        # collection or an item names declared, in any order in the list.
        $position = 0
        $registryCollections = @(foreach ($entry in @($preferences['registryCollections'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceRegistryCollection -Content $entry -Position $position -Side $Side
                }
            })
        $collectionPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

        foreach ($collection in $registryCollections) {
            $keyPath = @($collection.Path) + @($collection.Name)

            if (-not $collectionPaths.Add((& $script:PreferenceFilePathText -Part $keyPath))) {
                $inParent = if (@($collection.Path).Count -gt 0) {
                    " in '$(@($collection.Path) -join ' / ')'"
                } else {
                    ''
                }
                $text = "$Name.preferences.registryCollections[$($collection.Position)] has name" +
                " '$($collection.Name)', which an earlier registry collection$inParent has"
                throw [GpoHammerException]::new($text, 'Schema', $script:PreferenceRegistryCollectionAdr,
                    'definition.preference-collection', $null)
            }
        }

        $pathOwners = @(
            foreach ($collection in $registryCollections) {
                , @("registryCollections[$($collection.Position)]", [string[]]@($collection.Path))
            }
            foreach ($item in $registryItems) {
                , @("registry[$($item.Position)]", [string[]]@($item.Collection))
            }
        )

        foreach ($owner in $pathOwners) {
            $ownerPath = $owner[1]

            if ($ownerPath.Count -gt 0 -and
                -not $collectionPaths.Contains((& $script:PreferenceFilePathText -Part $ownerPath))) {
                $text = "$Name.preferences.$($owner[0]) has collection '$($ownerPath -join ' / ')'," +
                " which $Name.preferences.registryCollections does not declare"
                throw [GpoHammerException]::new($text, 'Schema', $script:PreferenceRegistryCollectionAdr,
                    'definition.preference-collection', $null)
            }
        }

        $position = 0
        $managedFiles = @(foreach ($entry in @($preferences['files'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceManagedFile -Content $entry -Position $position -Side $Side
                }
            })
        $position = 0
        $managedFolders = @(foreach ($entry in @($preferences['folders'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceManagedFolder -Content $entry -Position $position -Side $Side
                }
            })
        $position = 0
        $shortcuts = @(foreach ($entry in @($preferences['shortcuts'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceShortcut -Content $entry -Position $position -Side $Side
                }
            })
        $position = 0
        $scheduledTasks = @(foreach ($entry in @($preferences['scheduledTasks'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceScheduledTask -Content $entry -Position $position -Side $Side
                }
            })
        $position = 0
        $localGroups = @(foreach ($entry in @($preferences['localGroups'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceLocalGroup -Content $entry -Position $position -Side $Side
                }
            })
        $position = 0
        $localUsers = @(foreach ($entry in @($preferences['localUsers'])) {
                if ($null -ne $entry) {
                    $position++
                    New-PreferenceLocalUser -Content $entry -Position $position -Side $Side
                }
            })
        # Project decision 205: each preference setting type, in the table's order.
        $settings = @(foreach ($row in $script:PreferenceSettingData.types) {
                $position = 0

                foreach ($entry in @($preferences[$row.key])) {
                    if ($null -ne $entry) {
                        $position++
                        $itemArgs = @{ Content = $entry; Position = $position; Side = $Side; Type = $row.type }
                        New-PreferenceSetting @itemArgs
                    }
                }
            })

        $typed = [ordered]@{
            driveMaps           = $driveMaps
            registry            = $registryItems
            registryCollections = $registryCollections
            files               = $managedFiles
            folders             = $managedFolders
            shortcuts           = $shortcuts
            scheduledTasks      = $scheduledTasks
            localGroups         = $localGroups
            localUsers          = $localUsers
        }

        foreach ($row in $script:PreferenceSettingData.types) {
            $typed[$row.key] = @($settings | Where-Object -FilterScript { $_.Type -ceq $row.type })
        }

        # Decision 486: each item's own targets, by its path, every one its targets: names.
        $itemTargets = @(foreach ($key in $typed.Keys) {
                foreach ($item in $typed[$key]) {
                    $named = [ordered]@{}

                    foreach ($target in @(& $script:PreferenceTargetLeaf -Item $item.Target.Item)) {
                        if (-not $named.Contains($target.Name)) {
                            $named[$target.Name] = $target
                        }
                    }

                    if ($named.Count -gt 0) {
                        [pscustomobject]@{
                            Part   = "$Name.preferences.$key[$($item.Position)].preferenceTargets"
                            Target = @($named.Values)
                        }
                    }
                }
            })
    }

    [pscustomobject]@{
        Target             = $itemTargets
        DriveMap           = $driveMaps
        RegistryItem       = $registryItems
        RegistryCollection = $registryCollections
        ManagedFile        = $managedFiles
        ManagedFolder      = $managedFolders
        Shortcut           = $shortcuts
        ScheduledTask      = $scheduledTasks
        LocalGroup         = $localGroups
        LocalUser          = $localUsers
        Setting            = $settings
    }
}


function ConvertTo-GpoDefinition {
    <#
        .SYNOPSIS
            Turns one GPO's state, as the value layers read it, into a GPO definition's content.

        .DESCRIPTION
            Emits one GpoHammer.GpoDefinitionContent: Content, an ordered dictionary in the schema's
            shape, and Cleanup, a GpoHammer.Cleanup (Part, Subject, Reason) for each thing import
            must list because apply will change it.

            The definition's head (PRD-0006 decisions 8 and 9, ADR-0003 rules 9 and 11), first, in
            the schema's order: kind gpo; name, the display name; status, Get-GPO's name for the
            flags; and wmiFilter, only when the GPO has one, the definition name of its WMI filter
            definition (project decision 61). Refused (Category Precondition, ADR-0003): flags
            other than 0 to 3, and a filter reference that is not a definition name. Then comment,
            only when the GPO has a GPO comment (project decision 300), its text with its line
            breaks as plain line breaks (decision 301).

            Permissions (PRD-0006 decision 6, ADR-0010), as the permissions block (project decision
            55), in the value layer's order:
              - Apply: securityFiltering, GPMC's Security Filtering tab;
              - Read, Edit, EditDeleteModifySecurity: delegation, with the level;
              - a deny-apply: denyApply, and delegation as well when the principal also reads;
              - custom entries: custom, present only when there are any;
              - a cleanup form: declared at its level, and listed as a cleanup whose Part is that
                level's list, permissions.securityFiltering or permissions.delegation;
              - a dead SID: left out, and listed as a cleanup for each list it is in, Subject the
                SID (project decision 56).

            The security template (PRD-0006 decision 5, ADR-0009), as computer.securityTemplate,
            present only when the GPO has settings:
              - one map per section, keyed by the file's own names, sections in a fixed order;
              - a restricted group as one entry, with members and memberOf for the lines it has;
              - registry value types as REG_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ for 1, 3, 4, 7;
              - service start modes as Automatic, Manual, Disabled for 2, 3, 4;
              - a dead SID left out, and listed as a cleanup (PRD-0005 decision 6).

            ADMX policies (PRD-0006 decision 3, ADR-0008), as computer.policies and user.policies,
            each present only when its side has policies, before computer.securityTemplate:
              - one entry per policy: policy (the store's '<ADMX file>:<policy name>'), display (its
                en-US GPMC path) and state;
              - elements, keyed by element id, only when the policy has values: text and enum
                choices as strings, decimals as numbers, booleans as true or false, multi-line
                text and lists as lists of strings, an explicit-value list as a map;
              - entries ordered by GPMC path (ignoring case), then name, not in file order.

            Raw registry settings (PRD-0006 decision 4, ADR-0008 rule 14), as computer.registry and
            user.registry, each present only when its side has any, after that side's policies:
              - key, value, type and data: REG_DWORD as a number, REG_SZ as its text without the
                terminator, REG_BINARY as upper-case hex; a key-only record as its key alone;
              - entries in the canonical write order (New-RegistryPolFile), not file order;
              - refused, Category Precondition, naming the record: any other type, a value name
                starting with '**' (a Registry.pol instruction), REG_SZ data that is not one
                null-terminated string, a REG_DWORD that is not 4 bytes, and a record with no value
                name that is not REG_NONE without data.
            Preference drive maps (PRD-0009), as user.preferences.driveMaps, present only when the
            GPO holds any, in file order, each in GPMC's words (project decision 126): letter or
            firstAvailableFrom, action, then location, label, reconnect, thisDrive and allDrives
            (a delete has only the label of these), description when it has one, options and
            targets, the expression ConvertTo-PreferenceTarget writes, with the targets it names in
            preferenceTargets directly before it when it names any (project decisions 136, 486).
            Preference registry items (PRD-0010), as computer.preferences.registry and
            user.preferences.registry, after the side's drive maps, each present only when its side
            holds any, in file order, in GPMC's words (decision 150): action, hive, keyPath, then
            valueName, valueType and valueData when it has them (decision 149), the value in its
            type's natural form (decision 148), description when it has one, options and targets;
            an item in a registry collection names it first, as collection, a list of one name.
            Registry collections (decision 529), as <side>.preferences.registryCollections, after
            the side's registry items, each present only when its side holds any, in file order:
            name, then disabled, options (stopOnError, runAsUser), description and targets, each
            only when not at GPMC's default.
            Preference managed files and managed folders (PRD-0011), as <side>.preferences.files and
            <side>.preferences.folders, after the side's registry items, likewise (decisions 153,
            156); a path held with whitespace at an edge is written trimmed, and listed as a cleanup
            (decision 154). Preference shortcuts (PRD-0011), as <side>.preferences.shortcuts, after
            the side's managed folders, likewise, each with the fields GPMC does not grey out
            (decisions 158, 163, 165).
            Each item names its own targets, the names unique within the item (decision 486).
            Certificates (project decision 118), as computer.certificates and user.certificates,
            each present only when its side has any, after that side's raw registry settings:
              - store, file (the certificate file import named) and thumbprint, in Get-Certificate's
                order; an EFS agent's owner as { sid, name } and keyProvider as { container,
                provider } when it has them;
              - an owner whose SID is dead: left out, and listed as a cleanup (decision 56);
              - a certificate with no file name: refused, Category Precondition.
            Scripts (PRD-0014), as computer.scripts and user.scripts, each present only when its
            side's scripts inis hold an entry or a PowerShell order, after computer.securityTemplate:
              - every script event in full (decision 164), each with scripts, powerShellScripts and
                powerShellOrder, the entries in the ini's order;
              - an entry whose command line names a file the event's GPT folder holds, ignoring
                case, as file (the script file name import gave it in ScriptFileName), name (the
                command line) and parameters; any other as commandLine and parameters, verbatim
                (decisions 202 and 203);
              - a stored script no entry names, or one stored in another case than the ini spells
                it: listed as a cleanup (decision 200);
              - a stored script an entry names with no script file name: refused, Category
                Precondition.

        .PARAMETER Permission
            The GPO's permissions, from Get-GpoPermission.

        .PARAMETER SecurityTemplateSetting
            The GPO's security template settings, from Get-SecurityTemplateSetting; none when the
            GPO has no template.

        .PARAMETER MachineAdmxPolicy
            The ADMX policies of the GPO's Machine Registry.pol, from Get-AdmxPolicy.

        .PARAMETER UserAdmxPolicy
            The ADMX policies of the GPO's User Registry.pol, from Get-AdmxPolicy.

        .PARAMETER MachineRawRegistrySetting
            The raw registry settings of the GPO's Machine Registry.pol, from Get-RawRegistrySetting.

        .PARAMETER UserRawRegistrySetting
            The raw registry settings of the GPO's User Registry.pol, from Get-RawRegistrySetting.

        .PARAMETER MachineCertificate
            The certificates of the GPO's Machine Registry.pol, from Get-Certificate, each with the
            certificate file name import gave it in File.

        .PARAMETER UserCertificate
            The certificates of the GPO's User Registry.pol, likewise.

        .PARAMETER MachineScriptsIni
            The GPO's Machine Scripts\scripts.ini, from Get-GroupPolicyTemplate; null for none.

        .PARAMETER UserScriptsIni
            The GPO's User Scripts\scripts.ini, likewise.

        .PARAMETER MachinePsScriptsIni
            The GPO's Machine Scripts\psscripts.ini, likewise.

        .PARAMETER UserPsScriptsIni
            The GPO's User Scripts\psscripts.ini, likewise.

        .PARAMETER UserRedirectedFolder
            The GPO's redirected folders, from Get-RedirectedFolder (PRD-0016); each but a Not
            configured leftover becomes user.folderRedirection.<folder>, in GPMC's tree order.

        .PARAMETER Firewall
            The GPO's firewall profiles and rules as held (PRD-0017); they become
            computer.firewall, and an identical rule copy, a Platform condition, a dead SID or an
            old policy version a cleanup.

        .PARAMETER AppLocker
            The GPO's AppLocker rule collections as held (PRD-0023); they become
            computer.applocker, and records apply would rewrite or remove a cleanup.

        .PARAMETER WiredPolicy
            The GPO's wired policy, from Get-WiredPolicy (PRD-0024); its Word becomes
            computer.wiredPolicy, and each of its leftovers a cleanup (decision 309 item 4).

        .PARAMETER WirelessPolicy
            The GPO's wireless policy, from Get-WirelessPolicy (PRD-0026); its Word becomes
            computer.wirelessPolicy, and each of its leftovers a cleanup (decisions 316 and 319).

        .PARAMETER DeployedPrinter
            The GPO's deployed printers as the domain snapshot holds them (PRD-0025): each side's
            paths become <side>.deployedPrinters, sorted ordinally ignoring case (decision 314); a
            side holding its PushedPrinterConnections container with no connection in it, a cleanup
            (decision 313).

        .PARAMETER MachineStoredScript
            The files in the GPO's Machine script event folders, from Get-GroupPolicyTemplate.

        .PARAMETER UserStoredScript
            The files in the GPO's User script event folders, likewise.

        .PARAMETER ScriptFileName
            Each stored script's script file name in policy/scripts/, keyed by its GPT file.

        .PARAMETER MachineScriptFolder
            The Machine side's empty script folders, from Get-GroupPolicyTemplate; each is a cleanup
            (decision 616 item 6).

        .PARAMETER UserScriptFolder
            The User side's empty script folders, likewise.

        .PARAMETER ScriptFolderName
            Each owned stored script folder's name in policy/scripts/, keyed by its GPT folder
            (Machine\Scripts\Startup\sub). A stored script whose file is held and whose command line
            has a backslash is written as a folder: entry naming it (decision 616 item 1); a file
            under an owned folder is no cleanup.

        .PARAMETER GpoId
            The GPO's ID. A command line that is a full path into the GPO's own script folder stays a
            commandLine: and is listed as a cleanup naming decision 616 item 7.

        .PARAMETER UserPreferenceDriveMap
            The drive maps of the GPO's User Drives preference file, from Get-PreferenceDriveMap.

        .PARAMETER MachinePreferenceRegistryItem
            The registry items of the GPO's Machine Registry preference file, from
            Get-PreferenceRegistryItem.

        .PARAMETER UserPreferenceRegistryItem
            The registry items of the GPO's User Registry preference file, likewise.

        .PARAMETER MachinePreferenceRegistryCollection
            The registry collections of the GPO's Machine Registry preference file, from
            Get-PreferenceRegistryCollection.

        .PARAMETER UserPreferenceRegistryCollection
            The registry collections of the GPO's User Registry preference file, likewise.

        .PARAMETER MachinePreferenceManagedFile
            The managed files of the GPO's Machine Files preference file, from
            Get-PreferenceManagedFile.

        .PARAMETER UserPreferenceManagedFile
            The managed files of the GPO's User Files preference file, likewise.

        .PARAMETER MachinePreferenceManagedFolder
            The managed folders of the GPO's Machine Folders preference file, from
            Get-PreferenceManagedFolder.

        .PARAMETER UserPreferenceManagedFolder
            The managed folders of the GPO's User Folders preference file, likewise.

        .PARAMETER MachinePreferenceShortcut
            The shortcuts of the GPO's Machine Shortcuts preference file, from Get-PreferenceShortcut.

        .PARAMETER UserPreferenceShortcut
            The shortcuts of the GPO's User Shortcuts preference file, likewise.

        .PARAMETER MachinePreferenceScheduledTask
            The scheduled tasks of the GPO's Machine ScheduledTasks preference file, from
            Get-PreferenceScheduledTask.

        .PARAMETER UserPreferenceScheduledTask
            The scheduled tasks of the GPO's User ScheduledTasks preference file, likewise.

        .PARAMETER MachinePreferenceLocalGroup
            The local groups of the GPO's Machine Groups preference file, from Get-PreferenceLocalGroup.

        .PARAMETER UserPreferenceLocalGroup
            The local groups of the GPO's User Groups preference file, likewise.

        .PARAMETER MachinePreferenceLocalUser
            The local users of the GPO's Machine Groups preference file, from Get-PreferenceLocalUser.

        .PARAMETER UserPreferenceLocalUser
            The local users of the GPO's User Groups preference file, likewise.

        .PARAMETER AuditSubcategory
            The GPO's audit subcategories, from Get-AuditSubcategory (PRD-0020).

        .PARAMETER GlobalAuditEntry
            The GPO's global audit entries, from Get-GlobalAuditEntry; a dead one is left out and
            listed as a cleanup.

        .PARAMETER MachinePreferenceSetting
            The Machine side's preference settings, every type, from Get-PreferenceSetting (project
            decision 205). Defaults to none.

        .PARAMETER UserPreferenceSetting
            The User side's preference settings, likewise.

        .PARAMETER DisplayName
            The GPO's display name, from its container.

        .PARAMETER Flags
            The GPO's flags, from its container.

        .PARAMETER WmiFilter
            The definition name of the GPO's WMI filter definition, which import names from the
            filter its WMI filter reference points at; null or empty for none.

        .PARAMETER Comment
            The GPO's comment, as Get-GpoComment reads GPO.cmt; null for no file (project decision
            300).

        .EXAMPLE
            $parts = @{
                Permission                = $permissions
                SecurityTemplateSetting   = $settings
                MachineAdmxPolicy         = $machinePolicies
                UserAdmxPolicy            = $userPolicies
                MachineRawRegistrySetting = $machineRaw
                UserRawRegistrySetting    = $userRaw
                DisplayName               = $container.DisplayName
                Flags                     = $container.Flags
                WmiFilter                 = 'pdc-emulator'
                Comment                   = $template.GpoComment
            }
            $definition = ConvertTo-GpoDefinition @parts

            Returns the content to write and the cleanups import reports.

        .LINK
            docs/adr/0010-gpo-permissions.md

        .LINK
            docs/adr/0009-security-template-settings.md

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoDefinitionContent')]
    param (
        # The GPO's permissions.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GpoPermission')]
        [object[]]$Permission,

        # The GPO's security template settings. Mandatory, so a caller cannot leave the template out
        # by accident: a definition is total, and apply would remove what it omits.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object[]]$SecurityTemplateSetting,

        # The Machine side's ADMX policies. Mandatory for the same reason.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AdmxPolicy')]
        [object[]]$MachineAdmxPolicy,

        # The User side's ADMX policies.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AdmxPolicy')]
        [object[]]$UserAdmxPolicy,

        # The Machine side's raw registry settings.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RegistryPolRecord')]
        [object[]]$MachineRawRegistrySetting,

        # The User side's raw registry settings.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RegistryPolRecord')]
        [object[]]$UserRawRegistrySetting,

        # The Machine side's certificates, each with the certificate file name import gave it.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.Certificate')]
        [object[]]$MachineCertificate,

        # The User side's certificates.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.Certificate')]
        [object[]]$UserCertificate,

        # The User side's preference drive maps. Mandatory, so a caller cannot leave them out.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceDriveMap')]
        [object[]]$UserPreferenceDriveMap,

        # The Machine side's preference registry items. Mandatory, so a caller cannot leave them out.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryItem')]
        [object[]]$MachinePreferenceRegistryItem,

        # The User side's preference registry items.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryItem')]
        [object[]]$UserPreferenceRegistryItem,

        # The Machine side's preference registry collections.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryCollection')]
        [object[]]$MachinePreferenceRegistryCollection,

        # The User side's preference registry collections.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryCollection')]
        [object[]]$UserPreferenceRegistryCollection,

        # The Machine side's preference managed files.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFile')]
        [object[]]$MachinePreferenceManagedFile,

        # The User side's preference managed files.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFile')]
        [object[]]$UserPreferenceManagedFile,

        # The Machine side's preference managed folders.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFolder')]
        [object[]]$MachinePreferenceManagedFolder,

        # The User side's preference managed folders.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFolder')]
        [object[]]$UserPreferenceManagedFolder,

        # The Machine side's preference shortcuts.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceShortcut')]
        [object[]]$MachinePreferenceShortcut,

        # The User side's preference shortcuts.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceShortcut')]
        [object[]]$UserPreferenceShortcut,

        # The Machine side's preference scheduled tasks.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceScheduledTask')]
        [object[]]$MachinePreferenceScheduledTask,

        # The User side's preference scheduled tasks.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceScheduledTask')]
        [object[]]$UserPreferenceScheduledTask,

        # The Machine side's preference local groups.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalGroup')]
        [object[]]$MachinePreferenceLocalGroup,

        # The User side's preference local groups.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalGroup')]
        [object[]]$UserPreferenceLocalGroup,

        # The Machine side's preference local users.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalUser')]
        [object[]]$MachinePreferenceLocalUser,

        # The User side's preference local users.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalUser')]
        [object[]]$UserPreferenceLocalUser,

        # The GPO's audit subcategories. Mandatory, so a caller cannot leave them out.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AuditSubcategory')]
        [object[]]$AuditSubcategory,

        # The GPO's global audit entries.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.GlobalAuditEntry')]
        [object[]]$GlobalAuditEntry,

        # The Machine side's preference settings, every type.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceSetting')]
        [object[]]$MachinePreferenceSetting = @(),

        # The User side's preference settings, every type.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceSetting')]
        [object[]]$UserPreferenceSetting = @(),

        # The Machine side's scripts.ini, or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.ScriptsIni')]
        [object]$MachineScriptsIni = $null,

        # The User side's scripts.ini, or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.ScriptsIni')]
        [object]$UserScriptsIni = $null,

        # The Machine side's psscripts.ini, or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.ScriptsIni')]
        [object]$MachinePsScriptsIni = $null,

        # The User side's psscripts.ini, or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.ScriptsIni')]
        [object]$UserPsScriptsIni = $null,

        # The GPO's redirected folders.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RedirectedFolder')]
        [object[]]$UserRedirectedFolder = @(),

        # The GPO's firewall profiles and rules as held, or null for none.
        [Parameter()]
        [AllowNull()]
        [object]$Firewall = $null,

        # The GPO's AppLocker rule collections as held, or null for none.
        [Parameter()]
        [AllowNull()]
        [object]$AppLocker = $null,

        # The GPO's wired policy, or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.WiredPolicy')]
        [object]$WiredPolicy = $null,

        # The GPO's wireless policy, or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.WirelessPolicy')]
        [object]$WirelessPolicy = $null,

        # The GPO's deployed printers, or null for none.
        [Parameter()]
        [AllowNull()]
        [object]$DeployedPrinter = $null,

        # The Machine side's stored scripts.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.StoredScript')]
        [object[]]$MachineStoredScript = @(),

        # The User side's stored scripts.
        [Parameter()]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.StoredScript')]
        [object[]]$UserStoredScript = @(),

        # Each stored script's script file name, by its GPT file.
        [Parameter()]
        [System.Collections.IDictionary]$ScriptFileName = @{},

        # The Machine side's empty script folders.
        [Parameter()]
        [AllowEmptyCollection()]
        [object[]]$MachineScriptFolder = @(),

        # The User side's empty script folders.
        [Parameter()]
        [AllowEmptyCollection()]
        [object[]]$UserScriptFolder = @(),

        # Each owned stored script folder's repo folder name, by its GPT folder (decision 616).
        [Parameter()]
        [System.Collections.IDictionary]$ScriptFolderName = @{},

        # The GPO's ID, so a command line into its own script folder is found (decision 616 item 7).
        [Parameter()]
        [string]$GpoId = '',

        # The GPO's display name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DisplayName,

        # The GPO's flags, as its container holds them.
        [Parameter(Mandatory)]
        [int]$Flags,

        # The definition name of the GPO's WMI filter. Mandatory, and null or empty for none.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$WmiFilter,

        # The GPO's comment (project decision 300). Mandatory, and null when it has no GPO.cmt.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.GpoComment')]
        [object]$Comment
    )

    process {
        $filtering = [List[object]]::new()
        $delegation = [List[object]]::new()
        $deny = [List[object]]::new()
        $custom = [List[object]]::new()
        $cleanup = [List[object]]::new()

        foreach ($item in $Permission) {
            $principal = & $script:GpoDefinitionPrincipal -Principal $item.Principal

            # A dead SID is left out and listed once for each list it is in (project decision 56).
            if ($item.Dead) {
                foreach ($list in $script:GpoPermissionLists) {
                    if ($null -ne (& $script:GpoPermissionListValue -Permission $item -List $list)) {
                        $cleanup.Add([pscustomobject]@{
                                PSTypeName = 'GpoHammer.Cleanup'
                                Part       = 'permissions.' + $list
                                Subject    = $item.Principal.Sid
                                Reason     = $item.Cleanup
                            })
                    }
                }

                continue
            }

            if ($null -ne $item.Custom) {
                $custom.Add([ordered]@{
                        principal = $principal
                        directory = $item.Custom.Directory
                        sysvol    = $item.Custom.Sysvol
                    })
                continue
            }

            if ($item.Level -ceq 'Apply') {
                $filtering.Add($principal)
            } elseif ($null -ne $item.Level) {
                $delegation.Add([ordered]@{ principal = $principal; level = $item.Level })
            }

            if ($item.DenyApply) {
                $deny.Add($principal)
            }

            if ($null -ne $item.Cleanup) {
                $cleanup.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Cleanup'
                        Part       = & $script:GpoPermissionLevelPart -Level $item.Level
                        Subject    = $item.Principal.Name
                        Reason     = $item.Cleanup
                    })
            }
        }

        $status = $script:GpoStatusName[$Flags]

        if ($null -eq $status) {
            $text = "GPO '$DisplayName' has flags $Flags; only the two status bits (MS-GPOL 2.2.4) are " +
            'captured, values 0 to 3'
            throw [GpoHammerException]::new($text, 'Precondition', $script:GpoDefinitionDeclarationAdr,
                'definition.gpo-flags', $null)
        }

        $content = [ordered]@{ kind = 'gpo'; name = $DisplayName; status = $status }

        if (-not [string]::IsNullOrEmpty($WmiFilter)) {
            if ($WmiFilter -cnotmatch $script:GpoDefinitionNamePattern) {
                $text = "GPO '$DisplayName' refers to WMI filter '$WmiFilter', which is not a definition name"
                throw [GpoHammerException]::new($text, 'Precondition', $script:GpoDefinitionDeclarationAdr,
                    'definition.wmi-filter-name', $null)
            }

            $content.wmiFilter = $WmiFilter
        }

        # No file and an empty file both mean no comment (project decision 300).
        if ($null -ne $Comment -and $Comment.Text.Length -gt 0) {
            $content.comment = $Comment.Text
        }

        $permissions = [ordered]@{
            securityFiltering = $filtering.ToArray()
            delegation        = $delegation.ToArray()
            denyApply         = $deny.ToArray()
        }

        if ($custom.Count -gt 0) {
            $permissions.custom = $custom.ToArray()
        }

        $content.permissions = $permissions

        $templateArgs = @{ Setting = $SecurityTemplateSetting; Cleanup = $cleanup }
        $template = & $script:GpoDefinitionTemplateContent @templateArgs
        $blocks = [ordered]@{ computer = [ordered]@{}; user = [ordered]@{} }
        $policies = [ordered]@{ computer = $MachineAdmxPolicy; user = $UserAdmxPolicy }
        $raw = [ordered]@{ computer = $MachineRawRegistrySetting; user = $UserRawRegistrySetting }
        $held = [ordered]@{ computer = $MachineCertificate; user = $UserCertificate }

        foreach ($block in $policies.Keys) {
            $entries = @(& $script:GpoDefinitionAdmxContent -Policy $policies[$block])
            $side = $script:GpoDefinitionSide[$block]
            $rawArgs = @{ Record = $raw[$block]; Side = $side; Block = $block; Cleanup = $cleanup }
            $rawEntries = @(& $script:GpoDefinitionRawContent @rawArgs)

            if ($entries.Count -gt 0) {
                $blocks[$block].policies = $entries
            }

            if ($rawEntries.Count -gt 0) {
                $blocks[$block].registry = $rawEntries
            }

            $certificateArgs = @{ Certificate = $held[$block]; Block = $block; Cleanup = $cleanup }
            $certificateEntries = @(& $script:GpoDefinitionCertificateContent @certificateArgs)

            if ($certificateEntries.Count -gt 0) {
                $blocks[$block].certificates = $certificateEntries
            }
        }

        if ($template.Count -gt 0) {
            $blocks.computer.securityTemplate = $template
        }

        $auditArgs = @{
            AuditSubcategory = $AuditSubcategory
            GlobalAuditEntry = $GlobalAuditEntry
            Cleanup          = $cleanup
        }
        $audit = & $script:AuditContent @auditArgs

        if ($null -ne $audit) {
            $blocks.computer.advancedAuditPolicy = $audit
        }

        if ($null -ne $Firewall) {
            $firewallBlock = & $script:FirewallContent -Held $Firewall -Cleanup $cleanup

            if ($null -ne $firewallBlock) {
                $blocks.computer.firewall = $firewallBlock
            }
        }

        if ($null -ne $AppLocker) {
            $appLockerBlock = & $script:RuleCollectionContent -Held $AppLocker -Cleanup $cleanup

            if ($null -ne $appLockerBlock) {
                $blocks.computer.applocker = $appLockerBlock
            }
        }

        if ($null -ne $WiredPolicy) {
            $blocks.computer.wiredPolicy = $WiredPolicy.Word

            foreach ($reason in @($WiredPolicy.Leftover)) {
                $cleanup.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Cleanup'
                        Part       = 'computer.wiredPolicy'
                        Subject    = $WiredPolicy.Name
                        Reason     = $reason
                    })
            }
        }

        if ($null -ne $WirelessPolicy) {
            $blocks.computer.wirelessPolicy = $WirelessPolicy.Word

            foreach ($reason in @($WirelessPolicy.Leftover)) {
                $cleanup.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.Cleanup'
                        Part       = 'computer.wirelessPolicy'
                        Subject    = $WirelessPolicy.Name
                        Reason     = $reason
                    })
            }
        }

        $sideScriptsArgs = @{
            computer = @{
                ScriptsIni   = $MachineScriptsIni
                PsScriptsIni = $MachinePsScriptsIni
                StoredScript = $MachineStoredScript
                ScriptFolder = $MachineScriptFolder
                Side         = 'Machine'
            }
            user     = @{
                ScriptsIni   = $UserScriptsIni
                PsScriptsIni = $UserPsScriptsIni
                StoredScript = $UserStoredScript
                ScriptFolder = $UserScriptFolder
                Side         = 'User'
            }
        }

        foreach ($block in $blocks.Keys) {
            $scriptsArgs = $sideScriptsArgs[$block]
            $scriptsArgs['ScriptFileName'] = $ScriptFileName
            $scriptsArgs['ScriptFolderName'] = $ScriptFolderName
            $scriptsArgs['GpoId'] = $GpoId
            $scriptsArgs['Block'] = $block
            $scriptsArgs['Cleanup'] = $cleanup
            $sideScripts = & $script:GpoDefinitionScriptsContent @scriptsArgs

            if ($null -ne $sideScripts) {
                $blocks[$block].scripts = $sideScripts
            }
        }

        $redirection = & $script:RedirectedFolderContent -RedirectedFolder $UserRedirectedFolder -Cleanup $cleanup

        if ($null -ne $redirection) {
            $blocks.user.folderRedirection = $redirection
        }

        if ($null -ne $DeployedPrinter) {
            foreach ($printerSide in $script:DeployedPrinterBlock.Keys) {
                $printerBlock = $script:DeployedPrinterBlock[$printerSide]
                $heldPrinter = $DeployedPrinter.$printerSide

                if ($null -eq $heldPrinter) {
                    continue
                }

                $paths = @(& $script:DeployedPrinterSorted -Printer @($heldPrinter.Printer))

                if ($paths.Count -gt 0) {
                    $blocks[$printerBlock].deployedPrinters = $paths
                } elseif ($null -ne $heldPrinter.Container) {
                    $cleanup.Add([pscustomobject]@{
                            PSTypeName = 'GpoHammer.Cleanup'
                            Part       = "$printerBlock.deployedPrinters"
                            Subject    = $script:DeployedPrinterContainer
                            Reason     = $script:DeployedPrinterLeftoverReason
                        })
                }
            }
        }

        $sidePreferences = [ordered]@{
            computer = @{
                DriveMap           = @()
                RegistryItem       = $MachinePreferenceRegistryItem
                RegistryCollection = $MachinePreferenceRegistryCollection
                ManagedFile        = $MachinePreferenceManagedFile
                ManagedFolder      = $MachinePreferenceManagedFolder
                Shortcut           = $MachinePreferenceShortcut
                ScheduledTask      = $MachinePreferenceScheduledTask
                LocalGroup         = $MachinePreferenceLocalGroup
                LocalUser          = $MachinePreferenceLocalUser
                Setting            = $MachinePreferenceSetting
            }
            user     = @{
                DriveMap           = $UserPreferenceDriveMap
                RegistryItem       = $UserPreferenceRegistryItem
                RegistryCollection = $UserPreferenceRegistryCollection
                ManagedFile        = $UserPreferenceManagedFile
                ManagedFolder      = $UserPreferenceManagedFolder
                Shortcut           = $UserPreferenceShortcut
                ScheduledTask      = $UserPreferenceScheduledTask
                LocalGroup         = $UserPreferenceLocalGroup
                LocalUser          = $UserPreferenceLocalUser
                Setting            = $UserPreferenceSetting
            }
        }

        foreach ($block in $sidePreferences.Keys) {
            $maps = @($sidePreferences[$block].DriveMap)
            $registryItems = @($sidePreferences[$block].RegistryItem)
            $registryCollections = @($sidePreferences[$block].RegistryCollection)
            $files = @($sidePreferences[$block].ManagedFile)
            $folders = @($sidePreferences[$block].ManagedFolder)
            $shortcuts = @($sidePreferences[$block].Shortcut)
            $tasks = @($sidePreferences[$block].ScheduledTask)
            $groups = @($sidePreferences[$block].LocalGroup)
            $users = @($sidePreferences[$block].LocalUser)
            $sideSettings = @($sidePreferences[$block].Setting | Where-Object -FilterScript { $null -ne $_ })

            # Decision 486: each item names its own targets, the names unique within the item.
            $items = @($maps) + @($registryItems) + @($registryCollections) + @($files) + @($folders) +
            @($shortcuts) + @($tasks) + @($groups) + @($users) + @($sideSettings)
            $converted = @(foreach ($item in $items) {
                    ConvertTo-PreferenceTarget -ItemTarget @($item.Target)
                })
            $withTargets = {
                param ([System.Collections.IDictionary]$Entry, [int]$At)

                # Decision 565 item 2: a disabled item declares disabled: true.
                $stated = & $script:PreferenceFileEngineDisabledEntry -Entry $Entry -Item $items[$At]
                & $script:GpoDefinitionItemTarget -Entry $stated -Content $converted[$At].Content
            }
            $driveMaps = @(for ($index = 0; $index -lt $maps.Count; $index++) {
                    $mapArgs = @{
                        DriveMap   = $maps[$index]
                        Expression = $converted[$index].Expression[0]
                    }
                    $itemEntry = & $script:GpoDefinitionDriveMapContent @mapArgs
                    & $withTargets -Entry $itemEntry -At $index
                })
            $before = $maps.Count
            $registryEntries = @(for ($index = 0; $index -lt $registryItems.Count; $index++) {
                    $itemArgs = @{
                        RegistryItem = $registryItems[$index]
                        Expression   = $converted[$before + $index].Expression[0]
                    }
                    $itemEntry = & $script:GpoDefinitionRegistryItemContent @itemArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $registryItems.Count
            $collectionEntries = @(for ($index = 0; $index -lt $registryCollections.Count; $index++) {
                    $collectionArgs = @{
                        RegistryCollection = $registryCollections[$index]
                        Expression         = $converted[$before + $index].Expression[0]
                    }
                    $itemEntry = & $script:GpoDefinitionRegistryCollectionContent @collectionArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $registryCollections.Count
            $fileEntries = @(for ($index = 0; $index -lt $files.Count; $index++) {
                    $fileArgs = @{
                        ManagedFile = $files[$index]
                        Expression  = $converted[$before + $index].Expression[0]
                        Block       = $block
                        Cleanup     = $cleanup
                    }
                    $itemEntry = & $script:GpoDefinitionManagedFileContent @fileArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $files.Count
            $folderEntries = @(for ($index = 0; $index -lt $folders.Count; $index++) {
                    $folderArgs = @{
                        ManagedFolder = $folders[$index]
                        Expression    = $converted[$before + $index].Expression[0]
                        Block         = $block
                        Cleanup       = $cleanup
                    }
                    $itemEntry = & $script:GpoDefinitionManagedFolderContent @folderArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $folders.Count
            $shortcutEntries = @(for ($index = 0; $index -lt $shortcuts.Count; $index++) {
                    $shortcutArgs = @{
                        Shortcut   = $shortcuts[$index]
                        Expression = $converted[$before + $index].Expression[0]
                        Block      = $block
                        Cleanup    = $cleanup
                    }
                    $itemEntry = & $script:GpoDefinitionShortcutContent @shortcutArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $shortcuts.Count
            $taskEntries = @(for ($index = 0; $index -lt $tasks.Count; $index++) {
                    $taskArgs = @{
                        ScheduledTask = $tasks[$index]; Expression = $converted[$before + $index].Expression[0]
                    }
                    $itemEntry = & $script:GpoDefinitionScheduledTaskContent @taskArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $tasks.Count
            $groupEntries = @(for ($index = 0; $index -lt $groups.Count; $index++) {
                    $groupArgs = @{
                        LocalGroup = $groups[$index]; Expression = $converted[$before + $index].Expression[0]
                    }
                    $itemEntry = & $script:GpoDefinitionLocalGroupContent @groupArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $groups.Count
            $userEntries = @(for ($index = 0; $index -lt $users.Count; $index++) {
                    $userArgs = @{
                        LocalUser = $users[$index]; Expression = $converted[$before + $index].Expression[0]
                    }
                    $itemEntry = & $script:GpoDefinitionLocalUserContent @userArgs
                    & $withTargets -Entry $itemEntry -At ($before + $index)
                })
            $before += $users.Count
            $settingEntries = [ordered]@{}

            # Project decision 205: each type's settings under its key, in the table's order.
            foreach ($row in $script:PreferenceSettingData.types) {
                $typeEntries = @(for ($index = 0; $index -lt $sideSettings.Count; $index++) {
                        if ($sideSettings[$index].Type -ceq $row.type) {
                            $settingArgs = @{
                                PreferenceSetting = $sideSettings[$index]
                                Expression        = $converted[$before + $index].Expression[0]
                            }
                            $itemEntry = & $script:PreferenceSettingContent @settingArgs
                            & $withTargets -Entry $itemEntry -At ($before + $index)
                        }
                    })

                if ($typeEntries.Count -gt 0) {
                    $settingEntries[$row.key] = $typeEntries
                }
            }
            $entryCount = $driveMaps.Count + $registryEntries.Count + $collectionEntries.Count +
            $fileEntries.Count + $folderEntries.Count + $shortcutEntries.Count + $taskEntries.Count +
            $groupEntries.Count + $userEntries.Count + $settingEntries.Count

            if ($entryCount -gt 0) {
                $preferences = [ordered]@{}

                if ($driveMaps.Count -gt 0) {
                    $preferences.driveMaps = $driveMaps
                }

                if ($registryEntries.Count -gt 0) {
                    $preferences.registry = $registryEntries
                }

                if ($collectionEntries.Count -gt 0) {
                    $preferences.registryCollections = $collectionEntries
                }

                if ($fileEntries.Count -gt 0) {
                    $preferences.files = $fileEntries
                }

                if ($folderEntries.Count -gt 0) {
                    $preferences.folders = $folderEntries
                }

                if ($shortcutEntries.Count -gt 0) {
                    $preferences.shortcuts = $shortcutEntries
                }

                if ($taskEntries.Count -gt 0) {
                    $preferences.scheduledTasks = $taskEntries
                }

                if ($groupEntries.Count -gt 0) {
                    $preferences.localGroups = $groupEntries
                }

                if ($userEntries.Count -gt 0) {
                    $preferences.localUsers = $userEntries
                }

                foreach ($key in $settingEntries.Keys) {
                    $preferences[$key] = $settingEntries[$key]
                }

                $blocks[$block].preferences = $preferences
            }
        }

        foreach ($block in $blocks.Keys) {
            if ($blocks[$block].Count -gt 0) {
                $content[$block] = $blocks[$block]
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.GpoDefinitionContent'
            Content    = $content
            Cleanup    = $cleanup.ToArray()
        }
    }
}


function ConvertFrom-GpoDefinition {
    <#
        .SYNOPSIS
            Turns a GPO definition's content into the value layers' typed state.

        .DESCRIPTION
            Emits one GpoHammer.GpoDefinition. DisplayName is the name field. Flags is the status
            as the container's flags, 0 to 3. WmiFilter is null, or the definition name of the
            GPO's WMI filter definition (project decision 61); ConvertFrom-WmiFilterDefinition
            reads that file. Comment is the comment field's text, null when it is left out
            (project decision 300). Refused, Category Schema (ADR-0003): a missing name or status, or a
            status Get-GPO does not name.

            Permission holds one GpoHammer.GpoPermission per
            declared principal, ordered by SID, in the shape Get-GpoPermission reads from the
            domain, so the two compare directly. A principal denied apply and delegated a level is
            one permission. SecurityTemplateSetting holds the declared security template settings,
            in content order, each a GpoHammer.SecurityTemplateSetting built by
            New-SecurityTemplateSetting, so it compares with Get-SecurityTemplateSetting's read of
            the GPO's file. None when the definition declares no template. MachineAdmxPolicy and
            UserAdmxPolicy hold the computer and user blocks' ADMX policies, in content order, each
            a GpoHammer.AdmxPolicy built by New-AdmxPolicy against the central store, so they
            resolve with Get-AdmxRecord and compare with Get-AdmxPolicy's read of the GPO's
            Registry.pol files. Empty when a side declares none. MachineRawRegistrySetting and
            UserRawRegistrySetting hold each side's raw registry settings, in content order, each a
            GpoHammer.RegistryPolRecord built by the codec. MachineRegistryPol and UserRegistryPol
            hold each side's whole file, a GpoHammer.RegistryPolFile from New-RegistryPolFile in
            the canonical write order, to compare with the GPO's own file and to write; a side
            declaring nothing gives a file with no records.

            Refused with a GpoHammerException, Category Schema (ADR-0010):
              - a missing securityFiltering, delegation or denyApply list;
              - a principal at two levels, or listed twice in one list;
              - a custom principal also in another list;
              - one SID under two names;
              - CREATOR OWNER outside custom, as its standard entries are implicit;
              - the apply group (-ApplyGroup) in any list, as it is implicit on every GPO; Permission
                then holds it at EditDeleteModifySecurity (ADR-0010 rule 9);
              - custom entries that are not a run of SDDL entries, or an entry whose trustee is not
                its principal (a SID, a fixed alias, or a domain alias whose RID ends the SID, the
                domain itself checked by plan against the domain SID;
                decision 120 item 6). An entry outside the security descriptor codec's grammar is
                the codec's refusal, Category Codec.

            Refused with Category Schema (ADR-0009): a security template setting declared twice
            (keys match ignoring case), a restricted group with neither members nor memberOf, and
            anything New-SecurityTemplateSetting or New-Principal refuses, such as a user right
            MS-GPSB does not list.

            Refused with Category Schema (ADR-0008): anything New-AdmxPolicy refuses, such as a
            policy the store does not define, a display text that is not the store's, or an
            Enabled policy without a value for each element; REG_SZ text holding a null character;
            and what New-RegistryPolFile refuses of a side: a policy whose class does not take that
            side, the same policy or raw setting twice, two policies that write the same value, a
            raw value name that is a Registry.pol instruction, and a raw setting an ADMX policy
            writes (rule 1). The codec's refusals of a record (Category Codec) pass through.
            MachineCertificate and UserCertificate hold each side's certificates (project decision
            118), each a GpoHammer.Certificate built by New-Certificate from its certificate file, EFS
            agents numbered in the order listed; MachineCertificateRecord and UserCertificateRecord
            the records they are written as, the public key editor's key-only records included,
            which the side's file holds too. Refused, Category Schema: what New-Certificate
            refuses; a file CertificateFile does not hold; one certificate listed twice in a store;
            two DPNGRA certificates; and a raw registry setting that is a record the side's
            certificates write.
            UserPreferenceDriveMap holds user.preferences.driveMaps, in order, each a
            GpoHammer.PreferenceDriveMap built by New-PreferenceDriveMap, which refuses what it
            does not accept (Category Schema, ADR-0011); empty when none is declared.
            MachinePreferenceRegistryItem and UserPreferenceRegistryItem hold
            computer.preferences.registry and user.preferences.registry (PRD-0010), in order, each a
            GpoHammer.PreferenceRegistryItem built by New-PreferenceRegistryItem, which refuses what
            it does not accept; empty when none is declared.
            MachinePreferenceRegistryCollection and UserPreferenceRegistryCollection hold
            computer.preferences.registryCollections and user.preferences.registryCollections
            (project decisions 529, 531), likewise, each a GpoHammer.PreferenceRegistryCollection
            built by New-PreferenceRegistryCollection. Refused, Category Schema: two collections of
            one path on a side, and a registry collection or item whose collection path its side
            does not declare, in any order in the list.
            MachinePreferenceManagedFile and UserPreferenceManagedFile hold
            computer.preferences.files and user.preferences.files (PRD-0011), likewise, each a
            GpoHammer.PreferenceManagedFile built by New-PreferenceManagedFile.
            MachinePreferenceManagedFolder and UserPreferenceManagedFolder hold
            computer.preferences.folders and user.preferences.folders (PRD-0011), likewise, each a
            GpoHammer.PreferenceManagedFolder built by New-PreferenceManagedFolder.
            MachinePreferenceShortcut and UserPreferenceShortcut hold computer.preferences.shortcuts
            and user.preferences.shortcuts (PRD-0011), likewise, each a GpoHammer.PreferenceShortcut
            built by New-PreferenceShortcut. MachinePreferenceScheduledTask and
            UserPreferenceScheduledTask hold computer.preferences.scheduledTasks and
            user.preferences.scheduledTasks (PRD-0012), likewise, each a
            GpoHammer.PreferenceScheduledTask built by New-PreferenceScheduledTask.
            MachinePreferenceLocalGroup and UserPreferenceLocalGroup hold each side's
            preferences.localGroups (PRD-0013), likewise, each a GpoHammer.PreferenceLocalGroup built
            by New-PreferenceLocalGroup; MachinePreferenceLocalUser and UserPreferenceLocalUser hold
            each side's preferences.localUsers, each a GpoHammer.PreferenceLocalUser built by
            New-PreferenceLocalUser. Each preference item is read expanded
            (ConvertTo-ExpandedDefinition), a field left out at its default (project decision 210).
            PreferenceTarget holds each preference item's own targets (decision 486), as { Part, the
            item's preferenceTargets path; Target, each GpoHammer.PreferenceTarget its targets: name };
            items without targets are left out. Refused, Category Schema: a side's
            preferences.preferenceTargets, which is no longer read.
            MachineScriptsIni, MachinePsScriptsIni, UserScriptsIni and UserPsScriptsIni hold each
            side's scripts (PRD-0014) as GpoHammer.ScriptsIni, in the shape Get-GroupPolicyTemplate
            reads, every script event listed; MachineStoredScript and UserStoredScript the files a
            file entry stores in the GPT, each a GpoHammer.StoredScript holding its bytes from
            ScriptFile. Refused, Category Schema: a scripts block missing a script event, a file
            ScriptFile does not hold, two files stored under one name in one script event, and what
            Get-ScriptEntry refuses of an entry. UserRedirectedFolder holds user.folderRedirection
            (PRD-0016) in declared order, each a GpoHammer.RedirectedFolder built by
            New-RedirectedFolder, which refuses what it does not take, Category Schema.
            WiredPolicy is computer.wiredPolicy (PRD-0024) as New-WiredPolicy builds it, which
            refuses what it does not take, Category Schema; null when it is left out.
            WirelessPolicy is computer.wirelessPolicy (PRD-0026) as New-WirelessPolicy builds it,
            likewise.
            MachineDeployedPrinter and UserDeployedPrinter are each side's deployedPrinters
            (PRD-0025) as New-DeployedPrinter builds them, which refuses what it does not take,
            Category Schema; none when it is left out.

        .PARAMETER CentralStore
            The run's central store, from Get-CentralStore.

        .PARAMETER Content
            A GPO definition's content, from Get-Declaration.

        .PARAMETER CertificateFile
            The declaration set's certificate files, from Get-DeclarationSet: each file name to its
            certificate in DER. Names compare ignoring case.

        .PARAMETER ScriptFile
            The declaration set's script files, from Get-DeclarationSet: each file name to its
            bytes. Names compare ignoring case.

        .PARAMETER ScriptFolder
            The declaration set's script folders, from Get-DeclarationSet: each repo folder name to
            its files, a relative path (with a backslash) to bytes. A folder entry stores every file
            of its folder in the GPO's script event folder. Refused, Category Precondition: a folder
            ScriptFolder does not hold, a name that is not a file in it, and two entries storing
            one GPT folder from two repo folders.

        .PARAMETER ApplyGroup
            The apply group the settings file names (Get-SettingsFile's ApplyGroup, decision 489), a
            GpoHammer.Principal, or null for none, which changes nothing.

        .EXAMPLE
            $fromArgs = @{ CentralStore = $store; Content = $declaration.Content; CertificateFile = $files }
            $desired = ConvertFrom-GpoDefinition @fromArgs

            Returns the definition's typed state, to compare with the GPO's.

        .LINK
            docs/adr/0010-gpo-permissions.md

        .LINK
            docs/adr/0009-security-template-settings.md

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoDefinition')]
    param (
        # The run's central store. Mandatory: plan always has one (ADR-0008 rule 7).
        [Parameter(Mandatory)]
        [pscustomobject]$CentralStore,

        # The definition's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # The certificate files, by file name, each its certificate in DER. Mandatory, and empty when
        # policy/certificates/ holds none.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$CertificateFile,

        # The script files, by file name, each its bytes. Empty when policy/scripts/ holds none.
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$ScriptFile = @{},

        # The script folders, by repo folder name, each its files by relative path and bytes. Empty
        # when policy/scripts/ holds no folder.
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$ScriptFolder = @{},

        # The apply group the settings file names (decision 489), or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.Principal')]
        [object]$ApplyGroup = $null
    )

    process {
        foreach ($field in 'name', 'status') {
            if (-not $Content.Contains($field)) {
                $text = "The definition has no $field; a GPO definition states both"
                throw [GpoHammerException]::new($text, 'Schema', $script:GpoDefinitionDeclarationAdr,
                    'definition.status', $null)
            }
        }

        $flags = & $script:GpoDefinitionKeyOf -Map $script:GpoStatusName -Value ([string]$Content['status'])

        if ($null -eq $flags) {
            $known = @($script:GpoStatusName.Values | Sort-Object) -join ', '
            $text = "The definition's status '$($Content['status'])' is not one of: $known"
            throw [GpoHammerException]::new($text, 'Schema', $script:GpoDefinitionDeclarationAdr,
                'definition.status', $null)
        }

        # The WMI filter definition's definition name; the schema checks its pattern.
        $filter = if ($Content.Contains('wmiFilter')) { [string]$Content['wmiFilter'] } else { $null }

        # The GPO comment (project decision 300); the schema refuses an empty one.
        $comment = if ($Content.Contains('comment')) { [string]$Content['comment'] } else { $null }

        $adr = $script:GpoDefinitionPermissionAdr
        $nameOf = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
        $levelOf = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
        $listOf = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
        $denied = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $customOf = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

        $permissionContent = $Content['permissions']

        if ($permissionContent -isnot [System.Collections.IDictionary]) {
            $text = 'The definition has no permissions block'
            throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-shape', $null)
        }

        foreach ($list in $script:GpoDefinitionPermissionList) {
            if (-not $permissionContent.Contains($list)) {
                $text = "The definition has no permissions.$list list; an empty list is written []"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-shape', $null)
            }
        }

        # Records a principal's name, refusing one SID under two names.
        $note = {
            param ([System.Collections.IDictionary]$Principal, [string]$List)

            $sid = ([string]$Principal['sid']).ToUpperInvariant()
            $name = [string]$Principal['name']

            if ($nameOf.ContainsKey($sid) -and $nameOf[$sid] -cne $name) {
                $text = "Principal $sid is named '$($nameOf[$sid])' and '$name' in one definition"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-principal', $null)
            }

            if ($List -cne 'custom' -and $sid -eq $script:GpoDefinitionCreatorOwner) {
                $text = "CREATOR OWNER is in $List; its standard entries are implicit, and any other is custom"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-principal', $null)
            }

            # ADR-0010 rule 9: the apply group is implicit on every GPO, so no list declares it.
            if ($null -ne $ApplyGroup -and $sid -eq $ApplyGroup.Sid) {
                $text = "$($ApplyGroup.Name) is the apply group in gpohammer.yaml; it is implicit on every GPO"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-principal', $null)
            }

            $nameOf[$sid] = $name
            $sid
        }

        $levels = @(
            foreach ($item in $permissionContent['securityFiltering']) {
                , @((& $note -Principal $item -List 'securityFiltering'), 'Apply', 'securityFiltering')
            }
            foreach ($item in $permissionContent['delegation']) {
                $sid = & $note -Principal $item['principal'] -List 'delegation'
                , @($sid, [string]$item['level'], 'delegation')
            }
        )

        foreach ($entry in $levels) {
            $sid, $level, $list = $entry

            if ($levelOf.ContainsKey($sid)) {
                $text = if ($listOf[$sid] -ceq $list) {
                    "Principal $sid ($($nameOf[$sid])) is listed twice in $list"
                } else {
                    "Principal $sid ($($nameOf[$sid])) holds two levels, $($levelOf[$sid]) and $level;" +
                    ' GPMC gives each principal one'
                }
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-principal', $null)
            }

            $levelOf[$sid] = $level
            $listOf[$sid] = $list
        }

        foreach ($item in $permissionContent['denyApply']) {
            $sid = & $note -Principal $item -List 'denyApply'

            if (-not $denied.Add($sid)) {
                $text = "Principal $sid ($($nameOf[$sid])) is listed twice in denyApply"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'definition.permission-principal', $null)
            }
        }

        if ($permissionContent.Contains('custom')) {
            foreach ($item in $permissionContent['custom']) {
                $sid = & $note -Principal $item['principal'] -List 'custom'

                if ($customOf.ContainsKey($sid) -or $levelOf.ContainsKey($sid) -or $denied.Contains($sid)) {
                    $text = "Principal $sid ($($nameOf[$sid])) is in custom and in another list; custom holds all"
                    $text += ' of a principal''s entries'
                    throw [GpoHammerException]::new($text, 'Schema', $adr,
                        'definition.permission-principal', $null)
                }

                foreach ($side in 'directory', 'sysvol') {
                    if ([string]$item[$side] -notmatch $script:GpoDefinitionCustomPattern) {
                        $text = "Custom $side entries for $sid are not a run of SDDL entries: '$($item[$side])'"
                        throw [GpoHammerException]::new($text, 'Schema', $adr,
                            'definition.permission-custom', $null)
                    }

                    # Each entry is the principal's own (ADR-0010 rule 3), so apply writes no one
                    # else's (decision 120 item 6). The codec refuses an entry outside its grammar.
                    $read = Get-SecurityDescriptor -Text ('D:' + [string]$item[$side])

                    foreach ($entry in @($read.Dacl.Entry)) {
                        $own = if ($null -ne $entry.Sid) {
                            $entry.Sid -eq $sid
                        } elseif ($null -ne $entry.DomainRid) {
                            $sid.EndsWith('-' + $entry.DomainRid)
                        } else {
                            $false
                        }

                        if (-not $own) {
                            $text = "Custom $side entry $($entry.Raw) for $sid ($($nameOf[$sid])) names" +
                            " '$($entry.Trustee)'; custom entries are the principal's own"
                            throw [GpoHammerException]::new($text, 'Schema', $adr,
                                'definition.permission-custom', $null)
                        }
                    }
                }

                $customOf[$sid] = [pscustomobject]@{
                    PSTypeName = 'GpoHammer.GpoPermissionCustom'
                    Directory  = [string]$item['directory']
                    Sysvol     = [string]$item['sysvol']
                }
            }
        }

        # ADR-0010 rule 9: the apply group, when the settings file names one, at EditDeleteModifySecurity.
        if ($null -ne $ApplyGroup) {
            $nameOf[$ApplyGroup.Sid] = $ApplyGroup.Name
            $levelOf[$ApplyGroup.Sid] = 'EditDeleteModifySecurity'
        }

        $sids = [SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($sid in @($levelOf.Keys) + @($denied) + @($customOf.Keys)) {
            $null = $sids.Add($sid)
        }

        $permissions = foreach ($sid in $sids) {
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.GpoPermission'
                Principal  = New-Principal -Sid $sid -Name $nameOf[$sid]
                Level      = if ($levelOf.ContainsKey($sid)) { $levelOf[$sid] } else { $null }
                DenyApply  = $denied.Contains($sid)
                Custom     = if ($customOf.ContainsKey($sid)) { $customOf[$sid] } else { $null }
                Cleanup    = $null
                Dead       = $false
            }
        }

        $template = $null

        if ($Content['computer'] -is [System.Collections.IDictionary]) {
            $template = $Content['computer']['securityTemplate']
        }

        $settings = @(if ($null -ne $template) { & $script:GpoDefinitionTemplateSetting -Template $template })
        $registry = @{}

        foreach ($block in $script:GpoDefinitionSide.Keys) {
            $side = $script:GpoDefinitionSide[$block]
            $registryArgs = @{
                CentralStore    = $CentralStore
                Block           = $Content[$block]
                Side            = $side
                CertificateFile = $CertificateFile
            }
            $registry[$side] = & $script:GpoDefinitionRegistry @registryArgs
        }

        $audit = & $script:AuditDeclared -Content $Content
        $firewall = & $script:FirewallDeclared -Content $Content
        $appLocker = & $script:RuleCollectionDeclared -Content $Content
        $wiredDeclared = $null

        if ($Content['computer'] -is [System.Collections.IDictionary] -and
            $Content['computer'].Contains('wiredPolicy')) {
            $wiredDeclared = New-WiredPolicy -Declaration $Content['computer']['wiredPolicy']
        }

        $wirelessDeclared = $null

        if ($Content['computer'] -is [System.Collections.IDictionary] -and
            $Content['computer'].Contains('wirelessPolicy')) {
            $wirelessDeclared = New-WirelessPolicy -Declaration $Content['computer']['wirelessPolicy']
        }

        $printerDeclared = @{}

        foreach ($printerSide in $script:DeployedPrinterBlock.Keys) {
            $printerBlock = $Content[$script:DeployedPrinterBlock[$printerSide]]
            $printerDeclared[$printerSide] = @()

            if ($printerBlock -is [System.Collections.IDictionary] -and
                $printerBlock.Contains('deployedPrinters')) {
                $printerArgs = @{ Side = $printerSide; Declaration = $printerBlock['deployedPrinters'] }
                $printerDeclared[$printerSide] = @(New-DeployedPrinter @printerArgs)
            }
        }

        # Project decision 210: a preference field left out means its default, so every form of a
        # definition reads the same.
        $expanded = ConvertTo-ExpandedDefinition -Content $Content
        $preference = $script:GpoDefinitionPreference
        $machinePreference = & $preference -Block $expanded['computer'] -Name 'computer' -Side 'Machine'
        $userPreference = & $preference -Block $expanded['user'] -Name 'user' -Side 'User'
        $scripts = @{}

        foreach ($block in $script:GpoDefinitionSide.Keys) {
            $side = $script:GpoDefinitionSide[$block]
            $scriptsArgs = @{
                Block        = $Content[$block]
                Name         = $block
                Side         = $side
                ScriptFile   = $ScriptFile
                ScriptFolder = $ScriptFolder
            }
            $scripts[$side] = & $script:GpoDefinitionScripts @scriptsArgs
        }

        [pscustomobject]@{
            PSTypeName                          = 'GpoHammer.GpoDefinition'
            DisplayName                         = [string]$Content['name']
            Flags                               = $flags
            WmiFilter                           = $filter
            Comment                             = $comment
            Permission                          = @($permissions)
            SecurityTemplateSetting             = $settings
            MachineAdmxPolicy                   = $registry['Machine'].Policy
            UserAdmxPolicy                      = $registry['User'].Policy
            MachineRawRegistrySetting           = $registry['Machine'].Raw
            UserRawRegistrySetting              = $registry['User'].Raw
            MachineCertificate                  = $registry['Machine'].Certificate
            UserCertificate                     = $registry['User'].Certificate
            MachineCertificateRecord            = $registry['Machine'].CertificateRecord
            UserCertificateRecord               = $registry['User'].CertificateRecord
            MachineRegistryPol                  = $registry['Machine'].File
            UserRegistryPol                     = $registry['User'].File
            UserPreferenceDriveMap              = $userPreference.DriveMap
            MachinePreferenceRegistryItem       = $machinePreference.RegistryItem
            UserPreferenceRegistryItem          = $userPreference.RegistryItem
            MachinePreferenceRegistryCollection = $machinePreference.RegistryCollection
            UserPreferenceRegistryCollection    = $userPreference.RegistryCollection
            MachinePreferenceManagedFile        = $machinePreference.ManagedFile
            UserPreferenceManagedFile           = $userPreference.ManagedFile
            MachinePreferenceManagedFolder      = $machinePreference.ManagedFolder
            UserPreferenceManagedFolder         = $userPreference.ManagedFolder
            MachinePreferenceShortcut           = $machinePreference.Shortcut
            UserPreferenceShortcut              = $userPreference.Shortcut
            MachinePreferenceScheduledTask      = $machinePreference.ScheduledTask
            UserPreferenceScheduledTask         = $userPreference.ScheduledTask
            MachinePreferenceLocalGroup         = $machinePreference.LocalGroup
            UserPreferenceLocalGroup            = $userPreference.LocalGroup
            MachinePreferenceLocalUser          = $machinePreference.LocalUser
            UserPreferenceLocalUser             = $userPreference.LocalUser
            PreferenceTarget                    = @($machinePreference.Target) + @($userPreference.Target)
            AuditSubcategory                    = $audit.AuditSubcategory
            GlobalAuditEntry                    = $audit.GlobalAuditEntry
            MachinePreferenceSetting            = $machinePreference.Setting
            UserPreferenceSetting               = $userPreference.Setting
            MachineScriptsIni                   = $scripts['Machine'].ScriptsIni
            UserScriptsIni                      = $scripts['User'].ScriptsIni
            MachinePsScriptsIni                 = $scripts['Machine'].PsScriptsIni
            UserPsScriptsIni                    = $scripts['User'].PsScriptsIni
            MachineStoredScript                 = $scripts['Machine'].StoredScript
            UserStoredScript                    = $scripts['User'].StoredScript
            UserRedirectedFolder                = @(& $script:RedirectedFolderDeclared -Content $Content)
            FirewallProfile                     = $firewall.Profile
            FirewallRule                        = $firewall.Rule
            FirewallIpsecSettings               = $firewall.IpsecSettings
            FirewallConnectionSecurityRule      = $firewall.ConnectionSecurityRule
            FirewallMainModeRule                = $firewall.MainModeRule
            FirewallRecord                      = $firewall.Record
            AppLockerCollection                 = $appLocker.Collection
            AppLockerRecord                     = $appLocker.Record
            WiredPolicy                         = $wiredDeclared
            WirelessPolicy                      = $wirelessDeclared
            MachineDeployedPrinter              = $printerDeclared['Machine']
            UserDeployedPrinter                 = $printerDeclared['User']
        }
    }
}
