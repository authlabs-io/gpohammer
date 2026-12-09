# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference defaults - ADR-0011, project decision 210.
#
# A preference item's field at the value GPMC gives a new item may be left out of a declaration,
# and means that value. src/data/preference-defaults.json lists, for each type and kind, every field
# import writes, in its order, with its default where one is settled. Expanding a definition writes
# every default out; compacting it leaves every default out. Plan reads every definition expanded,
# so expanded, compact and anything between plan the same. Neither ever refuses: what the table does
# not know is left as it is, for the reader to accept or refuse by name.

$script:PreferenceDefaultData = Get-Content -Raw -LiteralPath (
    Join-Path -Path (Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data') -ChildPath (
        'preference-defaults.json')) | ConvertFrom-Json
# The Common tab's fields, which every action has; the rest a delete does not.
$script:PreferenceDefaultCommonPattern = '^(options\..*|targets)$'
$script:PreferenceDefaultSide = [ordered]@{ computer = 'Machine'; user = 'User' }

# A copy of a declared value: each map and list copied, so the caller's content is never changed.
$script:PreferenceDefaultCopy = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [System.Collections.Specialized.OrderedDictionary]::new()

        foreach ($name in @($Value.Keys)) {
            $copy[$name] = & $script:PreferenceDefaultCopy -Value $Value[$name]
        }

        $copy
    } elseif ($Value -is [System.Collections.IList]) {
        $copy = [System.Collections.Generic.List[object]]::new()

        foreach ($one in $Value) {
            $copy.Add((& $script:PreferenceDefaultCopy -Value $one))
        }

        , $copy
    } else {
        $Value
    }
}

# A default as a declaration holds it: a whole number as an int, an empty list as a new list.
$script:PreferenceDefaultValue = {
    [CmdletBinding()]
    param ([object]$Default)

    if ($Default -is [System.Collections.IList]) {
        , [System.Collections.Generic.List[object]]::new()
    } elseif ($Default -is [long]) {
        [int]$Default
    } else {
        $Default
    }
}

# Whether a value is a number of any width.
$script:PreferenceDefaultNumber = {
    [CmdletBinding()]
    param ([object]$Value)

    $null -ne $Value -and [int][System.Type]::GetTypeCode($Value.GetType()) -ge 5 -and
    [int][System.Type]::GetTypeCode($Value.GetType()) -le 15
}

# Whether a declared value is a default: a tick box the same tick, a number the same number, text
# the same text (case counts), a list empty when the default is.
$script:PreferenceDefaultSame = {
    [CmdletBinding()]
    param ([object]$Declared, [object]$Default)

    if ($Default -is [bool] -or $Declared -is [bool]) {
        $Default -is [bool] -and $Declared -is [bool] -and $Default -eq $Declared
    } elseif ($Default -is [System.Collections.IList] -or $Declared -is [System.Collections.IList]) {
        $Default -is [System.Collections.IList] -and $Declared -is [System.Collections.IList] -and
        $Default.Count -eq 0 -and $Declared.Count -eq 0
    } elseif ((& $script:PreferenceDefaultNumber -Value $Default) -or
        (& $script:PreferenceDefaultNumber -Value $Declared)) {
        (& $script:PreferenceDefaultNumber -Value $Default) -and
        (& $script:PreferenceDefaultNumber -Value $Declared) -and [decimal]$Default -eq [decimal]$Declared
    } else {
        $Default -is [string] -and $Declared -is [string] -and $Default -ceq $Declared
    }
}

# A dotted field of an item: Found, and its Value when found.
$script:PreferenceDefaultRead = {
    [CmdletBinding()]
    param ([object]$Map, [string]$Field)

    $node = $Map
    $found = $true

    foreach ($part in $Field -split '\.') {
        if ($found -and $node -is [System.Collections.IDictionary] -and $node.Contains($part)) {
            $node = $node[$part]
        } else {
            $found = $false
        }
    }

    $value = $null

    # Assigned, not emitted, so an empty list stays a list.
    if ($found) {
        $value = $node
    }

    [pscustomobject]@{ Found = $found; Value = $value }
}

# The table's fields for an item of a type: its kind's, by the item's kind (a task's type); none
# when the table has no such kind.
$script:PreferenceDefaultField = {
    [CmdletBinding()]
    param ([string]$Key, [System.Collections.IDictionary]$Item)

    $kind = ''

    if ($Item.Contains('kind')) {
        $kind = [string]$Item['kind']
    } elseif ($Item.Contains('type')) {
        $kind = [string]$Item['type']
    }

    foreach ($row in $script:PreferenceDefaultData.types) {
        if ($row.key -ceq $Key -and $row.kind -ceq $kind) {
            $row.fields
        }
    }
}

# A field's default for an item, from the entry that holds: on the item's side, with the fields it
# needs declared (needs) and at their values (when). Found, and the Default. A delete has only the
# Common tab's. One field's entries never hold together (they differ by side or by a when value).
$script:PreferenceDefaultFor = {
    [CmdletBinding()]
    param ([object[]]$Fields, [string]$Field, [System.Collections.IDictionary]$Item, [string]$Side)

    $hit = $null
    $delete = $Item.Contains('action') -and $Item['action'] -is [string] -and $Item['action'] -ceq 'delete'

    if (-not $delete -or $Field -match $script:PreferenceDefaultCommonPattern) {
        foreach ($entry in $Fields) {
            $holds = $entry.field -ceq $Field -and
            $null -ne $entry.PSObject.Properties['default']

            if ($holds -and $null -ne $entry.PSObject.Properties['side']) {
                $holds = $entry.side -ceq $Side
            }

            if ($holds -and $null -ne $entry.PSObject.Properties['needs']) {
                foreach ($need in $entry.needs) {
                    $holds = $holds -and (& $script:PreferenceDefaultRead -Map $Item -Field $need).Found
                }
            }

            if ($holds -and $null -ne $entry.PSObject.Properties['when']) {
                foreach ($need in $entry.when.PSObject.Properties) {
                    $at = & $script:PreferenceDefaultRead -Map $Item -Field $need.Name
                    $any = $false

                    # A list names the values any of which will do.
                    foreach ($wanted in @($need.Value)) {
                        $any = $any -or (& $script:PreferenceDefaultSame -Declared $at.Value -Default $wanted)
                    }

                    $holds = $holds -and $at.Found -and $any
                }
            }

            if ($holds) {
                $hit = $entry
            }
        }
    }

    $value = $null

    if ($null -ne $hit) {
        $value = $hit.default
    }

    [pscustomobject]@{ Found = $null -ne $hit; Default = $value }
}

# The table's order of the keys at each level of an item, by the level's dotted prefix ('' for the
# item, 'a.' for the map at a): built once an item, as Put asked for it at each level of each field
# took 13 of the 17 seconds one 90-item GPO cost (decision 396).
$script:PreferenceDefaultOrder = {
    [CmdletBinding()]
    param ([object[]]$Fields)

    $orders = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)

    foreach ($entry in $Fields) {
        $prefix = ''

        foreach ($part in @($entry.field -split '\.')) {
            if (-not $orders.ContainsKey($prefix)) {
                $orders[$prefix] = [System.Collections.Generic.List[string]]::new()
            }

            if (-not $orders[$prefix].Contains($part)) {
                $orders[$prefix].Add($part)
            }

            $prefix += "$part."
        }
    }

    $orders
}

# Puts a value at a dotted field of an item, each map it needs made, each new key placed where the
# table's order (Order, from PreferenceDefaultOrder) puts it among the keys already there. A field
# under something not a map is left out.
$script:PreferenceDefaultPut = {
    [CmdletBinding()]
    param ([object]$Order, [System.Collections.IDictionary]$Item, [string]$Field, [object]$Value)

    $parts = @($Field -split '\.')
    $node = $Item
    $prefix = ''

    for ($depth = 0; $depth -lt $parts.Count -and $null -ne $node; $depth++) {
        $part = $parts[$depth]
        $keyOrder = [System.Collections.Generic.List[string]]::new()

        if ($Order.ContainsKey($prefix)) {
            $keyOrder = $Order[$prefix]
        }

        if (-not $node.Contains($part)) {
            $new = if ($depth -eq $parts.Count - 1) {
                & $script:PreferenceDefaultValue -Default $Value
            } else {
                [System.Collections.Specialized.OrderedDictionary]::new()
            }
            $rank = $keyOrder.IndexOf($part)
            $at = $node.Count
            $index = 0

            foreach ($name in @($node.Keys)) {
                $other = $keyOrder.IndexOf([string]$name)

                if ($at -eq $node.Count -and $other -gt $rank) {
                    $at = $index
                }

                $index++
            }

            $node.Insert($at, $part, $new)
        }

        $next = $node[$part]
        $node = if ($next -is [System.Collections.IDictionary]) { $next } else { $null }
        $prefix += "$part."
    }
}

# Takes a dotted field out of an item, and each map that leaves empty.
$script:PreferenceDefaultTake = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Item, [string]$Field)

    $parts = @($Field -split '\.')
    $chain = [System.Collections.Generic.List[object]]::new()
    $node = $Item

    foreach ($part in $parts) {
        $chain.Add($node)
        $node = $node[$part]
    }

    $chain[$parts.Count - 1].Remove($parts[-1])

    for ($depth = $parts.Count - 1; $depth -gt 0; $depth--) {
        if ($chain[$depth].Count -eq 0) {
            $chain[$depth - 1].Remove($parts[$depth - 1])
        }
    }
}

# One item expanded or compacted: a copy, every default written out or left out.
$script:PreferenceDefaultItem = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Side, [System.Collections.IDictionary]$Item, [bool]$Compact)

    $copy = & $script:PreferenceDefaultCopy -Value $Item
    $fields = @(& $script:PreferenceDefaultField -Key $Key -Item $Item)
    $done = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $keyOrders = $null

    foreach ($entry in $fields) {
        if ($done.Add($entry.field)) {
            $forArgs = @{ Fields = $fields; Field = $entry.field; Side = $Side }

            if ($Compact) {
                # Judged on the item as declared, so a field another's default needs still counts.
                $at = & $script:PreferenceDefaultRead -Map $Item -Field $entry.field
                $default = & $script:PreferenceDefaultFor @forArgs -Item $Item

                if ($at.Found -and $default.Found -and
                    (& $script:PreferenceDefaultSame -Declared $at.Value -Default $default.Default)) {
                    & $script:PreferenceDefaultTake -Item $copy -Field $entry.field
                }
            } else {
                # Judged on the item as expanded so far: the table lists a field before those it needs.
                $at = & $script:PreferenceDefaultRead -Map $copy -Field $entry.field
                $default = & $script:PreferenceDefaultFor @forArgs -Item $copy

                if (-not $at.Found -and $default.Found) {
                    if ($null -eq $keyOrders) {
                        $keyOrders = & $script:PreferenceDefaultOrder -Fields $fields
                    }

                    $putArgs = @{
                        Order = $keyOrders
                        Item  = $copy
                        Field = $entry.field
                        Value = $default.Default
                    }
                    & $script:PreferenceDefaultPut @putArgs
                }
            }
        }
    }

    # Decision 486: an item's empty preferenceTargets is its default, no targets; it is never written.
    $noTargets = $copy['preferenceTargets'] -is [System.Collections.IDictionary] -and
    $copy['preferenceTargets'].Count -eq 0

    if ($Compact -and $noTargets) {
        $copy.Remove('preferenceTargets')
    }

    $copy
}

# A definition's content with each side's preference items expanded or compacted; everything else
# the same values.
$script:PreferenceDefaultContent = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [bool]$Compact)

    $result = [ordered]@{}

    foreach ($name in @($Content.Keys)) {
        $value = $Content[$name]
        $isSide = $script:PreferenceDefaultSide.Contains([string]$name) -and
        $value -is [System.Collections.IDictionary] -and $value['preferences'] -is [System.Collections.IDictionary]

        if ($isSide) {
            $block = [ordered]@{}

            foreach ($part in @($value.Keys)) {
                $block[$part] = $value[$part]
            }

            $preferences = [ordered]@{}

            foreach ($key in @($value['preferences'].Keys)) {
                $items = $value['preferences'][$key]

                # A type the table does not know gets no fields, so its items come back as they are.
                if ($items -is [System.Collections.IList]) {
                    $list = [System.Collections.Generic.List[object]]::new()

                    foreach ($item in $items) {
                        if ($item -is [System.Collections.IDictionary]) {
                            $itemArgs = @{
                                Key     = [string]$key
                                Side    = $script:PreferenceDefaultSide[[string]$name]
                                Item    = $item
                                Compact = $Compact
                            }
                            $list.Add((& $script:PreferenceDefaultItem @itemArgs))
                        } else {
                            $list.Add($item)
                        }
                    }

                    $preferences[$key] = $list
                } else {
                    $preferences[$key] = $items
                }
            }

            $block['preferences'] = $preferences
            $result[$name] = $block
        } else {
            $result[$name] = $value
        }
    }

    $result
}

function ConvertTo-ExpandedDefinition {
    <#
        .SYNOPSIS
            Writes every preference default out of a GPO definition's content.

        .DESCRIPTION
            Emits a copy of the content with each preference item's fields that are left out and
            have a default (src/data/preference-defaults.json, decision 210) written out at it, each
            placed where import writes it. A field has a default only on the side and for the values
            of other fields the table says; a delete gets only the Common tab's (options and
            targets). Everything else is copied as it is, and nothing is refused: the reader refuses
            what is wrong by name. Plan reads every definition through it, so a definition planned
            expanded, compact or anything between plans the same.

        .PARAMETER Content
            A GPO definition's content, as the declaration reads it or ConvertTo-GpoDefinition makes
            it.

        .EXAMPLE
            $full = ConvertTo-ExpandedDefinition -Content $declaration.Content

            Writes out every default the GPO definition leaves out.

        .LINK
            docs/decisions/0210-preference-fields-at-gpmc-default-may-be-left-out.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param (
        # A GPO definition's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content
    )

    process {
        & $script:PreferenceDefaultContent -Content $Content -Compact $false
    }
}

function ConvertTo-CompactDefinition {
    <#
        .SYNOPSIS
            Leaves every preference default out of a GPO definition's content.

        .DESCRIPTION
            Emits a copy of the content with each preference item's fields that hold their default
            (src/data/preference-defaults.json, decision 210) left out, and a map left empty by that
            left out too. A default is judged on the item as declared: on its side, for the values
            of the other fields the table names, and for a delete only on the Common tab (options and
            targets). A text, tick box or number counts only at its default in the same type, text
            matching case. Everything else is copied as it is. ConvertTo-ExpandedDefinition gives
            back what it was given.

        .PARAMETER Content
            A GPO definition's content, as the declaration reads it or ConvertTo-GpoDefinition makes
            it.

        .EXAMPLE
            $short = ConvertTo-CompactDefinition -Content $definition.Content

            Leaves out every default import wrote.

        .LINK
            docs/decisions/0210-preference-fields-at-gpmc-default-may-be-left-out.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param (
        # A GPO definition's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content
    )

    process {
        & $script:PreferenceDefaultContent -Content $Content -Compact $true
    }
}
