# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The declaration text commands - PRD-0032, decisions 400 and 401. A frontend writes a draft
# definition as the text import writes, and reads a file back into content, without serialising YAML
# itself (decision 345 item 8).
#
# The writer puts every map's keys in the settings catalog's order for the content's kind, which is
# import's order (decision 339): a key's entry is its name under its parent's entry, or the parent's
# '.*' for a map whose keys the admin chooses, and keys sharing an entry keep the draft's order. Lists
# keep the draft's order. A preference item's properties go in its kind's order instead, as import
# writes them from the preference settings table (decision 402: printer kinds disagree, so no one
# catalog order fits). Then the codec writes the text (src/codecs/DeclarationText.ps1), and the
# text is read back through the declaration reader and compared, as import does.
#
# The reader checks only that the text reads faithfully as YAML; the schema is validate's.

$script:DeclarationTextModelAdr = 'docs/adr/0003-declaration-model.md'
$script:DeclarationTextKinds = [string[]]@('gpo', 'wmi-filter', 'link-order')
# Each kind's entry IDs and their places in the catalog, built on first use (the file is 2 MB).
$script:DeclarationTextRank = $null

# What stands for an entry the catalog describes no further (an object the value layer checks, such
# as the IPsec defaults): its keys, and everything under them, keep the draft's order.
$script:DeclarationTextOpaque = '!'

# A preference item's ID, its side and type key: '$.user.preferences.printers[*]'.
$script:DeclarationTextItemPattern = '^\$\.(computer|user)\.preferences\.([A-Za-z]+)\[\*\]$'
# Each preference item kind's property order, as '<type key>|<declared kind>' to a case-insensitive
# map of declared name (its first part, for a dotted one) to its place; built on first use.
$script:DeclarationTextKindOrder = $null

# The property order of one preference item kind, or null when the table has no such kind.
$script:DeclarationTextKindRank = {
    [CmdletBinding()]
    param ([string]$TypeKey, [string]$ItemKind)

    if ($null -eq $script:DeclarationTextKindOrder) {
        $orders = [System.Collections.Generic.Dictionary[string, object]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)

        foreach ($typeRow in $script:PreferenceSettingData.types) {
            foreach ($kindRow in $typeRow.kinds) {
                if ($null -ne $kindRow.PSObject.Properties['declared']) {
                    $order = [System.Collections.Generic.Dictionary[string, int]]::new(
                        [System.StringComparer]::OrdinalIgnoreCase)

                    foreach ($property in $kindRow.properties) {
                        if ($null -ne $property.PSObject.Properties['declared']) {
                            $null = $order.TryAdd(([string]$property.declared).Split('.')[0], $order.Count)
                        }
                    }

                    $orders["$($typeRow.key)|$($kindRow.declared)"] = $order
                }
            }
        }

        $script:DeclarationTextKindOrder = $orders
    }

    $found = $null

    if ($script:DeclarationTextKindOrder.TryGetValue("$TypeKey|$ItemKind", [ref]$found)) {
        $found
    }
}

# The ranks for one kind: Rank, a case-insensitive map of entry ID to its index (decision 367: a GPO
# can spell a name in a case the catalog does not), and Parent, every ID with an entry under it (each
# entry's ID cut before each '.' and '['; a cut inside a quoted name is never a whole ID, so harmless).
$script:DeclarationTextRankOf = {
    [CmdletBinding()]
    param ([string]$Kind)

    if ($null -eq $script:DeclarationTextRank) {
        $catalog = Get-Content -LiteralPath $script:SettingsCatalogFile -Raw | ConvertFrom-Json
        $byKind = @{}

        foreach ($name in $script:DeclarationTextKinds) {
            $byKind[$name] = [pscustomobject]@{
                Rank   = [System.Collections.Generic.Dictionary[string, int]]::new(
                    [System.StringComparer]::OrdinalIgnoreCase)
                Parent = [System.Collections.Generic.HashSet[string]]::new(
                    [System.StringComparer]::OrdinalIgnoreCase)
            }
        }

        $entries = @($catalog.entries)

        for ($index = 0; $index -lt $entries.Count; $index++) {
            $entry = $entries[$index]
            $table = $byKind[[string]$entry.kind]

            if ($null -ne $table) {
                $id = [string]$entry.id
                $null = $table.Rank.TryAdd($id, $index)

                for ($at = 1; $at -lt $id.Length; $at++) {
                    if ($id[$at] -eq '.' -or $id[$at] -eq '[') {
                        $null = $table.Parent.Add($id.Substring(0, $at))
                    }
                }
            }
        }

        $script:DeclarationTextRank = $byKind
    }

    $script:DeclarationTextRank[$Kind]
}

$script:DeclarationTextRefuse = {
    [CmdletBinding()]
    param ([string]$Message, [string]$Category = 'Codec', [string]$Adr = $script:DeclarationTextModelAdr)

    throw [GpoHammerException]::new($Message, $Category, $Adr)
}

# A value with every map's keys in the catalog's order. A PSCustomObject (ConvertFrom-Json's map) is
# read as an ordered map; a commented value, a scalar and anything else is left for the codec to judge.
# A map whose keys all share one entry ('.*') keeps its order, so an unordered one with more than one
# key stays unordered and the codec refuses it. Below an entry the catalog describes no further, every
# map keeps the draft's order.
$script:DeclarationTextArrange = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Parent, [string]$Location, [object]$RankTable, [object]$KindRank)

    $map = $null
    $isOrdered = $true

    if (& $script:DeclarationTextIsCommented -Value $Value) {
        $map = $null
    } elseif ($Value -is [System.Management.Automation.PSCustomObject]) {
        $map = [ordered]@{}

        foreach ($property in $Value.PSObject.Properties) {
            $map.Add($property.Name, $property.Value)
        }
    } elseif ($Value -is [System.Collections.IDictionary]) {
        $map = $Value
        $isOrdered = $Value -is [System.Collections.Specialized.OrderedDictionary] -or
        $Value -is [System.Management.Automation.OrderedHashtable]
    }

    if ($null -ne $map) {
        $placed = [System.Collections.Generic.List[object]]::new()
        $entries = [System.Collections.Generic.HashSet[string]]::new()

        foreach ($key in @($map.Keys)) {
            if ($key -isnot [string]) {
                $message = "Content at '$Location' has the key '$key', a $($key.GetType().FullName), not a string"
                & $script:DeclarationTextRefuse -Message $message
            }

            $id = $script:DeclarationTextOpaque
            $rank = 0

            if ($Parent -cne $script:DeclarationTextOpaque) {
                $id = $Parent + (& $script:CatalogEntryMember -Name $key)
            }

            if ($id -cne $script:DeclarationTextOpaque -and -not $RankTable.Rank.TryGetValue($id, [ref]$rank)) {
                $id = "$Parent.*"

                if (-not $RankTable.Rank.TryGetValue($id, [ref]$rank)) {
                    $where = "$Location.$key".TrimStart('.')
                    $message = "Content at '$where' is a key the settings catalog does not name; validate"
                    $message += ' the draft first'
                    & $script:DeclarationTextRefuse -Message $message
                }
            }

            # A kind's property goes at its place in the kind's row; one the row lacks, after them all.
            if ($null -ne $KindRank) {
                $place = 0

                if ($KindRank.TryGetValue($key, [ref]$place)) {
                    $rank = $place
                } else {
                    $rank += $KindRank.Count
                }
            }

            $null = $entries.Add($id)
            $placed.Add([pscustomobject]@{ Key = $key; Id = $id; Rank = $rank; At = $placed.Count })
        }

        if (-not $isOrdered -and $map.Count -gt 1 -and $entries.Count -eq 1) {
            $map
        } else {
            $sorted = [System.Collections.Generic.List[object]]::new($placed)
            $sorted.Sort([System.Comparison[object]] {
                    param ($first, $second)

                    $byRank = $first.Rank.CompareTo($second.Rank)

                    if ($byRank -eq 0) {
                        $byRank = $first.At.CompareTo($second.At)
                    }

                    $byRank
                })
            $arranged = [ordered]@{}
            # A preference item names its kind; its properties then follow the kind's order.
            $itemRank = $null

            if ($Parent -match $script:DeclarationTextItemPattern -and
                $map['kind'] -is [string]) {
                $itemRank = & $script:DeclarationTextKindRank -TypeKey $Matches[2] -ItemKind $map['kind']
            }

            foreach ($one in $sorted) {
                $where = "$Location.$($one.Key)".TrimStart('.')

                if ($arranged.Contains($one.Key)) {
                    $message = "Content at '$where' repeats a key of its map in another case; YAML would keep one"
                    & $script:DeclarationTextRefuse -Message $message
                }

                $childParent = $script:DeclarationTextOpaque

                if ($RankTable.Parent.Contains($one.Id)) {
                    $childParent = $one.Id
                }

                $childArgs = @{ Value = $map[$one.Key]; Parent = $childParent; Location = $where }

                if ($one.Key -ceq 'properties') {
                    $childArgs['KindRank'] = $itemRank
                }

                $arranged.Add($one.Key, (& $script:DeclarationTextArrange @childArgs -RankTable $RankTable))
            }

            $arranged
        }
    } elseif ($Value -is [System.Collections.IList]) {
        $items = [System.Collections.Generic.List[object]]::new()

        for ($index = 0; $index -lt $Value.Count; $index++) {
            $itemParent = $script:DeclarationTextOpaque

            if ($Parent -cne $script:DeclarationTextOpaque -and $RankTable.Parent.Contains("$Parent[*]")) {
                $itemParent = "$Parent[*]"
            }

            $itemArgs = @{ Value = $Value[$index]; Parent = $itemParent; Location = "$Location[$index]" }
            $items.Add((& $script:DeclarationTextArrange @itemArgs -RankTable $RankTable))
        }

        , $items.ToArray()
    } else {
        $Value
    }
}

# One text's parse as the declaration reader makes it, refusing (Category Schema) a text that does not
# read faithfully as YAML, or whose top is not a map.
$script:DeclarationTextParse = {
    [CmdletBinding()]
    param ([string]$Text)

    & $script:DeclarationYamlCheck
    $parseArgs = @{ File = 0; Path = '(text)'; Reader = $script:DeclarationReader; Text = $Text; Collect = $true }
    $one = & $script:DeclarationParse @parseArgs

    if ($one.Errors.Count -gt 0) {
        $refusal = & $script:DeclarationRefusal -Header 'The text is not a declaration' -Record $one.Errors
        & $script:DeclarationTextRefuse -Message $refusal -Category 'Schema' -Adr $script:DeclarationAdr
    }

    if ($one.Read.Content -isnot [System.Collections.IDictionary]) {
        & $script:DeclarationTextRefuse -Message 'The text is not a map' -Category 'Schema'
    }

    $one.Read.Content
}


function ConvertTo-DeclarationText {
    <#
        .SYNOPSIS
            Writes a draft declaration's content as the declaration text import writes.

        .DESCRIPTION
            Returns the text of a GPO definition, WMI filter definition or link order file, as one
            string with LF line ends and a final LF: the bytes import writes for the same content
. For a frontend, which must never serialise YAML itself.

            Every map's keys are put in the settings catalog's order for the content's kind, which
            is import's order; the keys of a map whose keys the admin chooses (a
            registry value, a service) keep the draft's order, and so do lists and the maps under
            an entry the catalog describes no further. A preference item's properties go in its
            kind's order, as import writes them. Content may be
            ordered maps or ConvertFrom-Json's objects, which keep their order; a plain hashtable is
            accepted wherever the catalog sets the order.

            The text is read back through the declaration reader and compared with the content.

            Refused with a GpoHammerException, Category Codec: content with no kind, or a kind
            other than gpo, wmi-filter and link-order (the bindings file is the tool's own); a key
            the catalog does not name (validate the draft first); two keys of a map differing only
            in case; anything the codec refuses (a null, a number that is not an integer, an
            unordered map whose order the catalog does not set); and text that reads back
            differently.

        .PARAMETER Content
            The draft's content: an ordered map, or the object ConvertFrom-Json returns.

        .EXAMPLE
            $text = ConvertTo-DeclarationText -Content ($body | ConvertFrom-Json -Depth 64)

            Returns the text import would write to policy/gpos/<definition name>.yaml.
    #>

    # No SupportsShouldProcess: writing text changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The draft's content.
        [Parameter(Mandatory)]
        [object]$Content
    )

    process {
        $isMap = $Content -is [System.Collections.IDictionary] -or
        $Content -is [System.Management.Automation.PSCustomObject]

        if (-not $isMap) {
            $type = 'null'

            if ($null -ne $Content) {
                $type = $Content.GetType().FullName
            }

            & $script:DeclarationTextRefuse -Message "Content is $type; a declaration's content is a map"
        }

        $kind = $null

        if ($Content -is [System.Collections.IDictionary]) {
            $kind = $Content['kind']
        } elseif ($null -ne $Content.PSObject.Properties['kind']) {
            $kind = $Content.kind
        }

        if ($kind -isnot [string] -or $script:DeclarationTextKinds -cnotcontains $kind) {
            $kinds = $script:DeclarationTextKinds -join "', '"
            & $script:DeclarationTextRefuse -Message "Content's kind is '$kind'; it must be one of '$kinds'"
        }

        $rankTable = & $script:DeclarationTextRankOf -Kind $kind
        $arranged = & $script:DeclarationTextArrange -Value $Content -Parent '$' -Location '' -RankTable $rankTable
        $text = (Set-DeclarationText -Content $arranged).Text
        $read = & $script:DeclarationTextParse -Text $text
        $difference = & $script:DeclarationSame -Written $arranged -Read $read -Location ''

        if ($null -ne $difference) {
            $message = "The text reads back differently from the content written, at $difference"
            & $script:DeclarationTextRefuse -Message $message -Adr $script:DeclarationAdr
        }

        $text
    }
}


function ConvertFrom-DeclarationText {
    <#
        .SYNOPSIS
            Reads declaration text into its content.

        .DESCRIPTION
            Returns the content of a GPO definition, WMI filter definition or link order file's
            text as an ordered map, typed as the declaration reader types a file.
            For a frontend loading a file into its editor.

            Only what YAML would read wrongly is refused: the schema is not checked, so a file with a
            schema error still reads, to be fixed; validate reports those. Comments are not read.

            Refused with a GpoHammerException, Category Schema, listing each error at its line and
            column: text that is not valid YAML, is empty, holds more than one YAML document, has a
            duplicate key or two keys differing only in case, or whose top is not a map. Category
            Precondition when the loaded powershell-yaml is not exactly 0.4.12.

        .PARAMETER Text
            The declaration text.

        .EXAMPLE
            $content = ConvertFrom-DeclarationText -Text (Get-Content -LiteralPath $file -Raw)

            Returns the file's content, its keys in the file's order.
    #>

    # No SupportsShouldProcess: reading text changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param (
        # The declaration text.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text
    )

    process {
        & $script:DeclarationTextParse -Text $Text
    }
}
