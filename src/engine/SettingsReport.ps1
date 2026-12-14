# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The settings report - PRD-0027; decisions 358-366.
#
# Pure: a GPO definition's content and the settings catalog in, one row per value out, each in GPMC's
# report words with the JSON Pointer it was read at and the catalog entry it is. Every display rule is
# catalog data (the entries' report fields, the catalog's report defaults), so a frontend showing the
# same rows shows the same words. A field left out of a declared list item gets a row in its
# whenLeftOut words (decision 360); elsewhere only what is declared does.

$script:SettingsReportAdr = 'docs/adr/0021-settings-catalog.md'

# A whenLeftOut that says the field must be given, or given instead of another, has no default to show.
$script:SettingsReportNoDefault = '^(Required|Must be stated)'

# The entry ID a member's last step leaves off: a name, a wildcard or a quoted name. No entry ends in a
# list's items ([*]); a list item's fields are its children.
$script:SettingsReportLastStep = '(\.[^.\[\]]+|\[''(?:[^''\\]|\\.)*''\])$'

# A template's placeholder: {field}, a dotted name nesting, or {field:leaf}, {field:category} or
# {field:policy}.
$script:SettingsReportPlaceholder = '\{([A-Za-z0-9_.]+)(?::(leaf|category|policy))?\}'
# The separator between an admin template's categories in its display path, as declared.
$script:SettingsReportCategoryStep = ' > '

# How GPMC joins a list's items on one row: user rights, group members, a firewall rule's scopes
# (decision 366).
$script:SettingsReportJoin = ', '

$script:SettingsReportRefuse = {
    [CmdletBinding()]
    param ([string]$Message)

    throw [GpoHammerException]::new($Message, 'Schema', $script:SettingsReportAdr)
}

# The catalog's GPO entries by ID, each entry's children in catalog order, and each node's GPMC path.
$script:SettingsReportIndex = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Catalog)

    $entry = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $child = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $gpmc = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    # Each entry ID by itself in any case, as Windows reads a right's or a value's name; '' where two
    # entries differ only in case.
    $fold = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($node in $Catalog['nodes']) {
        $gpmc[[string]$node['id']] = [string]$node['gpmc']
    }

    foreach ($one in $Catalog['entries']) {
        if ($one['kind'] -cne 'gpo') {
            continue
        }

        $id = [string]$one['id']
        $entry[$id] = $one
        $fold[$id] = if ($fold.ContainsKey($id)) { '' } else { $id }
        $parent = $id -creplace $script:SettingsReportLastStep, ''

        if (-not $child.ContainsKey($parent)) {
            $child[$parent] = [System.Collections.Generic.List[string]]::new()
        }

        $child[$parent].Add($id)
    }

    # GPMC's names for an admin's keys (decision 365), by the wildcard entry ID: the field its words read,
    # and each key's name and words, a key matched in any case, as Windows reads a registry path.
    $keys = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)

    if ($Catalog.Contains('report') -and $Catalog['report'].Contains('keys')) {
        foreach ($wildcard in $Catalog['report']['keys'].Keys) {
            $known = $Catalog['report']['keys'][$wildcard]
            $names = [System.Collections.Generic.Dictionary[string, object]]::new(
                [StringComparer]::OrdinalIgnoreCase)

            foreach ($key in $known['names'].Keys) {
                $names[$key] = $known['names'][$key]
            }

            # No field reads a service's name: it heads the service (decision 368).
            $field = if ($known.Contains('field')) { [string]$known['field'] } else { '' }
            $keys[[string]$wildcard] = @{ Field = $field; Names = $names }
        }
    }

    @{ Entry = $entry; Child = $child; Gpmc = $gpmc; Default = $Catalog['report']; Keys = $keys; Fold = $fold }
}

# The field's value at a dotted name in an item, as text; empty when the item has none.
$script:SettingsReportField = {
    [CmdletBinding()]
    param ([object]$Item, [string]$Name)

    $value = $Item

    foreach ($part in $Name.Split('.')) {
        if ($value -is [System.Collections.IDictionary] -and $value.Contains($part)) {
            $value = $value[$part]
        } else {
            $value = ''
        }
    }

    [string]$value
}

# A heading or join template filled from an item: {field} the value, {field:leaf} what follows its last
# backslash; for an admin template's display path, {field:category} its categories joined with '/' as
# GPMC heads them (decision 365), and {field:policy} the policy's own name, its last step.
$script:SettingsReportTemplate = {
    [CmdletBinding()]
    param ([string]$Template, [object]$Item)

    $filled = [System.Text.StringBuilder]::new()
    $from = 0

    foreach ($found in [regex]::Matches($Template, $script:SettingsReportPlaceholder)) {
        $text = & $script:SettingsReportField -Item $Item -Name $found.Groups[1].Value

        if ($found.Groups[2].Success) {
            $steps = $text.Split($script:SettingsReportCategoryStep)
            $text = switch -CaseSensitive ($found.Groups[2].Value) {
                'leaf' { $text.Substring($text.LastIndexOf('\') + 1) }
                'category' { ($steps | Select-Object -SkipLast 1) -join '/' }
                'policy' { $steps[-1] }
            }
        }

        [void]$filled.Append($Template, $from, $found.Index - $from).Append($text)
        $from = $found.Index + $found.Length
    }

    $filled.Append($Template, $from, $Template.Length - $from).ToString()
}

# An item's heading lines (decision 362): the list's template, its variant by the fields named in by,
# or, where the catalog has none, the list's label; each name line with the item's order from 1.
$script:SettingsReportHeading = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [object]$Item, [int]$Order)

    $lines = $null
    # Where the name line shows the item's order: after it as GPMC's '(Order: n)', before it as 'n. ' (a
    # task's triggers and actions), or nowhere (order false).
    $ordered = 'after'

    if ($Entry.Contains('report') -and $Entry['report'].Contains('heading')) {
        $heading = $Entry['report']['heading']

        if ($heading.Contains('order')) {
            $prefixed = $heading['order'] -is [string] -and $heading['order'] -ceq 'prefix'
            $ordered = if ($prefixed) { 'before' } else { '' }
        }

        $lines = $heading

        if ($heading.Contains('by')) {
            $key = @($heading['by'].Split('/') | ForEach-Object -Process {
                    & $script:SettingsReportField -Item $Item -Name $_
                }) -join '/'
            $lines = if ($heading['variants'].Contains($key)) { $heading['variants'][$key] }
        }
    }

    # A template whose field the item leaves empty (a drive map's first available letter) has no
    # measured words, so the item is headed by the list's label.
    if ($null -ne $lines) {
        foreach ($line in @($lines['kind'], $lines['name'])) {
            foreach ($found in [regex]::Matches([string]$line, $script:SettingsReportPlaceholder)) {
                if ((& $script:SettingsReportField -Item $Item -Name $found.Groups[1].Value).Length -eq 0) {
                    $lines = $null
                }
            }
        }
    }

    if ($null -eq $lines) {
        $lines = @{ name = [string]$Entry['label'] }
        $ordered = 'after'
    }

    if ($lines.Contains('kind')) {
        $kind = & $script:SettingsReportTemplate -Template $lines['kind'] -Item $Item

        # A policy at the top of the tree has no category to head it.
        if ($kind.Length -gt 0) {
            $kind
        }
    }

    $name = & $script:SettingsReportTemplate -Template $lines['name'] -Item $Item

    if ($ordered -ceq 'after') {
        $name += " (Order: $Order)"
    } elseif ($ordered -ceq 'before') {
        $name = "$Order. $name"
    }

    $name
}

# An ISO 8601 duration of days, hours, minutes and seconds, as a task's settings and triggers state them.
$script:SettingsReportDuration = '^P(?=\d|T\d)(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$'

# A duration in GPMC's words (decision 364): 'Immediately' for none, else each part as '1 hour' or
# '3 days'. GPMC's own report fails on a duration of more than one part, or of hours past a day, which
# its dialog cannot write; those read part by part ('2 hours 30 minutes', '72 hours').
$script:SettingsReportDurationWords = {
    [CmdletBinding()]
    param ([string]$Duration)

    $found = [regex]::Match($Duration, $script:SettingsReportDuration)
    $parts = @(
        for ($at = 1; $at -le 4; $at++) {
            $count = if ($found.Groups[$at].Success) { [long]$found.Groups[$at].Value } else { 0 }

            if ($count -ne 0) {
                $unit = @('day', 'hour', 'minute', 'second')[$at - 1]
                if ($count -eq 1) { "1 $unit" } else { "$count ${unit}s" }
            }
        }
    )

    if ($parts.Count -eq 0) { 'Immediately' } else { $parts -join ' ' }
}

# A declared value in GPMC's report words (decision 361): true and false in the entry's pair or the
# catalog's, a choice by its label, a flag as true or false, a number with its unit phrase, or bare
# where its unit names what it is rather than counts it.
$script:SettingsReportDisplay = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Entry,
        [object]$Value,
        [System.Collections.IDictionary]$Default,
        [System.Collections.IDictionary]$Item
    )

    $report = if ($Entry.Contains('report')) { $Entry['report'] } else { @{} }
    # A choice's word by another field of its item (decision 368: an allow-if-secure rule that overrides
    # block rules reads Bypass).
    $variant = $null

    if ($report.Contains('valuesBy') -and $null -ne $Item) {
        $by = & $script:SettingsReportField -Item $Item -Name $report['valuesBy']['by']

        if ($report['valuesBy']['variants'].Contains($by) -and
            $report['valuesBy']['variants'][$by].Contains([string]$Value)) {
            $variant = $report['valuesBy']['variants'][$by][[string]$Value]
        }
    }

    $words = @{
        $true  = if ($report.Contains('true')) { $report['true'] } else { $Default['true'] }
        $false = if ($report.Contains('false')) { $report['false'] } else { $Default['false'] }
    }
    $unit = if ($Entry.Contains('unit')) { [string]$Entry['unit'] } else { '' }
    $labelled = @(if ($Entry.Contains('values')) {
            $Entry['values'] | Where-Object -FilterScript { $_['value'] -ceq $Value -and $_.Contains('label') }
        })
    # A word measured for a choice or a number (an event log's retention method), keyed by its text.
    $measured = $report.Contains('values') -and $null -ne $Value -and $report['values'].Contains([string]$Value)
    $duration = $report.Contains('format') -and $report['format'] -ceq 'duration' -and $Value -is [string] -and
    $Value -cmatch $script:SettingsReportDuration

    if ($null -ne $variant) {
        $variant
    } elseif ($measured) {
        $report['values'][[string]$Value]
    } elseif ($duration) {
        & $script:SettingsReportDurationWords -Duration $Value
    } elseif ($Value -is [bool]) {
        $words[$Value]
    } elseif ($Value -is [string] -or $null -eq $Value) {
        if ($labelled.Count -gt 0) { $labelled[0]['label'] } else { [string]$Value }
    } elseif ($labelled.Count -gt 0) {
        $labelled[0]['label']
    } elseif ($unit -ceq 'flag') {
        $words[$Value -ne 0]
    } elseif ($report.Contains('unit') -and ([string]$report['unit']).Length -eq 0) {
        # GPMC shows the number bare (a task's restart count).
        [string]$Value
    } elseif ($report.Contains('unit')) {
        "$Value $($report['unit'])"
    } elseif ($unit.Length -gt 0 -and $Default['bareUnits'] -cnotcontains $unit) {
        "$Value $unit"
    } else {
        [string]$Value
    }
}

# A value under an admin's key that GPMC names (decision 365), in GPMC's words for it: a number's word
# (Enabled, a choice's label), a number with its unit, text in quotes, lines joined with ', '; a bitmask
# reads Enabled whatever its bits, each shown on a row of its own (decision 366).
$script:SettingsReportKeyDisplay = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Option, [object]$Value)

    if ($Option.Contains('bits')) {
        'Enabled'
    } elseif ($Value -is [System.Collections.IList]) {
        @($Value) -join ', '
    } elseif ($Option.Contains('values') -and $Option['values'].Contains([string]$Value)) {
        $Option['values'][[string]$Value]
    } elseif ($Option.Contains('unit')) {
        "$Value $($Option['unit'])"
    } elseif ($Value -is [string]) {
        '"' + $Value + '"'
    } else {
        [string]$Value
    }
}

# An admin template policy's option labels (decision 366), from the ADMX catalog: by side and policy
# name, each option's presentation label by its element ID, both matched in any case as the central
# store matches them.
$script:SettingsReportOption = {
    [CmdletBinding()]
    param ([object[]]$AdmxCatalog)

    $options = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($policy in $AdmxCatalog) {
        $labels = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($element in @($policy['elements'])) {
            if ($null -ne $element) {
                $labels[[string]$element['element']] = [string]$element['label']
            }
        }

        $options["$($policy['side']) $($policy['policy'])"] = $labels
    }

    $options
}

# The names a permission table gives a trustee (decision 368): the built-in accounts the catalog names,
# then each {sid, name} the definition states anywhere; a domain alias (DA) resolves against the domain
# SID those pairs share, where they share exactly one. The report never asks AD.
$script:SettingsReportDomainSid = '^(S-1-5-21-\d+-\d+-\d+)-\d+$'

$script:SettingsReportTrustee = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [System.Collections.IDictionary]$Accounts)

    $names = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    $domains = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($sid in $Accounts.Keys) {
        $names[[string]$sid] = [string]$Accounts[$sid]
    }

    $pending = [System.Collections.Generic.Stack[object]]::new()
    $pending.Push($Content)

    while ($pending.Count -gt 0) {
        $held = $pending.Pop()

        if ($held -is [System.Collections.IDictionary]) {
            if ($held.Contains('sid') -and $held.Contains('name') -and $held['sid'] -is [string] -and
                $held['name'] -is [string]) {
                $names[$held['sid']] = $held['name']
                $domain = [regex]::Match($held['sid'], $script:SettingsReportDomainSid)

                if ($domain.Success) {
                    $null = $domains.Add($domain.Groups[1].Value)
                }
            }

            foreach ($one in $held.Values) {
                $pending.Push($one)
            }
        } elseif ($held -is [System.Collections.IList]) {
            foreach ($one in $held) {
                $pending.Push($one)
            }
        }
    }

    @{ Names = $names; Domain = if ($domains.Count -eq 1) { @($domains)[0] } else { '' } }
}

# A trustee's name: by its SID where it has a name, else as written.
$script:SettingsReportTrusteeName = {
    [CmdletBinding()]
    param ([hashtable]$State, [object]$Trustee)

    $sid = $Trustee.Sid

    if ($null -eq $sid -and $null -ne $Trustee.DomainRid -and $State.Trustee.Domain.Length -gt 0) {
        $sid = "$($State.Trustee.Domain)-$($Trustee.DomainRid)"
    }

    if ($null -ne $sid -and $State.Trustee.Names.ContainsKey($sid)) {
        $State.Trustee.Names[$sid]
    } else {
        [string]$Trustee.Trustee
    }
}

$script:SettingsReportHex = {
    [CmdletBinding()]
    param ([string]$Text)

    [long][Convert]::ToUInt32($Text.Substring(2), 16)
}

# An access mask in GPMC's words (decision 368), one line each: the permission groups it holds, a group
# taken when the mask holds all its bits and it shares none with a group already taken, then the single
# rights no group took, in the kind's order. Generic rights read as the kind's; the bits GPMC never shows
# are left out of each group's mask, and no right names them.
$script:SettingsReportRights = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Words, [System.Collections.IDictionary]$Kind, [long]$Mask)

    $keep = -bnot (& $script:SettingsReportHex -Text $Words['ignored'])
    $held = $Mask

    foreach ($letter in $Kind['generic'].Keys) {
        $bit = & $script:SettingsReportHex -Text ([string]$script:SecurityDescriptorData.rights.$letter)

        if (($held -band $bit) -ne 0) {
            $held = ($held -bxor $bit) -bor (& $script:SettingsReportHex -Text $Kind['generic'][$letter])
        }
    }

    $picked = [long]0
    $groups = @(
        foreach ($group in $Kind['groups']) {
            $bits = (& $script:SettingsReportHex -Text $group['mask']) -band $keep

            if (($held -band $bits) -eq $bits -and ($picked -band $bits) -eq 0) {
                $picked = $picked -bor $bits
                $group['word']
            }
        }
    )
    $rest = $held -band -bnot $picked
    # A bit no right names is left out, as GPMC leaves it (0x200000 in probe acl-n3).
    $rights = @(
        foreach ($right in $Kind['rights']) {
            $bits = & $script:SettingsReportHex -Text $right['mask']

            if (($rest -band $bits) -eq $bits) {
                $rest = $rest -band -bnot $bits
                $right['word']
            }
        }
    )

    if ($groups.Count -gt 0) {
        $groups -join $script:SettingsReportJoin
    }

    if ($rights.Count -gt 0) {
        $rights -join $script:SettingsReportJoin
    }
}

# A security template's SDDL as GPMC's permission tables (decision 368), rows at its pointer: the owner
# (files and keys), then each list's entries under Permissions and Auditing, labelled by type and trustee,
# a row per line of rights with where it applies, and, for files and keys, whether the list inherits.
$script:SettingsReportPermission = {
    [CmdletBinding()]
    param ([hashtable]$State, [string]$Id, [string]$Pointer, [string[]]$Heading, [string]$Text, [string]$Kind)

    $words = $State.Index.Default['permissions']
    $kindWords = $words['kinds'][$Kind]
    $descriptor = Get-SecurityDescriptor -Text $Text
    $rowArgs = @{
        State     = $State
        Id        = $Id
        Pointer   = $Pointer
        Heading   = $Heading
        Value     = $Text
        IsDefault = $false
    }

    if ($kindWords['owner']) {
        $rowArgs.Label = $words['labels']['owner']
        $rowArgs.Display = if ($null -ne $descriptor.Owner) {
            & $script:SettingsReportTrusteeName -State $State -Trustee $descriptor.Owner
        } else {
            ''
        }
        & $script:SettingsReportRow @rowArgs
    }

    $lists = @(@('Dacl', 'permissions', 'inheritPermissions'), @('Sacl', 'auditing', 'inheritAuditing'))

    foreach ($list in $lists) {
        $acl = $descriptor.($list[0])

        if ($null -eq $acl) {
            continue
        }

        $rowArgs.Heading = @($Heading) + $words['labels'][$list[1]]
        # GPMC shows an entry once when the list repeats it, a SID written in full and as an alias alike.
        $shown = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($entry in $acl.Entry) {
            $name = & $script:SettingsReportTrusteeName -State $State -Trustee $entry

            if (-not $shown.Add("$($entry.Type) $($entry.FlagValue) $($entry.Mask) $name")) {
                continue
            }

            $type = if ($entry.Type -ceq 'AU') {
                $audit = -join @('SA', 'FA' | Where-Object -FilterScript { $entry.Flag -ccontains $_ })
                if ($words['audit'].Contains($audit)) { $words['audit'][$audit] } else { $entry.Type }
            } elseif ($words['types'].Contains($entry.Type)) {
                $words['types'][$entry.Type]
            } else {
                $entry.Type
            }
            $applyTo = ''

            if ($kindWords.Contains('applyTo')) {
                $scope = -join @('OI', 'CI', 'IO' | Where-Object -FilterScript { $entry.Flag -ccontains $_ })
                # The words name no flag none: a JSON key may not be empty for ConvertFrom-Json.
                $scope = if ($scope.Length -gt 0) { $scope } else { 'none' }
                $applyTo = if ($kindWords['applyTo'].Contains($scope)) {
                    $kindWords['applyTo'][$scope]
                } else {
                    -join $entry.Flag
                }
            }

            $rowArgs.Label = "$type $name"

            foreach ($line in @(& $script:SettingsReportRights -Words $words -Kind $kindWords -Mask $entry.Mask)) {
                $rowArgs.Display = if ($applyTo.Length -gt 0) { "$line ($applyTo)" } else { $line }
                & $script:SettingsReportRow @rowArgs
            }
        }

        if ($kindWords['inheritance']) {
            $rowArgs.Label = $words['labels'][$list[2]]
            $rowArgs.Display = if ($acl.Flag -ccontains 'P') { $words['labels']['protected'] } else {
                $words['labels']['inherited']
            }
            & $script:SettingsReportRow @rowArgs
        }
    }
}

# A firewall rule's ICMP types as GPMC lists them (decision 368): the named types by number in ascending
# order, then the custom rows as declared, each 'type 8:code any'; nothing where the rule's protocol is
# neither ICMP.
$script:SettingsReportIcmp = {
    [CmdletBinding()]
    param ([hashtable]$State, [object[]]$Type, [object]$Item)

    $protocol = & $script:SettingsReportField -Item $Item -Name 'protocol'
    $family = if ($protocol -cin 'icmpv4', '1') { 'icmpv4' } elseif ($protocol -cin 'icmpv6', '58') { 'icmpv6' }

    if ($null -ne $family) {
        $named = [System.Collections.Generic.SortedSet[int]]::new()
        $custom = [System.Collections.Generic.List[string]]::new()

        foreach ($one in $Type) {
            $known = @($State.Index.Default['icmpTypes'] | Where-Object -FilterScript {
                    $one -is [string] -and $_['word'] -ceq $one -and $_.Contains($family)
                })

            if ($known.Count -gt 0) {
                $null = $named.Add([int]$known[0][$family])
            } elseif ($one -is [System.Collections.IDictionary]) {
                $custom.Add("type $($one['type']):code $($one['code'])")
            } else {
                $custom.Add([string]$one)
            }
        }

        @(@($named | ForEach-Object -Process { "type ${_}:code any" }) + $custom) -join $script:SettingsReportJoin
    }
}

# A firewall rule's addresses as GPMC's scope reads them (decision 368): the literal addresses, IPv4 as
# declared then IPv6, an IPv4 subnet's prefix as its mask; and the keywords of the first family of sets
# holding one, in the catalog's order, before the literals for the first family and after for a later.
$script:SettingsReportAddress = {
    [CmdletBinding()]
    param ([hashtable]$State, [object[]]$Address, [System.Collections.IDictionary]$Entry)

    $sets = @($State.Index.Default['addressSets'])
    $words = if ($Entry['report'].Contains('values')) { $Entry['report']['values'] } else { @{} }
    $setWords = @($sets | ForEach-Object -Process { $_['word'] })
    $families = @($sets | ForEach-Object -Process { $_['family'] } | Select-Object -Unique)
    $keywords = @()
    $first = $false

    foreach ($family in $families) {
        $held = @($sets | Where-Object -FilterScript {
                $_['family'] -ceq $family -and $Address -ccontains $_['word']
            })

        if ($held.Count -gt 0) {
            $keywords = @($held | ForEach-Object -Process {
                    if ($words.Contains($_['word'])) { $words[$_['word']] } else { $_['word'] }
                })
            $first = $family -ceq $families[0]
            break
        }
    }

    $literals = @($Address | Where-Object -FilterScript { $setWords -cnotcontains $_ })
    $shown = @(
        foreach ($one in @($literals | Where-Object -FilterScript { -not ([string]$_).Contains(':') })) {
            $subnet = [regex]::Match([string]$one, '^(\d+\.\d+\.\d+\.\d+)/(\d+)$')

            if ($subnet.Success) {
                $length = [int]$subnet.Groups[2].Value
                $mask = @(
                    foreach ($at in 0..3) {
                        $bits = [Math]::Min(8, [Math]::Max(0, $length - 8 * $at))
                        256 - [Math]::Pow(2, 8 - $bits)
                    }
                ) -join '.'
                "$($subnet.Groups[1].Value)/$mask"
            } else {
                [string]$one
            }
        }

        $literals | Where-Object -FilterScript { ([string]$_).Contains(':') }
    )
    $joined = if ($first) { @($keywords) + $shown } else { @($shown) + $keywords }

    $joined -join $script:SettingsReportJoin
}

# A certificate's details as GPMC shows them (decision 368), rows at its file's pointer: issued to and by
# (the simple names), its expiry (UTC, where GPMC shows local time), and its intended purposes by name, an
# unnamed OID as itself, or <All> without the extension. Nothing where the file was not read.
$script:SettingsReportCertificate = {
    [CmdletBinding()]
    param ([hashtable]$State, [string]$Id, [string]$Pointer, [string[]]$Heading, [string]$File)

    if ($State.Certificate.Contains($File)) {
        $words = $State.Index.Default['certificate']
        $refusal = "certificates/$File is not one DER or PEM certificate"
        $x509Args = @{ Category = 'Schema'; Code = 'cert.guard-x509'; Refusal = $refusal }
        $x509Args.Der = $State.Certificate[$File]
        $x509 = & $script:CertificateX509 @x509Args
        $usage = @($x509.Extensions | Where-Object -FilterScript {
                $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]
            })
        $purposes = @(
            foreach ($oid in @(if ($usage.Count -gt 0) { $usage[0].EnhancedKeyUsages })) {
                if ($words['names'].Contains($oid.Value)) { $words['names'][$oid.Value] } else { $oid.Value }
            }
        )
        $expires = $x509.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss',
            [System.Globalization.CultureInfo]::InvariantCulture) + ' UTC'
        $simple = [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName
        $details = [ordered]@{
            issuedTo = $x509.GetNameInfo($simple, $false)
            issuedBy = $x509.GetNameInfo($simple, $true)
            expires  = $expires
            purposes = if ($purposes.Count -gt 0) {
                $purposes -join $script:SettingsReportJoin
            } else {
                $words['all']
            }
        }

        foreach ($detail in $details.Keys) {
            $rowArgs = @{
                State     = $State
                Id        = $Id
                Pointer   = $Pointer
                Heading   = $Heading
                Value     = $details[$detail]
                Display   = $details[$detail]
                IsDefault = $false
                Label     = $words[$detail]
            }
            & $script:SettingsReportRow @rowArgs
        }
    }
}

# An object the schema leaves opaque (the IPsec defaults), row by row in the entry's words (decision 368):
# each key labelled by its fields (the enclosing key and the key, else the key; a {field} in a label reads
# that field of the same object in its words), in their order and then as declared; headings by key; a
# list's words a row each, labelled by the list's key, and an item of one key its word, then that key's
# fields. Values read in the entry's words, true and false in its pair.
$script:SettingsReportOpaque = {
    [CmdletBinding()]
    param (
        [hashtable]$State,
        [string]$Id,
        [object]$Value,
        [string]$Pointer,
        [string[]]$Heading,
        [string]$Key,
        [string]$Within,
        [object]$Parent
    )

    $report = $State.Index.Entry[$Id]['report']
    $order = @($report['fields'].Keys)
    $values = if ($report.Contains('values')) { $report['values'] } else { @{} }
    $rowArgs = @{ State = $State; Id = $Id; Pointer = $Pointer; Heading = $Heading; IsDefault = $false }
    $label = $Key

    foreach ($name in "$Within.$Key", $Key) {
        if ($report['fields'].Contains($name)) {
            $label = [string]$report['fields'][$name]
            break
        }
    }

    foreach ($found in [regex]::Matches($label, $script:SettingsReportPlaceholder)) {
        $text = & $script:SettingsReportField -Item $Parent -Name $found.Groups[1].Value
        $label = $label.Replace($found.Value, $(if ($values.Contains($text)) { $values[$text] } else { $text }))
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $rank = @{}

        foreach ($name in $Value.Keys) {
            $at = $order.IndexOf("$Key.$name")
            $rank[$name] = if ($at -ge 0) {
                $at
            } elseif ($order.IndexOf($name) -ge 0) {
                $order.IndexOf($name)
            } else {
                $order.Count
            }
        }

        foreach ($place in 0..$order.Count) {
            foreach ($name in @($Value.Keys | Where-Object -FilterScript { $rank[$_] -eq $place })) {
                $under = $Heading

                if ($report.Contains('headings') -and $report['headings'].Contains($name)) {
                    $under = @($Heading) + $report['headings'][$name]
                }

                $opaqueArgs = @{
                    State   = $State
                    Id      = $Id
                    Value   = $Value[$name]
                    Pointer = "$Pointer/$(& $script:CatalogEntryToken -Name ([string]$name))"
                    Heading = $under
                    Key     = $name
                    Within  = $Key
                    Parent  = $Value
                }
                & $script:SettingsReportOpaque @opaqueArgs
            }
        }
    } elseif ($Value -is [System.Collections.IList]) {
        for ($index = 0; $index -lt $Value.Count; $index++) {
            $item = $Value[$index]
            $opaqueArgs = @{
                State   = $State
                Id      = $Id
                Value   = $item
                Pointer = "$Pointer/$index"
                Heading = $Heading
                Key     = $Key
                Within  = $Within
                Parent  = $Parent
            }
            $single = $item -is [System.Collections.IDictionary] -and $item.Count -eq 1 -and
            @($item.Values)[0] -is [System.Collections.IDictionary]

            if ($single) {
                # An item of one key: its word on the list's row, then its fields.
                $word = [string]@($item.Keys)[0]
                $rowArgs.Pointer = "$Pointer/$index"
                $rowArgs.Value = $word
                $rowArgs.Display = if ($values.Contains($word)) { $values[$word] } else { $word }
                $rowArgs.Label = $label
                & $script:SettingsReportRow @rowArgs
                $opaqueArgs.Value = $item[$word]
                $opaqueArgs.Pointer = "$Pointer/$index/$(& $script:CatalogEntryToken -Name $word)"
                $opaqueArgs.Key = $word
                $opaqueArgs.Within = $Key
                $opaqueArgs.Parent = $item[$word]
            } elseif ($item -is [System.Collections.IDictionary]) {
                $opaqueArgs.Parent = $item
            }

            & $script:SettingsReportOpaque @opaqueArgs
        }
    } else {
        $words = @{
            $true  = if ($report.Contains('true')) { $report['true'] } else { $State.Index.Default['true'] }
            $false = if ($report.Contains('false')) { $report['false'] } else { $State.Index.Default['false'] }
        }
        $rowArgs.Value = $Value
        $rowArgs.Label = $label
        $rowArgs.Display = if ($Value -is [bool]) {
            $words[$Value]
        } elseif ($null -ne $Value -and $values.Contains([string]$Value)) {
            $values[[string]$Value]
        } else {
            [string]$Value
        }
        & $script:SettingsReportRow @rowArgs
    }
}

# The list whose items are admin template policies, its side captured, and the field holding their options.
$script:SettingsReportPolicyList = '^\$\.(computer|user)\.policies$'
$script:SettingsReportOptionField = 'elements'

$script:SettingsReportRow = {
    [CmdletBinding()]
    param (
        [hashtable]$State,
        [string]$Id,
        [string]$Pointer,
        [string[]]$Heading,
        [object]$Value,
        [string]$Display,
        [bool]$IsDefault,
        [string]$Label
    )

    $entry = $State.Index.Entry[$Id]
    $node = [string]$entry['node']
    $named = if ($entry.Contains('report') -and $entry['report'].Contains('label')) {
        [string]$entry['report']['label']
    } else {
        [string]$entry['label']
    }

    [pscustomobject]@{
        PSTypeName      = 'GpoHammer.SettingsReportRow'
        Definition      = $State.Definition
        Node            = $node
        Gpmc            = if ($State.Index.Gpmc.ContainsKey($node)) { $State.Index.Gpmc[$node] } else { '' }
        Heading         = [string[]]@($Heading)
        Label           = if ($Label.Length -gt 0) { $Label } else { $named }
        Value           = $Value
        Display         = $Display
        IsDefault       = $IsDefault
        Pointer         = $Pointer
        EntryId         = $Id
        Source          = $State.Source
        CatalogVersion  = $State.Version
        AdmxCatalogHash = $State.AdmxHash
    }
}

# The rows of a field left out of a list item: its own whenLeftOut words, or an object's fields'.
$script:SettingsReportLeftOut = {
    [CmdletBinding()]
    param ([hashtable]$State, [string]$Id, [string]$Pointer, [string[]]$Heading)

    $entry = $State.Index.Entry[$Id]
    $type = ([string]$entry['type']).Split('|')

    if ($type -ccontains 'object') {
        foreach ($childId in @(if ($State.Index.Child.ContainsKey($Id)) { $State.Index.Child[$Id] })) {
            if (-not $childId.EndsWith('.*')) {
                $token = & $script:SettingsReportChildToken -Parent $Id -Child $childId
                $leftArgs = @{ State = $State; Id = $childId; Pointer = "$Pointer/$token"; Heading = $Heading }
                & $script:SettingsReportLeftOut @leftArgs
            }
        }
    } elseif ($type -cnotcontains 'map' -and $entry.Contains('whenLeftOut') -and
        $entry['whenLeftOut'].Contains('means') -and
        $entry['whenLeftOut']['means'] -cnotmatch $script:SettingsReportNoDefault) {
        # GPMC's own word for the left-out field where it was measured, else the catalog's words.
        $display = if ($entry.Contains('report') -and $entry['report'].Contains('leftOut')) {
            $entry['report']['leftOut']
        } else {
            $entry['whenLeftOut']['means']
        }
        $rowArgs = @{
            State     = $State
            Id        = $Id
            Pointer   = $Pointer
            Heading   = $Heading
            Value     = $null
            Display   = $display
            IsDefault = $true
        }
        & $script:SettingsReportRow @rowArgs
    }
}

# The JSON Pointer token of a child's key, from its entry ID: a plain name, or a quoted one unescaped.
$script:SettingsReportChildToken = {
    [CmdletBinding()]
    param ([string]$Parent, [string]$Child)

    $step = $Child.Substring($Parent.Length)
    $name = if ($step.StartsWith('.')) {
        $step.Substring(1)
    } else {
        [regex]::Unescape($step.Substring(2, $step.Length - 4))
    }

    & $script:CatalogEntryToken -Name $name
}

# Walks one declared value at its entry ID, emitting its rows.
$script:SettingsReportWalk = {
    [CmdletBinding()]
    param (
        [hashtable]$State,
        [object]$Value,
        [string]$Id,
        [string]$Pointer,
        [string[]]$Heading,
        [bool]$InItem,
        [string]$Label,
        # GPMC's words for the admin's key this value sits under: the field they read and the key's.
        [System.Collections.IDictionary]$Words,
        # An admin template policy's option labels by element ID, for its options map and the walk to it.
        [System.Collections.Generic.Dictionary[string, string]]$Labels,
        # The list item the value sits in, whose other fields some words read (decision 368).
        [System.Collections.IDictionary]$Holder
    )

    $entry = $State.Index.Entry[$Id]
    $children = @(if ($State.Index.Child.ContainsKey($Id)) { $State.Index.Child[$Id] })
    $report = if ($null -ne $entry -and $entry.Contains('report')) { $entry['report'] } else { @{} }
    $format = if ($report.Contains('format')) { [string]$report['format'] } else { '' }

    if ($Value -is [System.Collections.IDictionary] -and $children.Count -eq 0 -and $report.Contains('fields')) {
        # An opaque object the catalog has words for (the IPsec defaults): a row per value, under its label.
        $title = if ($report.Contains('label')) { [string]$report['label'] } else { [string]$entry['label'] }
        $opaqueArgs = @{
            State   = $State
            Id      = $Id
            Value   = $Value
            Pointer = $Pointer
            Heading = @($Heading) + $title
            Key     = ''
            Within  = ''
            Parent  = $Value
        }
        & $script:SettingsReportOpaque @opaqueArgs
    } elseif ($Value -is [System.Collections.IDictionary] -and $children.Count -eq 0) {
        # An object the schema leaves opaque (the IPsec defaults): one row, its content as JSON.
        $rowArgs = @{
            State     = $State
            Id        = $Id
            Pointer   = $Pointer
            Heading   = $Heading
            Value     = $Value
            Display   = ConvertTo-Json -InputObject $Value -Compress -Depth 32
            IsDefault = $false
            Label     = $Label
        }
        & $script:SettingsReportRow @rowArgs
    } elseif ($Value -is [System.Collections.IDictionary]) {
        # Each declared key's entry: its own, else the map's wildcard.
        $declared = [ordered]@{}

        foreach ($key in $Value.Keys) {
            $own = $Id + (& $script:CatalogEntryMember -Name ([string]$key))

            if ($State.Index.Entry.ContainsKey($own)) {
                $declared[$own] = $key
            } elseif ($State.Index.Fold.ContainsKey($own) -and $State.Index.Fold[$own].Length -gt 0) {
                $declared[$State.Index.Fold[$own]] = $key
            } elseif ($State.Index.Entry.ContainsKey("$Id.*")) {
                $declared["$Id.* $key"] = $key
            } else {
                $token = & $script:CatalogEntryToken -Name ([string]$key)
                & $script:SettingsReportRefuse -Message "the settings catalog has no entry for $Pointer/$token"
            }
        }

        # The entry's fields in catalog order, then the admin's keys in declared order.
        foreach ($childId in $children) {
            if ($childId.EndsWith('.*')) {
                continue
            }

            # The token as declared, which may differ in case from the entry's.
            $token = if ($declared.Contains($childId)) {
                & $script:CatalogEntryToken -Name ([string]$declared[$childId])
            } else {
                & $script:SettingsReportChildToken -Parent $Id -Child $childId
            }

            if ($declared.Contains($childId)) {
                $walkArgs = @{
                    State   = $State
                    Value   = $Value[$declared[$childId]]
                    Id      = $childId
                    Pointer = "$Pointer/$token"
                    Heading = $Heading
                    InItem  = $InItem
                    Holder  = $Holder
                }

                if ($null -ne $Words -and $token -ceq $Words.Field) {
                    $walkArgs.Words = $Words
                }

                if ($null -ne $Labels -and $token -ceq $script:SettingsReportOptionField) {
                    $walkArgs.Labels = $Labels
                }

                & $script:SettingsReportWalk @walkArgs
            } elseif ($InItem) {
                $leftArgs = @{ State = $State; Id = $childId; Pointer = "$Pointer/$token"; Heading = $Heading }
                & $script:SettingsReportLeftOut @leftArgs
            }
        }

        foreach ($held in $declared.Keys) {
            if ($held.StartsWith("$Id.* ")) {
                $key = [string]$declared[$held]
                $token = & $script:CatalogEntryToken -Name $key
                $item = $Value[$declared[$held]]
                $walkArgs = @{
                    State   = $State
                    Value   = $item
                    Id      = "$Id.*"
                    Pointer = "$Pointer/$token"
                    Heading = $Heading
                    InItem  = $InItem
                    Holder  = $Holder
                }

                # GPMC's name for the key where the catalog has one, else the key itself.
                $named = $key
                $known = if ($State.Index.Keys.ContainsKey("$Id.*")) { $State.Index.Keys["$Id.*"] }

                if ($null -ne $known -and $known.Names.ContainsKey($key)) {
                    $named = [string]$known.Names[$key]['name']
                    $walkArgs.Words = @{ Field = $known.Field; Option = $known.Names[$key] }
                } elseif ($null -ne $Labels -and $Labels.ContainsKey($key)) {
                    # An admin template option by its presentation label (decision 366).
                    $named = $Labels[$key]
                }

                # An object under an admin's key is headed by its name, through the key's heading template
                # where it has one ({key} the name: a service's startup mode, decision 368); anything else is
                # labelled by it.
                $wildcard = $State.Index.Entry["$Id.*"]

                if ($item -is [System.Collections.IDictionary] -and $wildcard.Contains('report') -and
                    $wildcard['report'].Contains('heading')) {
                    $fill = @{}

                    foreach ($field in $item.Keys) {
                        $fill[$field] = $item[$field]
                    }

                    $fill['key'] = $named
                    $headingArgs = @{ Template = $wildcard['report']['heading']['name']; Item = $fill }
                    $walkArgs.Heading = @($Heading) + (& $script:SettingsReportTemplate @headingArgs)
                } elseif ($item -is [System.Collections.IDictionary]) {
                    $walkArgs.Heading = @($Heading) + $named
                } else {
                    $walkArgs.Label = $named
                }

                & $script:SettingsReportWalk @walkArgs
            }
        }
    } elseif ($Value -is [System.Collections.IList]) {
        $itemFields = $State.Index.Child.ContainsKey("$Id[*]")
        $joined = $entry.Contains('report') -and $entry['report'].Contains('join')
        # A list whose items may be a word or an object of fields (a firewall rule's ICMP types).
        $objects = 0

        foreach ($item in $Value) {
            if ($item -is [System.Collections.IDictionary]) {
                $objects++
            }
        }

        # A rule's ICMP types read as GPMC lists them, on one row (decision 368).
        $icmp = if ($format -ceq 'icmp') {
            & $script:SettingsReportIcmp -State $State -Type @($Value) -Item $Holder
        }

        if ($joined -or -not $itemFields -or $objects -eq 0 -or $null -ne $icmp) {
            # One row: each item through the join template, or as text; GPMC's words for a value it names.
            $display = if ($null -ne $Words) {
                & $script:SettingsReportKeyDisplay -Option $Words.Option -Value $Value
            } elseif ($format -ceq 'addresses') {
                & $script:SettingsReportAddress -State $State -Address @($Value) -Entry $entry
            } elseif ($null -ne $icmp) {
                $icmp
            } else {
                @(
                    foreach ($item in $Value) {
                        if ($joined) {
                            & $script:SettingsReportTemplate -Template $entry['report']['join'] -Item $item
                        } elseif ($null -ne $entry -and $entry.Contains('report') -and
                            $entry['report'].Contains('values') -and $null -ne $item -and
                            $entry['report']['values'].Contains([string]$item)) {
                            $entry['report']['values'][[string]$item]
                        } else {
                            [string]$item
                        }
                    }
                ) -join $script:SettingsReportJoin
            }
            $rowArgs = @{
                State     = $State
                Id        = $Id
                Pointer   = $Pointer
                Heading   = $Heading
                Value     = $Value
                Display   = $display
                IsDefault = $false
                Label     = $Label
            }
            & $script:SettingsReportRow @rowArgs
        } else {
            for ($index = 0; $index -lt $Value.Count; $index++) {
                if ($Value[$index] -isnot [System.Collections.IDictionary]) {
                    # A word among items of fields: a row of its own, at the list's entry.
                    $rowArgs = @{
                        State     = $State
                        Id        = $Id
                        Pointer   = "$Pointer/$index"
                        Heading   = $Heading
                        Value     = $Value[$index]
                        Display   = [string]$Value[$index]
                        IsDefault = $false
                        Label     = $Label
                    }
                    & $script:SettingsReportRow @rowArgs
                    continue
                }

                $lines = @(& $script:SettingsReportHeading -Entry $entry -Item $Value[$index] -Order ($index + 1))
                $walkArgs = @{
                    State   = $State
                    Value   = $Value[$index]
                    Id      = "$Id[*]"
                    Pointer = "$Pointer/$index"
                    Heading = @($Heading) + $lines
                    InItem  = $true
                    Holder  = $Value[$index]
                }
                $policyList = [regex]::Match($Id, $script:SettingsReportPolicyList)

                if ($policyList.Success -and $Value[$index] -is [System.Collections.IDictionary]) {
                    $policyKey = "$($policyList.Groups[1].Value) $($Value[$index]['policy'])"

                    if ($State.Option.ContainsKey($policyKey)) {
                        $walkArgs.Labels = $State.Option[$policyKey]
                    }
                }

                & $script:SettingsReportWalk @walkArgs
            }
        }
    } elseif ($format -ceq 'permissions' -and $Value -is [string]) {
        # SDDL as GPMC's permission tables, in place of the text (decision 368).
        $permissionArgs = @{
            State   = $State
            Id      = $Id
            Pointer = $Pointer
            Heading = $Heading
            Text    = $Value
            Kind    = [string]$report['permissions']
        }
        & $script:SettingsReportPermission @permissionArgs
    } else {
        $rowArgs = @{
            State     = $State
            Id        = $Id
            Pointer   = $Pointer
            Heading   = $Heading
            Value     = $Value
            Display   = if ($null -ne $Words) {
                & $script:SettingsReportKeyDisplay -Option $Words.Option -Value $Value
            } else {
                $displayArgs = @{ Entry = $entry; Value = $Value; Default = $State.Index.Default; Item = $Holder }
                & $script:SettingsReportDisplay @displayArgs
            }
            IsDefault = $false
            Label     = $Label
        }
        & $script:SettingsReportRow @rowArgs

        # A certificate file's details, after its name (decision 368).
        if ($format -ceq 'certificate' -and $Value -is [string]) {
            $certificateArgs = @{ State = $State; Id = $Id; Pointer = $Pointer; Heading = $Heading; File = $Value }
            & $script:SettingsReportCertificate @certificateArgs
        }

        # A bitmask's bits GPMC names, each its own row at the same value, set or not (decision 366).
        if ($null -ne $Words -and $Words.Option.Contains('bits')) {
            foreach ($bit in $Words.Option['bits'].Keys) {
                $word = if (([long]$Value -band [long]$bit) -ne 0) { 'true' } else { 'false' }
                $rowArgs.Label = $Words.Option['bits'][$bit]
                $rowArgs.Display = $State.Index.Default[$word]
                & $script:SettingsReportRow @rowArgs
            }
        }
    }
}


function ConvertTo-SettingsReportRow {
    <#
        .SYNOPSIS
            Turns a GPO definition's content into settings report rows, in GPMC's words.

        .DESCRIPTION
            Walks the content in the catalog's order and emits one GpoHammer.SettingsReportRow per
            declared value (PRD-0027; decisions 358-368):

              - Definition: the definition name given.
              - Node and Gpmc: the catalog node the value sits under, and its GPMC path.
              - Heading: the headings above the value, outermost first: each list item's lines in
                GPMC's words (a kind line where GPMC has one, a name line with '(Order: n)', or
                'n. name' for a task's triggers and actions), and each admin-chosen key holding an
                object, by GPMC's name for it where the catalog has one (a Security Options value,
                a service with its startup mode), and an SDDL's Permissions and Auditing tables.
              - Label: the entry's label, or the admin-chosen key the value sits at; an admin
                template policy's option by its presentation label where the ADMX catalog has one.
              - Value: the value as declared; null for a left-out field.
              - Display: the value in GPMC's report words: true and false in the entry's or the
                catalog's pair, a choice by its label, a flag as true or false, a number with its
                unit phrase (bare where the unit names it or the phrase is ''), a duration as '1 hour'
                or 'Immediately', a list of text or a joined list as one row, its items joined with
                ', ' as GPMC joins them. A Security Options value's data reads in GPMC's words for
                that value: Enabled, a choice's label, a number with its unit, text in quotes,
                lines joined with ', '. A bitmask reads Enabled, then a row per bit GPMC names,
                Enabled or Disabled. A security template's SDDL reads as GPMC's permission rows,
                each trustee named by the shipped list of built-in accounts or a sid and name
                pair in the content; a certificate file is followed by its Issued To, Issued By,
                expiry (UTC) and purposes; the IPsec defaults read row by row; a firewall rule's
                ICMP types, scopes and Bypass read as GPMC's.
              - IsDefault: true for a field left out of a declared list item, whose Display is its
                whenLeftOut words; one that must be given (required, or instead of another) gets
                no row.
              - Pointer: the RFC 6901 JSON Pointer the value is at, or would be written at.
              - EntryId: the catalog entry ID (decision 325).

            Refuses a key the catalog has no entry for with a GpoHammerException, Category Schema.

        .PARAMETER Content
            The definition's content, as Get-Declaration reads it.

        .PARAMETER Definition
            The definition name, carried on each row.

        .PARAMETER Catalog
            The settings catalog, parsed with ConvertFrom-Json -AsHashtable.

        .PARAMETER AdmxCatalog
            The ADMX catalog's entries (Get-AdmxCatalog's Entry), whose presentation labels name a
            policy's options (decision 366). Without them an option keeps its element ID.

        .PARAMETER Certificate
            Each certificate file the content names, by file name, as its DER bytes. A file not
            given gets no detail rows (decision 368).

        .PARAMETER Source
            The definition file the content was read from, carried on each row with the catalog's
            catalogVersion (decision 378): Path, relative to the folder holding policy/, and Sha256,
            of its bytes in lower-case hex. Left out, each row's Source is null.

        .PARAMETER AdmxCatalogHash
            The hash in the ADMX catalog's header, carried on each row as AdmxCatalogHash (decision
            428), so a saved report shows which catalog labelled its options. Left out, it is null.

        .EXAMPLE
            $rowArgs = @{ Content = $declaration.Content; Definition = 'prd_user_drivemap'; Catalog = $catalog }
            $rows = ConvertTo-SettingsReportRow @rowArgs

            Gives the drive map's rows, headed 'Drive Map (Drive: H)' and 'H: (Order: 1)'.

        .LINK
            docs/prd/0027-settings-report.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.SettingsReportRow')]
    param (
        # The definition's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # The definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # The parsed settings catalog.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Catalog,

        # The ADMX catalog's entries, for its policies' option labels.
        [Parameter()]
        [AllowEmptyCollection()]
        [object[]]$AdmxCatalog = @(),

        # Each certificate file the definition names, by file name, as DER bytes.
        [Parameter()]
        [System.Collections.IDictionary]$Certificate = @{},

        # The definition file's place and hash.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.SettingsReportSource')]
        [object]$Source = $null,

        # The ADMX catalog header's hash; null when no catalog labelled the options.
        [Parameter()]
        [AllowNull()]
        [object]$AdmxCatalogHash = $null
    )

    process {
        $index = & $script:SettingsReportIndex -Catalog $Catalog
        $accounts = if ($index.Default.Contains('accounts')) { $index.Default['accounts'] } else { @{} }
        $state = @{
            Index       = $index
            Definition  = $Definition
            Option      = & $script:SettingsReportOption -AdmxCatalog $AdmxCatalog
            Trustee     = & $script:SettingsReportTrustee -Content $Content -Accounts $accounts
            Certificate = $Certificate
            Source      = $Source
            Version     = [string]$Catalog['catalogVersion']
            AdmxHash    = $AdmxCatalogHash
        }
        # The root is no entry; its keys are the catalog's top fields.
        $state.Index.Entry['$'] = @{ type = 'object'; label = '' }
        $walkArgs = @{
            State   = $state
            Value   = $Content
            Id      = '$'
            Pointer = ''
            Heading = [string[]]@()
            InItem  = $false
        }
        & $script:SettingsReportWalk @walkArgs
    }
}
