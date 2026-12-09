# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The modeling report's settings - PRD-0037; decisions 457 and 469 (items 5, 6, 8, 10).
#
# Pure: the GPOs that apply to one side, in precedence order, and each one's settings report rows in,
# the settings that apply out, each with the one GPO it comes from. What "the same setting" is depends
# on where the row sits (decision 469 item 10): an Administrative Templates policy is its policy name,
# a raw registry setting its key and value name, a setting in a map (a security template, an audit
# policy) its pointer; every other item is a list setting, all of which apply.

# The setting a row belongs to, one entry per group of a GPO's rows that is one setting: the kind, the
# key, and the rows in the order the report gave them. A row on the other side is left out.
$script:ModelingSettingGroup = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Row)

    $sidePrefix = '/' + $Side.ToLowerInvariant() + '/'
    $item = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $itemOrder = [System.Collections.Generic.List[string]]::new()

    # First pass: each row's item, a pointer's prefix up to and including its first numeric step; a pointer
    # with no numeric step is a map setting on its own.
    foreach ($one in $Row) {
        if (-not $one.Pointer.StartsWith($sidePrefix, [StringComparison]::Ordinal)) {
            continue
        }

        $step = @($one.Pointer.Split('/'))
        $numeric = -1

        for ($at = 2; $at -lt $step.Count; $at++) {
            if ($step[$at] -cmatch '^[0-9]+$') {
                $numeric = $at
                break
            }
        }

        $itemKey = if ($numeric -lt 0) {
            $one.Pointer
        } else {
            [string]::Join('/', $step[0..$numeric])
        }

        if (-not $item.ContainsKey($itemKey)) {
            $item[$itemKey] = @{
                Section = if ($numeric -eq 3) { $step[2] } else { '' }
                Map     = ($numeric -lt 0)
                Row     = [System.Collections.Generic.List[object]]::new()
            }
            $itemOrder.Add($itemKey)
        }

        $item[$itemKey].Row.Add($one)
    }

    # Second pass: the key each item is known by.
    $merged = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($itemKey in $itemOrder) {
        $held = $item[$itemKey]
        $kind = 'List'
        $key = $itemKey
        $named = @{}

        foreach ($one in $held.Row) {
            $named[$one.Pointer] = $one
        }

        if ($held.Map) {
            $kind = 'Map'
        } elseif ($held.Section -ceq 'policies' -and $named.ContainsKey($itemKey + '/policy')) {
            $kind = 'Policy'
            $key = 'policy:' + [string]$named[$itemKey + '/policy'].Value
        } elseif ($held.Section -ceq 'registry' -and $named.ContainsKey($itemKey + '/key')) {
            $kind = 'Registry'
            $valueName = if ($named.ContainsKey($itemKey + '/value')) {
                [string]$named[$itemKey + '/value'].Value
            } else {
                ''
            }
            $key = 'registry:' + [string]$named[$itemKey + '/key'].Value + '\' + $valueName
        }

        # The same GPO setting a policy, registry value or map entry at two positions: its rows join.
        if ($kind -cne 'List' -and $merged.ContainsKey($key)) {
            $merged[$key].Row.AddRange($held.Row)
            continue
        }

        $setting = [pscustomobject]@{
            Kind = $kind
            Key  = $key
            Row  = $held.Row
        }

        if ($kind -cne 'List') {
            $merged[$key] = $setting
        }

        $setting
    }
}

# One modeling setting as the report holds it.
$script:ModelingSettingNew = {
    [CmdletBinding()]
    param ([string]$Side, [string]$Kind, [string]$Key, [object]$Gpo, [System.Collections.Generic.List[object]]$Row,
        [object]$RunOrder)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ModelingSetting'
        Side       = $Side
        Kind       = $Kind
        Key        = $Key
        Gpo        = $Gpo.Name
        Condition  = $Gpo.Condition
        Row        = [object[]]$Row.ToArray()
        RunOrder   = $RunOrder
    }
}

# The settings that apply on one side. Applied is that side's applying GpoHammer.ModelingGpo items, the
# highest precedence first; Row is each one's settings report rows by definition name. A policy, a raw
# registry setting or a map setting comes from the highest GPO that sets it, all of that GPO's rows for
# it; a list's items all apply, RunOrder 1 for the lowest GPO's first item to the highest GPO's last.
# Gives the policy, registry and map settings by key, ordinal, then the list in run order.
$script:ModelingWinner = {
    [CmdletBinding()]
    param ([object[]]$Applied, [System.Collections.IDictionary]$Row)

    $groupOf = [System.Collections.Generic.List[object]]::new()

    foreach ($gpo in $Applied) {
        if ($null -eq $gpo.Name -or -not $Row.Contains($gpo.Name)) {
            continue
        }

        $groupArgs = @{ Side = $gpo.Side; Row = $Row[$gpo.Name] }
        $groupOf.Add(@{ Gpo = $gpo; Group = @(& $script:ModelingSettingGroup @groupArgs) })
    }

    $keyed = [System.Collections.Generic.List[object]]::new()
    $wonBy = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($one in $groupOf) {
        foreach ($group in $one.Group) {
            if ($group.Kind -cne 'List' -and $wonBy.Add($group.Key)) {
                $keyed.Add(@{ Kind = $group.Kind; Key = $group.Key; Gpo = $one.Gpo; Row = $group.Row })
            }
        }
    }
    $keyedList = [System.Collections.Generic.List[object]]::new($keyed)
    $byKey = [System.Comparison[object]] {
        param ($left, $right)

        [string]::CompareOrdinal($left.Key, $right.Key)
    }
    $keyedList.Sort($byKey)

    foreach ($setting in $keyedList) {
        $newArgs = @{
            Side     = $setting.Gpo.Side
            Kind     = $setting.Kind
            Key      = $setting.Key
            Gpo      = $setting.Gpo
            Row      = $setting.Row
            RunOrder = $null
        }
        & $script:ModelingSettingNew @newArgs
    }

    $order = 0

    for ($at = $groupOf.Count - 1; $at -ge 0; $at--) {
        foreach ($group in $groupOf[$at].Group) {
            if ($group.Kind -cne 'List') {
                continue
            }

            $order++
            $newArgs = @{
                Side     = $groupOf[$at].Gpo.Side
                Kind     = 'List'
                Key      = $group.Key
                Gpo      = $groupOf[$at].Gpo
                Row      = $group.Row
                RunOrder = $order
            }
            & $script:ModelingSettingNew @newArgs
        }
    }
}

# The loopback mode the Computer side sets: its winning GroupPolicy:UserPolicyMode setting, when it is
# Enabled, with its UserPolicyModeOp. Setting is the Computer side's modeling settings. Gives
# { Mode ('Merge' | 'Replace'), Gpo, Condition }, or nothing when loopback is off or not set.
$script:ModelingLoopback = {
    [CmdletBinding()]
    param ([object[]]$Setting)

    foreach ($one in $Setting) {
        if ($one.Side -cne 'Computer' -or $one.Key -cne 'policy:GroupPolicy:UserPolicyMode') {
            continue
        }

        $state = $null
        $mode = $null

        foreach ($loopbackRow in $one.Row) {
            if ($loopbackRow.Pointer -cmatch '/state$') {
                $state = [string]$loopbackRow.Value
            } elseif ($loopbackRow.Pointer -cmatch '/elements/UserPolicyModeOp$') {
                $mode = [string]$loopbackRow.Value
            }
        }

        if ($state -ceq 'Enabled' -and $mode -cin 'Merge', 'Replace') {
            [pscustomobject]@{
                Mode      = $mode
                Gpo       = $one.Gpo
                Condition = $one.Condition
            }
        }
    }
}
