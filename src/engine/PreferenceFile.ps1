# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The preference file apply writes - ADR-0011, project decision 127, PRD-0009 and PRD-0010.
#
# What every preference type shares over the codec (codecs/PreferenceFile.ps1): declared and held
# items are paired by meaning, in order, by their longest common subsequence (decision 127); a held
# item a declared one matches keeps its node, comments, uid and changed time, and every other
# declared item is new, stamped with a version-4 uid and the UTC time, as GPMC stamps an item it
# saves. Each type says what its items mean and how a new one is written (PreferenceDriveMap.ps1,
# PreferenceRegistryItem.ps1, PreferenceManagedFile.ps1, PreferenceManagedFolder.ps1,
# PreferenceShortcut.ps1, PreferenceScheduledTask.ps1, PreferenceLocalGroup.ps1, PreferenceLocalUser.ps1).

# Decision 127: for each wanted meaning, the index of the held one it is paired with, or -1; the
# pairs are a longest common subsequence of the two lists.
$script:PreferenceFileEnginePair = {
    [CmdletBinding()]
    param ([string[]]$Held, [string[]]$Wanted)

    $rows = $Wanted.Count + 1
    $columns = $Held.Count + 1
    $length = [int[, ]]::new($rows, $columns)

    for ($row = $Wanted.Count - 1; $row -ge 0; $row--) {
        for ($column = $Held.Count - 1; $column -ge 0; $column--) {
            $length[$row, $column] = if ($Wanted[$row] -ceq $Held[$column]) {
                $length[($row + 1), ($column + 1)] + 1
            } else {
                [System.Math]::Max($length[($row + 1), $column], $length[$row, ($column + 1)])
            }
        }
    }

    $pair = [int[]]::new($Wanted.Count)
    $row = 0
    $column = 0

    for ($index = 0; $index -lt $Wanted.Count; $index++) {
        $pair[$index] = -1
    }

    while ($row -lt $Wanted.Count -and $column -lt $Held.Count) {
        if ($Wanted[$row] -ceq $Held[$column]) {
            $pair[$row] = $column
            $row++
            $column++
        } elseif ($length[($row + 1), $column] -ge $length[$row, ($column + 1)]) {
            $row++
        } else {
            $column++
        }
    }

    Write-Output -InputObject $pair -NoEnumerate
}

# Decision 167: GPMC draws an item's icon from its image, which each type's read gives as Image, the
# one GPMC writes for it. The cleanup reason when the held node's image is another, and one for each
# dead SID a read stripped (DeadSid, a local group's members; ADR-0009 rule 7), or nothing.
$script:PreferenceFileEngineCleanup = {
    [CmdletBinding()]
    param ([object]$Held)

    $wanted = $null
    $written = $null
    $reasons = [System.Collections.Generic.List[string]]::new()
    $converted = $Held.PSObject.Properties['Converted']

    # A Windows XP scheduled task (decision 534): the reason it is rewritten as a Windows 7 task, and no
    # image reason beside it, since an XP immediate task has none.
    if ($null -ne $converted -and -not [string]::IsNullOrEmpty($converted.Value)) {
        $reasons.Add([string]$converted.Value)
    } elseif ($null -ne $Held.PSObject.Properties['Image'] -and $null -ne $Held.PSObject.Properties['Item'] -and
        $null -ne $Held.Item) {
        $wanted = $Held.Image

        foreach ($attribute in $Held.Item.Node.Attribute) {
            if ($attribute.Name -ceq 'image') {
                $written = $attribute.Value
            }
        }
    }

    if ($null -ne $wanted -and $written -cne $wanted) {
        $reasons.Add("Image '$written', where GPMC writes '$wanted'; apply rewrites it")
    }

    if ($null -ne $Held.PSObject.Properties['DeadSid']) {
        foreach ($sid in @($Held.DeadSid)) {
            $reasons.Add((& $script:SettingDeadSidReason -Sid $sid))
        }
    }

    # A held shape a client reads as GPMC's own, which apply rewrites (decisions 552, 553); Item is
    # already the rewritten form.
    $rewrite = $Held.PSObject.Properties['Rewrite']

    if ($null -ne $rewrite -and -not [string]::IsNullOrEmpty($rewrite.Value)) {
        $reasons.Add([string]$rewrite.Value)
    }

    if ($null -ne $Held.PSObject.Properties['Item'] -and $null -ne $Held.Item) {
        foreach ($ignored in @(& $script:PreferenceFileEngineFilterName -Node $Held.Item.Node)) {
            $reasons.Add("An IP address range target has $ignored, which GPMC does not write " +
                'and a client ignores; apply writes the target without it')
        }
    }

    if ($reasons.Count -gt 0) {
        $reasons -join '; '
    }
}

# The filterName and filterInfo attributes ("name 'value'") on a node's
# IP address range targets, at any depth, in document order. GPMC
# writes no filterName and a client ignores it (decision 554), so a held one is a cleanup.
$script:PreferenceFileEngineFilterName = {
    [CmdletBinding()]
    param ([object]$Node)

    foreach ($child in @($Node.Child)) {
        if ($child.Name -ceq 'FilterIpRange') {
            foreach ($attribute in @($child.Attribute)) {
                if ($attribute.Name -ceq 'filterName' -or $attribute.Name -ceq 'filterInfo') {
                    "$($attribute.Name) '$($attribute.Value)'"
                }
            }
        }

        & $script:PreferenceFileEngineFilterName -Node $child
    }
}

# A node without filterName on its IP address range targets, at any depth (decision 554).
$script:PreferenceFileEngineNoFilterName = {
    [CmdletBinding()]
    param ([object]$Node)

    $copy = $Node.PSObject.Copy()

    if ($Node.Name -ceq 'FilterIpRange') {
        $copy.Attribute = @($Node.Attribute | Where-Object -FilterScript {
                $_.Name -cne 'filterName' -and $_.Name -cne 'filterInfo'
            })
    }

    $copy.Child = @(foreach ($child in @($Node.Child)) {
            & $script:PreferenceFileEngineNoFilterName -Node $child
        })
    $copy
}

# A held item without the named Properties attributes, everything else kept: the form apply writes
# for a shape a client reads as GPMC's own (decisions 552, 553). The held item's Rewrite says why.
$script:PreferenceFileEngineDropped = {
    [CmdletBinding()]
    param ([object]$Item, [string[]]$Name)

    $node = $Item.Node.PSObject.Copy()
    $node.Child = @(foreach ($child in $Item.Node.Child) {
            if ($child.Name -ceq 'Properties') {
                $properties = $child.PSObject.Copy()
                $properties.Attribute = @($child.Attribute | Where-Object -FilterScript {
                        $_.Name -cnotin $Name
                    })
                $properties
            } else {
                $child
            }
        })
    $kept = $Item.PSObject.Copy()
    $kept.Node = $node
    $kept
}

# A held item a declared one pairs with, as apply writes it: as it is, or with the image GPMC writes
# (decision 167), its uid, changed time and every other attribute kept. A read that strips dead SIDs
# gives Item without them.
$script:PreferenceFileEngineKept = {
    [CmdletBinding()]
    param ([object]$Held)

    if ($null -eq (& $script:PreferenceFileEngineCleanup -Held $Held)) {
        $Held.Item
    } else {
        $node = & $script:PreferenceFileEngineNoFilterName -Node $Held.Item.Node
        $hasImage = $null -ne $Held.PSObject.Properties['Image']
        $node.Attribute = @(foreach ($attribute in $Held.Item.Node.Attribute) {
                if ($attribute.Name -ceq 'image' -and $hasImage) {
                    [pscustomobject]@{
                        PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = 'image'; Value = $Held.Image
                    }
                } else {
                    $attribute
                }
            })
        $kept = $Held.Item.PSObject.Copy()
        $kept.Node = $node
        $kept
    }
}

# Whether an item, held or declared, is disabled (decision 565 item 2): a client skips it. Not part
# of its meaning, so a disabled change alone pairs the two and keeps the held item's uid and changed.
$script:PreferenceFileEngineDisabled = {
    [CmdletBinding()]
    param ([object]$Of)

    $null -ne $Of -and $null -ne $Of.PSObject.Properties['Disabled'] -and [bool]$Of.Disabled
}

# A preference item as apply writes it disabled or not: GPMC writes disabled="1" as the item
# element's last attribute, after uid, and does not change changed (decision 565 item 2). An item
# already so is returned as it is.
$script:PreferenceFileEngineDisabledItem = {
    [CmdletBinding()]
    param ([object]$Item, [bool]$Disabled)

    $written = $false

    foreach ($attribute in @($Item.Node.Attribute)) {
        if ($attribute.Name -ceq 'disabled') {
            $written = $true
        }
    }

    if ($written -eq $Disabled) {
        $Item
    } else {
        $node = $Item.Node.PSObject.Copy()
        $node.Attribute = @(
            $Item.Node.Attribute | Where-Object -FilterScript { $_.Name -cne 'disabled' }

            if ($Disabled) {
                [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = 'disabled'; Value = '1' }
            }
        )
        $kept = $Item.PSObject.Copy()
        $kept.Node = $node
        $kept
    }
}

# A held item's declaration as import writes it: disabled: true, when the item is disabled, before
# its Common tab (description, then options), as the schema lists it; an enabled item has none
# (decision 565 item 2). An entry that already states disabled is returned as it is.
$script:PreferenceFileEngineDisabledEntry = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [object]$Item)

    if ($Entry.Contains('disabled') -or -not (& $script:PreferenceFileEngineDisabled -Of $Item)) {
        $Entry
    } else {
        $withDisabled = [ordered]@{}
        $placed = $false

        foreach ($key in @($Entry.Keys)) {
            if (-not $placed -and $key -cin 'description', 'options', 'preferenceTargets', 'targets') {
                $withDisabled['disabled'] = $true
                $placed = $true
            }

            $withDisabled[$key] = $Entry[$key]
        }

        if (-not $placed) {
            $withDisabled['disabled'] = $true
        }

        $withDisabled
    }
}

# The drift items for two lists of one type's items, paired by meaning: a Remove for each held item
# not paired, an Add for each declared one, in the order of the merged list. Between two pairs, the
# held items removed come before the declared items added; a pair whose held image GPMC would not
# write, or whose read stripped a dead SID, is a Change with that cleanup (decision 167, ADR-0009
# rule 7); a pair disabled on one side only is a Change with a note saying which (decision 565 item
# 2). No other item carries a note (decision 133) but an Add whose DesiredNote is given and not
# empty (decision 181).
$script:PreferenceFileEngineDrift = {
    [CmdletBinding()]
    param ([hashtable]$Where, [object[]]$Current, [object[]]$Desired, [string[]]$CurrentMeaning,
        [string[]]$DesiredMeaning, [string[]]$CurrentSubject, [string[]]$DesiredSubject,
        [string[]]$DesiredNote)

    $pair = & $script:PreferenceFileEnginePair -Held $CurrentMeaning -Wanted $DesiredMeaning
    $column = 0
    $pending = [System.Collections.Generic.List[int]]::new()
    # Read inside the scriptblocks below, where the analyzer cannot see a parameter used.
    $place = $Where
    $heldSubject = $CurrentSubject
    $wantedSubject = $DesiredSubject
    $wantedNote = $DesiredNote
    $remove = {
        param ([int]$Index)

        $subject = $heldSubject[$Index]
        New-DriftItem @place -Subject $subject -Action Remove -Current $Current[$Index] -Desired $null
    }
    $add = {
        foreach ($index in $pending) {
            $subject = $wantedSubject[$index]
            $addArgs = @{ Current = $null; Desired = $Desired[$index] }

            if ($null -ne $wantedNote -and $wantedNote[$index].Length -gt 0) {
                $addArgs['Note'] = $wantedNote[$index]
            }

            New-DriftItem @place -Subject $subject -Action Add @addArgs
        }

        $pending.Clear()
    }

    for ($row = 0; $row -lt $Desired.Count; $row++) {
        if ($pair[$row] -lt 0) {
            $pending.Add($row)
        } else {
            for (; $column -lt $pair[$row]; $column++) {
                & $remove -Index $column
            }

            & $add
            $held = $Current[$column]
            $reason = & $script:PreferenceFileEngineCleanup -Held $held
            $heldDisabled = & $script:PreferenceFileEngineDisabled -Of $held
            $changeArgs = @{ Current = $held; Desired = $Desired[$row] }

            if ($heldDisabled -ne (& $script:PreferenceFileEngineDisabled -Of $Desired[$row])) {
                $changeArgs['Note'] = if ($heldDisabled) {
                    'Disabled in the GPO and enabled in the definition; apply enables it'
                } else {
                    'Enabled in the GPO and disabled in the definition; apply disables it'
                }
            }

            if ($null -ne $reason) {
                $changeArgs['Cleanup'] = $reason
            }

            if ($changeArgs.Count -gt 2) {
                New-DriftItem @place -Subject $heldSubject[$column] -Action Change @changeArgs
            }

            $column++
        }
    }

    for (; $column -lt $Current.Count; $column++) {
        & $remove -Index $column
    }

    & $add
}

$script:PreferenceFileEngineOption = @('stopOnError', 'runAsUser', 'removeWhenNotApplied', 'applyOnce')

# A held item's Common tab, as every type's probes captured it: Description (decision 151), Stop on
# error, Run in logged-on user's context, Remove this item when it is no longer applied (with
# Replace alone), and its targets and apply once through the targeting layer. Refuse names the item;
# Type names the preference type, for a hidden target (decision 143). userContext and removePolicy
# written 0 read as off, for every type, as a client writes them (decisions 187, 565). disabled is
# absent, or 1 for an item a client skips (decision 565 item 2).
$script:PreferenceFileEngineHeldCommon = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Action, [string]$Where, [string]$Type, [scriptblock]$Refuse,
        [System.Collections.IDictionary]$NtAccountName)

    $value = {
        param ([string]$Name)

        $found = $null

        foreach ($attribute in $Node.Attribute) {
            if ($attribute.Name -ceq $Name) {
                $found = $attribute.Value
            }
        }

        $found
    }

    $target = Get-PreferenceTarget -Node $Node -Where $Where

    if ($null -ne $NtAccountName) {
        $target = & $script:PreferenceTargetNamed -ItemTarget $target -NtAccountName $NtAccountName -Where $Where
    }

    foreach ($hidden in $target.Hidden) {
        & $Refuse -Code 'pref.common-hidden-target' -Text (
            "has hidden target '$($hidden.Name)', which $Type does not have"
        )
    }

    $flags = @{}

    foreach ($name in 'userContext', 'removePolicy') {
        $written = & $value -Name $name

        if ($null -ne $written -and $written -cnotin '0', '1') {
            & $Refuse -Code 'pref.common-flag' -Text (
                "has $name '$written'; only 1 is captured, and absent or 0 for off"
            )
        }

        $flags[$name] = $written -ceq '1'
    }

    $bypass = & $value -Name 'bypassErrors'

    if ($null -ne $bypass -and $bypass -cnotin '0', '1') {
        & $Refuse -Code 'pref.common-flag' -Text "has bypassErrors '$bypass', which is not 0 or 1"
    }

    $disabled = & $value -Name 'disabled'

    if ($null -ne $disabled -and $disabled -cnotin '0', '1') {
        & $Refuse -Code 'pref.common-flag' -Text (
            "has disabled '$disabled'; only 0 or 1 is captured, and absent for enabled"
        )
    }

    if ($flags['removePolicy'] -and $Action -cne 'replace') {
        $code = $Action.Substring(0, 1).ToUpperInvariant()
        & $Refuse -Code 'pref.common-remove-policy' -Text (
            "has removePolicy with action $code; GPMC sets Replace with it"
        )
    }

    if ($flags['removePolicy'] -and $target.ApplyOnce) {
        & $Refuse -Code 'pref.common-remove-policy' -Text (
            'is applied once with removePolicy; GPMC greys out apply once with it')
    }

    [ordered]@{
        Disabled             = $disabled -ceq '1'
        Description          = & $value -Name 'desc'
        StopOnError          = $bypass -ceq '0'
        RunAsUser            = $flags['userContext']
        RemoveWhenNotApplied = $flags['removePolicy']
        ApplyOnce            = $target.ApplyOnce
        Target               = $target
    }
}

# A declared item's Common tab: disabled if it has it, true or false, absent for enabled (decision
# 565 item 2), description if it has one (decision 151), every option true or
# false, removeWhenNotApplied with replace alone and never with applyOnce, and its targets through
# the targeting layer, over the item's own preferenceTargets (decision 486). Where names the item.
$script:PreferenceFileEngineDeclaredCommon = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [string]$Action, [string]$Where, [scriptblock]$Refuse)

    $declaredRefuse = $Refuse

    $field = [ordered]@{ Disabled = $false; Description = $null }

    if ($Content.Contains('disabled')) {
        if ($Content['disabled'] -isnot [bool]) {
            & $declaredRefuse -Text "has disabled '$($Content['disabled'])', which is not true or false"
        }

        $field['Disabled'] = $Content['disabled']
    }

    if ($Content.Contains('description')) {
        if ($Content['description'] -isnot [string]) {
            & $declaredRefuse -Text "has description '$($Content['description'])', which is not text"
        }

        $field['Description'] = $Content['description']
    }

    $options = $Content['options']

    if ($options -isnot [System.Collections.IDictionary]) {
        & $declaredRefuse -Text 'has options that are not a map'
    }

    foreach ($key in $options.Keys) {
        if ([string]$key -cnotin $script:PreferenceFileEngineOption) {
            & $declaredRefuse -Text "has option '$key', which is not a preference option"
        }
    }

    foreach ($name in $script:PreferenceFileEngineOption) {
        if ($options[$name] -isnot [bool]) {
            & $declaredRefuse -Text "has option $name '$($options[$name])'; every option is stated, true or false"
        }

        $field[$name.Substring(0, 1).ToUpperInvariant() + $name.Substring(1)] = $options[$name]
    }

    if ($options['removeWhenNotApplied'] -and $Action -cne 'replace') {
        & $declaredRefuse -Text "has removeWhenNotApplied with action $Action; GPMC sets replace with it"
    }

    if ($options['removeWhenNotApplied'] -and $options['applyOnce']) {
        & $declaredRefuse -Text 'has applyOnce with removeWhenNotApplied; GPMC greys out apply once with it'
    }

    $part = "$Where.preferenceTargets"
    $named = @()

    if ($Content.Contains('preferenceTargets')) {
        if ($Content['preferenceTargets'] -isnot [System.Collections.IDictionary]) {
            & $script:PreferenceTargetDeclaredRefusal -Where $part -Text 'is not a map of target names'
        }

        $named = @(New-PreferenceTarget -Content $Content['preferenceTargets'] -Part $part)
    }

    $targetArgs = @{
        Expression       = $Content['targets']
        PreferenceTarget = $named
        ApplyOnce        = $options['applyOnce']
        Where            = $Where
        Part             = $part
    }
    $field['Target'] = ConvertFrom-PreferenceTarget @targetArgs

    # Decisions 142 and 486: a target the item's own targets: does not name declares nothing.
    $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($target in @(& $script:PreferenceTargetLeaf -Item $field['Target'].Item)) {
        $null = $used.Add($target.Name)
    }

    foreach ($target in $named) {
        if (-not $used.Contains($target.Name)) {
            $unused = @{ Where = "$part.$($target.Name)"; Text = "is not named by this item's targets:" }
            & $script:PreferenceTargetDeclaredRefusal @unused
        }
    }

    $field
}

# The Common tab's attributes of a new item, in the order GPMC writes them on an item saved with its
# Common tab set (Registry probe 02): desc, userContext, removePolicy, then bypassErrors.
$script:PreferenceFileEngineCommonAttribute = {
    [CmdletBinding()]
    param ([object]$Item)

    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }

    if ($null -ne $Item.Description) {
        & $attribute -Name 'desc' -Value $Item.Description
    }

    if ($Item.RunAsUser) {
        & $attribute -Name 'userContext' -Value '1'
    }

    if ($Item.RemoveWhenNotApplied) {
        & $attribute -Name 'removePolicy' -Value '1'
    }

    & $attribute -Name 'bypassErrors' -Value $(if ($Item.StopOnError) { '0' } else { '1' })
}


function New-PreferenceFile {
    <#
        .SYNOPSIS
            Builds the preference file apply writes for a definition's items of one preference type.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceFile, Type Drives for drive maps, Registry for registry
            items, Files for managed files, Folders for managed folders, Shortcuts for shortcuts or
            ScheduledTasks for scheduled tasks, Groups for local groups and users, for
            Set-PreferenceFile, or nothing when the
            definition declares none of them: GPMC deletes the file when its last item goes. Its
            items are the declared ones in order. Each
            paired by meaning with a held one (project decision 127) is the held item as it is,
            node, comments, uid and changed time; each other is a new item, with a version-4 uid in
            upper case in braces and the time given, written as GPMC writes them (the Drive Maps,
            Registry, Files, Folders, Shortcuts and Local Users and Groups probes). An item
            declared disabled ends with disabled="1", after its uid, and one declared enabled has
            none; a held item changed so keeps its changed time, as GPMC does. The root keeps
            the held file's attributes and comments, or has only the type's clsid when there is no
            held file.

        .PARAMETER DriveMap
            The definition's drive maps, from New-PreferenceDriveMap.

        .PARAMETER RegistryItem
            One side's registry items, from New-PreferenceRegistryItem.

        .PARAMETER Side
            The side the registry items, scheduled tasks, or local groups and users, are on,
            Machine or User. A Windows XP scheduled task is read by it.

        .PARAMETER RegistryCollection
            The same side's registry collections, from New-PreferenceRegistryCollection (project
            decision 529). The file holds the items at its top first, in order, then each
            collection in order with its items in order. A held collection of the same name that
            means the same is kept as it is, node, uid and changed time; any other is a new
            Collection, stamped as an item is. The file is written when it holds an item or a
            collection.

        .PARAMETER ManagedFile
            One side's managed files, from New-PreferenceManagedFile.

        .PARAMETER ManagedFolder
            One side's managed folders, from New-PreferenceManagedFolder.

        .PARAMETER Shortcut
            One side's shortcuts, from New-PreferenceShortcut.

        .PARAMETER ScheduledTask
            One side's scheduled tasks, from New-PreferenceScheduledTask.

        .PARAMETER LocalGroup
            One side's local groups, from New-PreferenceLocalGroup. The file holds them first, then
            the side's local users (project decision 199).

        .PARAMETER LocalUser
            The same side's local users, from New-PreferenceLocalUser.

        .PARAMETER PreferenceSetting
            One side's preference settings of one type, from New-PreferenceSetting (project
            decision 205).

        .PARAMETER PreferenceType
            The preference settings' preference type (Services, Printers, ...).

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for reading the held local groups: a member whose
            SID resolves to no account is stripped from the item kept (ADR-0009 rule 7).

        .PARAMETER Author
            The account a new scheduled task's Author is stamped with, the run account (project
            decision 177).

        .PARAMETER Held
            The GPO's preference file of that type, from Get-PreferenceFile, or null for none.

        .PARAMETER Changed
            The time a new item is stamped with, in UTC. Defaults to now.

        .EXAMPLE
            $next = New-PreferenceFile -DriveMap $declared.UserPreferenceDriveMap -Held $gpt.UserDrives

            Returns the Drives file to encode and write, or nothing to delete it.

        .EXAMPLE
            $itemArgs = @{ RegistryItem = $declared.MachinePreferenceRegistryItem; Side = 'Machine' }
            $next = New-PreferenceFile @itemArgs -Held $gpt.MachineRegistryXml

            Returns the Computer side's Registry file, or nothing to delete it.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'DriveMap')]
    [OutputType('GpoHammer.PreferenceFile')]
    param (
        # The definition's drive maps.
        [Parameter(Mandatory, ParameterSetName = 'DriveMap')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceDriveMap')]
        [object[]]$DriveMap,

        # One side's registry items.
        [Parameter(Mandatory, ParameterSetName = 'RegistryItem')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryItem')]
        [object[]]$RegistryItem,

        # The side the registry items, scheduled tasks or local groups are on.
        [Parameter(Mandatory, ParameterSetName = 'RegistryItem')]
        [Parameter(Mandatory, ParameterSetName = 'ScheduledTask')]
        [Parameter(Mandatory, ParameterSetName = 'LocalGroup')]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The same side's registry collections.
        [Parameter(ParameterSetName = 'RegistryItem')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryCollection')]
        [object[]]$RegistryCollection = @(),

        # One side's managed files.
        [Parameter(Mandatory, ParameterSetName = 'ManagedFile')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFile')]
        [object[]]$ManagedFile,

        # One side's managed folders.
        [Parameter(Mandatory, ParameterSetName = 'ManagedFolder')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFolder')]
        [object[]]$ManagedFolder,

        # One side's shortcuts.
        [Parameter(Mandatory, ParameterSetName = 'Shortcut')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceShortcut')]
        [object[]]$Shortcut,

        # One side's scheduled tasks.
        [Parameter(Mandatory, ParameterSetName = 'ScheduledTask')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceScheduledTask')]
        [object[]]$ScheduledTask,

        # One side's local groups.
        [Parameter(Mandatory, ParameterSetName = 'LocalGroup')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalGroup')]
        [object[]]$LocalGroup,

        # The same side's local users.
        [Parameter(Mandatory, ParameterSetName = 'LocalGroup')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalUser')]
        [object[]]$LocalUser,

        # One side's preference settings of one type.
        [Parameter(Mandatory, ParameterSetName = 'PreferenceSetting')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceSetting')]
        [object[]]$PreferenceSetting,

        # The preference settings' preference type.
        [Parameter(Mandatory, ParameterSetName = 'PreferenceSetting')]
        [ValidateNotNullOrEmpty()]
        [string]$PreferenceType,

        # SID to name, for the held local groups' members.
        [Parameter(ParameterSetName = 'LocalGroup')]
        [System.Collections.IDictionary]$NtAccountName,

        # The account a new task's Author is stamped with: the run account.
        [Parameter(Mandatory, ParameterSetName = 'ScheduledTask')]
        [ValidateNotNullOrEmpty()]
        [string]$Author,

        # The GPO's preference file of that type, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Held,

        # The time a new item is stamped with, in UTC.
        [Parameter()]
        [datetime]$Changed = [datetime]::UtcNow
    )

    process {
        $set = $PSCmdlet.ParameterSetName
        $wanted = @(switch ($set) {
                'DriveMap' { $DriveMap }
                'RegistryItem' { $RegistryItem }
                'ManagedFile' { $ManagedFile }
                'ManagedFolder' { $ManagedFolder }
                'Shortcut' { $Shortcut }
                'ScheduledTask' { $ScheduledTask }
                'LocalGroup' { @($LocalGroup) + @($LocalUser) }
                'PreferenceSetting' { $PreferenceSetting }
            })
        $wantedCollection = @($RegistryCollection)

        $pathText = $script:PreferenceFilePathText
        $ordinal = [System.StringComparison]::Ordinal

        if ($wantedCollection.Count -gt 0) {
            # Decisions 529 and 531: the file's order, the top-level items first, then each
            # collection's, collections in document order (each before the collections in it,
            # siblings as declared); items in a path no collection declares last.
            $collectionWalk = {
                param ([string]$ParentText)

                foreach ($walked in $wantedCollection) {
                    if ([string]::Equals((& $pathText -Part @($walked.Path)), $ParentText, $ordinal)) {
                        $walkedText = & $pathText -Part (@($walked.Path) + @($walked.Name))
                        $walkedText
                        & $collectionWalk -ParentText $walkedText
                    }
                }
            }
            $collectionTexts = [string[]]@(& $collectionWalk -ParentText '')
            $declaredTexts = [System.Collections.Generic.HashSet[string]]::new(
                $collectionTexts, [System.StringComparer]::Ordinal)
            $wanted = @(
                $wanted | Where-Object -FilterScript { @($_.Collection).Count -eq 0 }

                foreach ($collectionText in $collectionTexts) {
                    $wanted | Where-Object -FilterScript {
                        @($_.Collection).Count -gt 0 -and
                        [string]::Equals((& $pathText -Part @($_.Collection)), $collectionText, $ordinal)
                    }
                }

                $wanted | Where-Object -FilterScript {
                    @($_.Collection).Count -gt 0 -and
                    -not $declaredTexts.Contains((& $pathText -Part @($_.Collection)))
                }
            )
        }

        if ($wanted.Count -gt 0 -or $wantedCollection.Count -gt 0) {
            $typeName = switch ($set) {
                'DriveMap' { $script:PreferenceDriveMapType }
                'RegistryItem' { $script:PreferenceRegistryItemType }
                'ManagedFile' { $script:PreferenceManagedFileType }
                'ManagedFolder' { $script:PreferenceManagedFolderType }
                'Shortcut' { $script:PreferenceShortcutType }
                'ScheduledTask' { $script:PreferenceScheduledTaskType }
                'LocalGroup' { $script:PreferenceLocalGroupType }
                'PreferenceSetting' { $PreferenceType }
            }

            $current = @(if ($null -ne $Held) {
                    switch ($set) {
                        'DriveMap' { Get-PreferenceDriveMap -PreferenceFile $Held }
                        'RegistryItem' { Get-PreferenceRegistryItem -PreferenceFile $Held -Side $Side }
                        'ManagedFile' { Get-PreferenceManagedFile -PreferenceFile $Held }
                        'ManagedFolder' { Get-PreferenceManagedFolder -PreferenceFile $Held }
                        'Shortcut' { Get-PreferenceShortcut -PreferenceFile $Held }
                        'ScheduledTask' { Get-PreferenceScheduledTask -PreferenceFile $Held -Side $Side }
                        'PreferenceSetting' { Get-PreferenceSetting -PreferenceFile $Held }
                        'LocalGroup' {
                            # Groups then users: the two never pair across kinds, so one pairing
                            # over both lists pairs each kind alone (decision 199).
                            $readArgs = @{ PreferenceFile = $Held }

                            if ($null -ne $NtAccountName) {
                                $readArgs['NtAccountName'] = $NtAccountName
                            }

                            Get-PreferenceLocalGroup @readArgs -Side $Side
                            Get-PreferenceLocalUser @readArgs
                        }
                    }
                })
            $meaning = {
                param ([object]$Item)

                switch ($set) {
                    'DriveMap' { & $script:PreferenceDriveMapMeaning -DriveMap $Item }
                    'RegistryItem' { & $script:PreferenceRegistryItemMeaning -RegistryItem $Item }
                    'ManagedFile' { & $script:PreferenceManagedFileMeaning -ManagedFile $Item }
                    'ManagedFolder' { & $script:PreferenceManagedFolderMeaning -ManagedFolder $Item }
                    'Shortcut' { & $script:PreferenceShortcutMeaning -Shortcut $Item }
                    'ScheduledTask' { & $script:PreferenceScheduledTaskMeaning -ScheduledTask $Item }
                    'PreferenceSetting' { & $script:PreferenceSettingMeaning -PreferenceSetting $Item }
                    'LocalGroup' {
                        if ($Item.PSObject.TypeNames[0] -ceq 'GpoHammer.PreferenceLocalUser') {
                            & $script:PreferenceLocalUserMeaning -LocalUser $Item
                        } else {
                            & $script:PreferenceLocalGroupMeaning -LocalGroup $Item
                        }
                    }
                }
            }
            $heldMeaning = [string[]]@($current | ForEach-Object -Process { & $meaning -Item $_ })
            $wantedMeaning = [string[]]@($wanted | ForEach-Object -Process { & $meaning -Item $_ })
            $pair = & $script:PreferenceFileEnginePair -Held $heldMeaning -Wanted $wantedMeaning
            $stamp = $Changed.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture)
            $type = @($script:PreferenceFileData.types | Where-Object -FilterScript { $_.type -ceq $typeName })[0]
            $items = for ($index = 0; $index -lt $wanted.Count; $index++) {
                $heldPair = if ($pair[$index] -ge 0) { $current[$pair[$index]] } else { $null }

                $built = if ($null -ne $heldPair -and $set -ceq 'ScheduledTask' -and
                    -not [string]::IsNullOrEmpty($heldPair.Converted)) {
                    # A Windows XP item (decision 534) is written as the Windows 7 task it reads as, in its
                    # place: its uid kept, the declaration's content.
                    $nodeArgs = @{ ScheduledTask = $wanted[$index]; Uid = $heldPair.Item.Uid; Changed = $stamp }
                    & $script:PreferenceScheduledTaskNode @nodeArgs -Author $Author -Held $current
                } elseif ($null -ne $heldPair) {
                    & $script:PreferenceFileEngineKept -Held $heldPair
                } else {
                    $uid = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'

                    switch ($set) {
                        'DriveMap' {
                            & $script:PreferenceDriveMapItem -DriveMap $wanted[$index] -Uid $uid -Changed $stamp
                        }
                        'RegistryItem' {
                            $nodeArgs = @{ RegistryItem = $wanted[$index]; Uid = $uid; Changed = $stamp }
                            & $script:PreferenceRegistryItemNode @nodeArgs
                        }
                        'ManagedFile' {
                            $nodeArgs = @{ ManagedFile = $wanted[$index]; Uid = $uid; Changed = $stamp }
                            & $script:PreferenceManagedFileNode @nodeArgs
                        }
                        'ManagedFolder' {
                            $nodeArgs = @{ ManagedFolder = $wanted[$index]; Uid = $uid; Changed = $stamp }
                            & $script:PreferenceManagedFolderNode @nodeArgs
                        }
                        'Shortcut' {
                            $nodeArgs = @{ Shortcut = $wanted[$index]; Uid = $uid; Changed = $stamp }
                            & $script:PreferenceShortcutNode @nodeArgs
                        }
                        'ScheduledTask' {
                            $nodeArgs = @{ ScheduledTask = $wanted[$index]; Uid = $uid; Changed = $stamp }
                            & $script:PreferenceScheduledTaskNode @nodeArgs -Author $Author -Held $current
                        }
                        'PreferenceSetting' {
                            $nodeArgs = @{ PreferenceSetting = $wanted[$index]; Uid = $uid; Changed = $stamp }
                            & $script:PreferenceSettingNode @nodeArgs
                        }
                        'LocalGroup' {
                            $one = $wanted[$index]

                            if ($one.PSObject.TypeNames[0] -ceq 'GpoHammer.PreferenceLocalUser') {
                                & $script:PreferenceLocalUserNode -LocalUser $one -Uid $uid -Changed $stamp
                            } else {
                                & $script:PreferenceLocalGroupNode -LocalGroup $one -Uid $uid -Changed $stamp
                            }
                        }
                    }
                }

                # Decision 565 item 2: disabled as declared, written last; a held item keeps its changed.
                $disabled = & $script:PreferenceFileEngineDisabled -Of $wanted[$index]
                & $script:PreferenceFileEngineDisabledItem -Item $built -Disabled $disabled
            }

            # Decisions 529 and 531: collections pair by key path; one that means the same keeps its
            # node, and one held under a name a sibling also has keeps it with only its name set to
            # its key.
            $heldCollection = @(if ($null -ne $Held -and $wantedCollection.Count -gt 0) {
                    Get-PreferenceRegistryCollection -PreferenceFile $Held -Side $Side
                })
            $heldByKey = [System.Collections.Generic.Dictionary[string, object]]::new(
                [System.StringComparer]::Ordinal)

            foreach ($one in $heldCollection) {
                $heldByKey[(& $pathText -Part (@($one.Path) + @($one.Name)))] = $one
            }

            $collections = foreach ($one in $wantedCollection) {
                $collectionMeaning = $script:PreferenceRegistryCollectionMeaning
                $same = $null
                $found = $heldByKey.TryGetValue((& $pathText -Part (@($one.Path) + @($one.Name))), [ref]$same)
                $wantedText = & $collectionMeaning -RegistryCollection $one

                if ($found -and (& $collectionMeaning -RegistryCollection $same) -ceq $wantedText) {
                    if ([string]::Equals($same.HeldName, $same.Name, $ordinal)) {
                        $same.Collection
                    } else {
                        $renamed = $same.Collection.PSObject.Copy()
                        $renamed.Name = $same.Name
                        $renamed.Node = $renamed.Node.PSObject.Copy()
                        $renamed.Node.Attribute = @(foreach ($nodeAttribute in @($renamed.Node.Attribute)) {
                                if ($nodeAttribute.Name -ceq 'name') {
                                    $nodeAttribute = $nodeAttribute.PSObject.Copy()
                                    $nodeAttribute.Value = $same.Name
                                }

                                $nodeAttribute
                            })
                        $renamed
                    }
                } else {
                    $uid = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
                    & $script:PreferenceRegistryCollectionNode -RegistryCollection $one -Uid $uid -Changed $stamp
                }
            }

            $attributes = @([pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceAttribute'
                    Name       = 'clsid'
                    Value      = $type.clsid
                })
            $comments = @()
            $clsid = $type.clsid

            if ($null -ne $Held) {
                $attributes = @($Held.Attribute)
                $comments = @($Held.Comment)
                $clsid = $Held.Clsid
            }

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.PreferenceFile'
                Path       = ''
                Type       = $typeName
                Clsid      = $clsid
                Attribute  = $attributes
                Comment    = $comments
                Item       = @($items)
                Collection = @($collections)
            }
        }
    }
}
