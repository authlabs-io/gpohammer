# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference drive maps - PRD-0009, ADR-0011, project decisions 123 and 126-132.
#
# The Drive Maps preference type's layer over the preference file codec. A drive map held in a
# Drives file (a Drive item's attributes and its Properties element) and one declared in
# user.preferences.driveMaps, in GPMC's words, both become one GpoHammer.PreferenceDriveMap, so the
# two compare directly. Only what the two Drive Maps probes and a test domain's files captured is accepted;
# anything else is refused by name (docs/reference/live-probes.md, Drive Maps probe and Drive Maps
# probe 02). Targets and apply once are the targeting layer's (PreferenceTarget.ps1, decisions 128,
# 129 and 134-145); Drive Maps has no hidden targets of its own (decision 143).
#
# Declared and held drive maps are paired by meaning, in order (decision 127), and the Drives file
# apply writes is built, by the engine's PreferenceFile.ps1. A drive map may carry a description,
# the one optional field (decision 151).

$script:PreferenceDriveMapAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceDriveMapPart = 'user.preferences.driveMaps'
$script:PreferenceDriveMapType = 'Drives'
# Each action: the declared word, Properties' action and the item's image (probes 01 and 02).
$script:PreferenceDriveMapAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0' }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1' }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2' }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3' }
)
# Hide/Show this drive and Hide/Show all drives: the declared word and the file's.
$script:PreferenceDriveMapShow = @(
    [pscustomobject]@{ Name = 'noChange'; Code = 'NOCHANGE' }
    [pscustomobject]@{ Name = 'show'; Code = 'SHOW' }
    [pscustomobject]@{ Name = 'hide'; Code = 'HIDE' }
)
# The Drive element's attributes captured, in the order GPMC writes them. userContext beside
# removePolicy is unmeasured; this order puts the Common tab's attributes in the order of its boxes.
# desc after image is as the Registry probe measured it (decision 151).
$script:PreferenceDriveMapItemAttribute = @(
    'clsid', 'name', 'status', 'image', 'desc', 'changed', 'uid', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
# Properties' attributes: every captured item has all of them, in this order.
$script:PreferenceDriveMapProperty = @(
    'action', 'thisDrive', 'allDrives', 'userName', 'path', 'label', 'persistent', 'useLetter', 'letter'
)
# A declared drive map's fields; a Delete item has none GPMC greys out, and description is optional.
$script:PreferenceDriveMapField = @(
    'letter', 'firstAvailableFrom', 'action', 'location', 'label', 'reconnect', 'thisDrive', 'allDrives',
    'disabled', 'description', 'options', 'preferenceTargets', 'targets'
)
$script:PreferenceDriveMapGreyed = @('location', 'reconnect', 'thisDrive', 'allDrives')
$script:PreferenceDriveMapLetter = '^[A-Z]$'

# An attribute's value as written, or $null when the node has none.
$script:PreferenceDriveMapValue = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Name)

    $value = $null

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -ceq $Name) {
            $value = $attribute.Value
        }
    }

    $value
}

# A refusal of a held drive map, naming the file and the item.
$script:PreferenceDriveMapHeldRefusal = {
    [CmdletBinding()]
    param ([string]$Where, [string]$Text, [Parameter(Mandatory)][string]$Code)

    throw [GpoHammerException]::new("$Where $Text", 'Codec', $script:PreferenceDriveMapAdr, $Code, $null)
}

# A refusal of a declared drive map, naming its place in the definition.
$script:PreferenceDriveMapDeclaredRefusal = {
    [CmdletBinding()]
    param ([int]$Position, [string]$Text)

    $where = "$($script:PreferenceDriveMapPart)[$Position]"
    throw [GpoHammerException]::new("$where $Text", 'Schema', $script:PreferenceDriveMapAdr,
        'drivemap.declared', $null)
}

# One drive map, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167).
$script:PreferenceDriveMapNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceDriveMapAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image

    [pscustomobject]@{
        PSTypeName           = 'GpoHammer.PreferenceDriveMap'
        Position             = $Position
        Letter               = $Field['Letter']
        FirstAvailableFrom   = $Field['FirstAvailableFrom']
        Action               = $Field['Action']
        Image                = $image
        Location             = $Field['Location']
        Label                = $Field['Label']
        Reconnect            = $Field['Reconnect']
        ThisDrive            = $Field['ThisDrive']
        AllDrives            = $Field['AllDrives']
        Disabled             = [bool]$Field['Disabled']
        Description          = $Field['Description']
        StopOnError          = $Field['StopOnError']
        RunAsUser            = $Field['RunAsUser']
        RemoveWhenNotApplied = $Field['RemoveWhenNotApplied']
        ApplyOnce            = $Field['ApplyOnce']
        Target               = $Field['Target']
        Item                 = $Item
    }
}

# What a drive map means: every declared field, its targets by what they mean, so two are equal
# exactly when they mean the same.
$script:PreferenceDriveMapMeaning = {
    [CmdletBinding()]
    param ([object]$DriveMap)

    $fields = [ordered]@{}

    foreach ($name in 'Letter', 'FirstAvailableFrom', 'Action', 'Location', 'Label', 'Reconnect', 'ThisDrive',
        'AllDrives', 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $DriveMap.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $DriveMap.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a drive map: its letter, or the letter it starts from, and its position.
$script:PreferenceDriveMapSubject = {
    [CmdletBinding()]
    param ([object]$DriveMap)

    $letter = if ($null -ne $DriveMap.Letter) {
        "$($DriveMap.Letter):"
    } else {
        "first available from $($DriveMap.FirstAvailableFrom):"
    }

    "$letter at $($DriveMap.Position)"
}

# A new Drive item for a declared drive map, stamped as GPMC stamps an item it saves.
$script:PreferenceDriveMapItem = {
    [CmdletBinding()]
    param ([object]$DriveMap, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceDriveMapType
            })[0].items)[0]
    $action = @($script:PreferenceDriveMapAction | Where-Object -FilterScript { $_.Name -ceq $DriveMap.Action })[0]
    $letter = if ($null -ne $DriveMap.Letter) { $DriveMap.Letter } else { $DriveMap.FirstAvailableFrom }
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    $showCode = {
        param ([object]$Name)

        if ($null -eq $Name) {
            'NOCHANGE'
        } else {
            @($script:PreferenceDriveMapShow | Where-Object -FilterScript { $_.Name -ceq $Name })[0].Code
        }
    }

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value "${letter}:"))
    $itemAttributes.Add((& $attribute -Name 'status' -Value "${letter}:"))
    $itemAttributes.Add((& $attribute -Name 'image' -Value $action.Image))

    if ($null -ne $DriveMap.Description) {
        $itemAttributes.Add((& $attribute -Name 'desc' -Value $DriveMap.Description))
    }

    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    if ($DriveMap.RunAsUser) {
        $itemAttributes.Add((& $attribute -Name 'userContext' -Value '1'))
    }

    if ($DriveMap.RemoveWhenNotApplied) {
        $itemAttributes.Add((& $attribute -Name 'removePolicy' -Value '1'))
    }

    $bypass = if ($DriveMap.StopOnError) { '0' } else { '1' }
    $itemAttributes.Add((& $attribute -Name 'bypassErrors' -Value $bypass))

    $persistent = if ($DriveMap.Reconnect) { '1' } else { '0' }
    $useLetter = if ($null -ne $DriveMap.Letter) { '1' } else { '0' }
    $properties = @(
        & $attribute -Name 'action' -Value $action.Code
        & $attribute -Name 'thisDrive' -Value (& $showCode -Name $DriveMap.ThisDrive)
        & $attribute -Name 'allDrives' -Value (& $showCode -Name $DriveMap.AllDrives)
        & $attribute -Name 'userName' -Value ''
        # A delete's Location is null, written empty.
        & $attribute -Name 'path' -Value ([string]$DriveMap.Location)
        & $attribute -Name 'label' -Value $DriveMap.Label
        & $attribute -Name 'persistent' -Value $persistent
        & $attribute -Name 'useLetter' -Value $useLetter
        & $attribute -Name 'letter' -Value $letter
    )

    $children = [System.Collections.Generic.List[object]]::new()
    $children.Add([pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = 'Properties'
            Attribute  = $properties
            Text       = $null
            Child      = @()
        })

    # Apply once gets a new id with the new item (decision 141), as GPMC gives one when it is ticked.
    $runOnceId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    $filters = & $script:PreferenceTargetFilters -ItemTarget $DriveMap.Target -RunOnceId $runOnceId

    if ($null -ne $filters) {
        $children.Add($filters)
    }

    $node = [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceNode'
        Name       = $kind.element
        Attribute  = $itemAttributes.ToArray()
        Text       = $null
        Child      = $children.ToArray()
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $DriveMap.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = "${letter}:"
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = $node
    }
}


function Get-PreferenceDriveMap {
    <#
        .SYNOPSIS
            Reads the preference drive maps a Drives preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceDriveMap per Drive item, in file order: Position, Letter
            (for Use) or FirstAvailableFrom (for Use first available, starting at), Action (create,
            replace, update, delete), Image (the one GPMC writes for the action, whatever the item
            holds; decision 167), Location, Label, Reconnect, ThisDrive and AllDrives (noChange,
            show, hide), Description (the desc attribute, or null, decision 151), StopOnError,
            RunAsUser, RemoveWhenNotApplied, ApplyOnce, Target (from Get-PreferenceTarget) and Item,
            the GpoHammer.PreferenceItem it was read from. A Delete item's Location, Reconnect,
            ThisDrive and AllDrives are null: GPMC greys them out (project decision 130).

            Only what the Drive Maps probes and a test domain's files captured is read. Refused, Category Codec,
            naming the file and item: an attribute or child not captured (a
            comment inside the item), what Get-PreferenceTarget refuses, a hidden
            target (decision 143), apply once with removePolicy (GPMC greys it out), a Properties
            attribute missing or not captured, Connect as (a user
            name), no image, an action, Hide/Show, Reconnect or Use value not captured, a name or
            status that is not the letter and a colon, a Delete holding what GPMC greys out or
            using the first available letter, Remove this item when it is no longer applied
            without Replace, and userContext or removePolicy written other than as 1.

        .PARAMETER PreferenceFile
            A Drives preference file, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped (project decision 145). Left out, groups keep the
            names the file holds.

        .EXAMPLE
            $maps = @(Get-PreferenceDriveMap -PreferenceFile (Get-PreferenceFile -Path $path))

            Reads the drive maps a GPO's User side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceDriveMap')]
    param (
        # The Drives preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

        # SID to name, from the adapter, for import.
        [Parameter()]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $file = if ([string]::IsNullOrEmpty($PreferenceFile.Path)) {
            'Preference file'
        } else {
            "Preference file '$($PreferenceFile.Path)'"
        }

        if ($PreferenceFile.Type -cne $script:PreferenceDriveMapType) {
            & $script:PreferenceDriveMapHeldRefusal -Where $file -Code 'drivemap.wrong-file' -Text (
                "is a $($PreferenceFile.Type) file, not a Drives file")
        }

        foreach ($item in $PreferenceFile.Item) {
            $where = "$file drive map $($item.Position)"
            $node = $item.Node
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceDriveMapValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceDriveMapItemAttribute) {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.item-attribute' -Text (
                        "has attribute '$($attribute.Name)', which no drive map captured has")
                }
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.item-child' -Text (
                        "holds a '$($child.Name)', which no drive map captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every drive map captured has one")
            }

            $held = $properties[0]

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceDriveMapProperty) {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.prop-attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which no drive map captured has")
                }
            }

            foreach ($name in $script:PreferenceDriveMapProperty) {
                if ($null -eq (& $value -Of $held -Name $name)) {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.prop-missing' -Text (
                        "has no Properties attribute '$name'; every drive map captured has it")
                }
            }

            $code = & $value -Of $held -Name 'action'
            $action = @($script:PreferenceDriveMapAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.action' -Text (
                    "has action '$code', which is not C, R, U or D")
            }

            $action = $action[0]
            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.image' -Text (
                    'has no image; every drive map captured has one')
            }

            $letter = & $value -Of $held -Name 'letter'

            if ($letter -cnotmatch $script:PreferenceDriveMapLetter) {
                & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.letter' -Text (
                    "has letter '$letter', which is not one letter A to Z")
            }

            foreach ($name in 'name', 'status') {
                $written = & $value -Of $node -Name $name

                if ($written -cne "${letter}:") {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.name' -Text (
                        "has $name '$written'; GPMC writes the letter and a colon, '${letter}:'")
                }
            }

            $useLetter = & $value -Of $held -Name 'useLetter'
            $persistent = & $value -Of $held -Name 'persistent'

            foreach ($pair in @(@('useLetter', $useLetter), @('persistent', $persistent))) {
                if ($pair[1] -cnotin '0', '1') {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.flag' -Text (
                        "has $($pair[0]) '$($pair[1])', which is not 0 or 1")
                }
            }

            $userName = & $value -Of $held -Name 'userName'

            if ($userName.Length -gt 0) {
                & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.connect-as' -Text (
                    "connects as '$userName', which is not supported: Connect as is not captured")
            }

            $shows = @{}

            foreach ($name in 'thisDrive', 'allDrives') {
                $written = & $value -Of $held -Name $name
                $show = @($script:PreferenceDriveMapShow | Where-Object -FilterScript { $_.Code -ceq $written })

                if ($show.Count -eq 0) {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.show' -Text (
                        "has $name '$written', which is not NOCHANGE, SHOW or HIDE")
                }

                $shows[$name] = $show[0].Name
            }

            $heldRefuse = {
                param ([string]$Text, [Parameter(Mandatory)][string]$Code)

                & $script:PreferenceDriveMapHeldRefusal -Where $where -Code $Code -Text $Text
            }
            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $where
                Type   = 'Drive Maps'
                Refuse = $heldRefuse
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs
            $field['Action'] = $action.Name
            $field['Label'] = & $value -Of $held -Name 'label'

            if ($useLetter -ceq '1') {
                $field['Letter'] = $letter
            } else {
                $field['FirstAvailableFrom'] = $letter
            }

            $path = & $value -Of $held -Name 'path'

            if ($action.Name -ceq 'delete') {
                $greyed = $path.Length -gt 0 -or $persistent -cne '0' -or $useLetter -cne '1' -or
                $shows['thisDrive'] -cne 'noChange' -or $shows['allDrives'] -cne 'noChange'

                if ($greyed) {
                    & $script:PreferenceDriveMapHeldRefusal -Where $where -Code 'drivemap.delete-field' -Text (
                        'is a Delete with a location, Reconnect, Hide/Show or the first available letter,' +
                        ' which GPMC greys out for Delete')
                }
            } else {
                $field['Location'] = $path
                $field['Reconnect'] = $persistent -ceq '1'
                $field['ThisDrive'] = $shows['thisDrive']
                $field['AllDrives'] = $shows['allDrives']
            }

            & $script:PreferenceDriveMapNew -Position $item.Position -Field $field -Item $item
        }
    }
}


function New-PreferenceDriveMap {
    <#
        .SYNOPSIS
            Builds one preference drive map from its declaration in user.preferences.driveMaps.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceDriveMap, in the shape Get-PreferenceDriveMap reads, Item
            null. The declaration is in GPMC's words (project decision 126): letter or
            firstAvailableFrom (decision 131), action, label, options and targets, and, unless the
            action is delete, location, reconnect, thisDrive and allDrives (decision 130); and
            description if it has one, the one optional field (decision 151).

            Refused, Category Schema, naming its place: a field not listed; a description that is
            not text; both or neither of letter
            and firstAvailableFrom; a field missing; a field GPMC greys out on a delete; an action,
            letter or Hide/Show value not listed; options without each of stopOnError, runAsUser,
            removeWhenNotApplied and applyOnce as true or false; removeWhenNotApplied without action
            replace (GPMC sets Replace with it), or with applyOnce (GPMC greys it out); targets
            ConvertFrom-PreferenceTarget refuses (decisions 134, 138); and a delete using the first
            available letter (not captured).

        .PARAMETER Content
            One drive map's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .EXAMPLE
            $map = New-PreferenceDriveMap -Content $maps[0] -Position 1

            Builds the first declared drive map, to compare with the GPO's, its targets read
            from its own preferenceTargets.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceDriveMap')]
    param (
        # One drive map's declaration.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Its place in the list, from 1.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position
    )

    process {
        $reject = {
            param ([string]$Text)

            & $script:PreferenceDriveMapDeclaredRefusal -Position $Position -Text $Text
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceDriveMapField) {
                & $reject -Text "has field '$key', which a drive map does not have"
            }
        }

        $hasLetter = $Content.Contains('letter')
        $hasFirst = $Content.Contains('firstAvailableFrom')

        if ($hasLetter -eq $hasFirst) {
            & $reject -Text 'states letter or firstAvailableFrom, exactly one'
        }

        $letterName = if ($hasLetter) { 'letter' } else { 'firstAvailableFrom' }
        $letter = $Content[$letterName]

        if ($letter -cnotmatch $script:PreferenceDriveMapLetter) {
            & $reject -Text "has $letterName '$letter', which is not one letter A to Z"
        }

        $action = $Content['action']

        if ($action -isnot [string] -or $action -cnotin @($script:PreferenceDriveMapAction.Name)) {
            & $reject -Text "has action '$action', which is not create, replace, update or delete"
        }

        $isDelete = $action -ceq 'delete'
        $required = @('label', 'options', 'targets')

        if ($isDelete) {
            foreach ($name in $script:PreferenceDriveMapGreyed) {
                if ($Content.Contains($name)) {
                    & $reject -Text (
                        "is a delete with $name, which GPMC greys out for Delete")
                }
            }

            if ($hasFirst) {
                & $reject -Text 'is a delete using the first available letter, which is not captured'
            }
        } else {
            $required = @($script:PreferenceDriveMapGreyed) + $required
        }

        foreach ($name in $required) {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; every field of a drive map is stated"
            }
        }

        $label = $Content['label']

        if ($label -isnot [string]) {
            & $reject -Text "has label '$label', which is not text"
        }

        $field = [ordered]@{ Action = $action; Label = $label }
        $field[$(if ($hasLetter) { 'Letter' } else { 'FirstAvailableFrom' })] = $letter

        if (-not $isDelete) {
            $location = $Content['location']

            if ($location -isnot [string] -or $location.Length -eq 0) {
                & $reject -Text "has location '$location', which is not a path"
            }

            if ($Content['reconnect'] -isnot [bool]) {
                & $reject -Text "has reconnect '$($Content['reconnect'])', which is not true or false"
            }

            $field['Location'] = $location
            $field['Reconnect'] = $Content['reconnect']

            foreach ($name in 'thisDrive', 'allDrives') {
                $show = $Content[$name]

                if ($show -isnot [string] -or $show -cnotin @($script:PreferenceDriveMapShow.Name)) {
                    & $reject -Text "has $name '$show', which is not noChange, show or hide"
                }

                $field[$name.Substring(0, 1).ToUpperInvariant() + $name.Substring(1)] = $show
            }
        }

        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = "$($script:PreferenceDriveMapPart)[$Position]"
            Refuse  = $reject
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        & $script:PreferenceDriveMapNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceDriveMap {
    <#
        .SYNOPSIS
            Compares a GPO's preference drive maps with its definition's, as drift items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part user.preferences.driveMaps, for each drive map not paired, in
            the order of the merged list: Remove for a held one, Current the drive map, and Add for a
            declared one, Desired the drive map. Subject is its letter (or the letter it starts
            from) and its position in its own list. No item carries a note (decision 133). A drive
            map changed in one field is one Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Current
            The GPO's drive maps, from Get-PreferenceDriveMap.

        .PARAMETER Desired
            The definition's drive maps, from New-PreferenceDriveMap.

        .EXAMPLE
            Compare-PreferenceDriveMap -Gpo 'prd-user-drivemap' -Current $held -Desired $declared

            Emits the drive maps apply adds and removes.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO definition's definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's drive maps.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceDriveMap')]
        [object[]]$Current,

        # The definition's drive maps.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceDriveMap')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceDriveMapMeaning -DriveMap $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceDriveMapSubject -DriveMap $one
            }
        }
        $driftArgs = @{
            Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $script:PreferenceDriveMapPart }
            Current        = $Current
            Desired        = $Desired
            CurrentMeaning = [string[]]@(& $meaning -Of $Current)
            DesiredMeaning = [string[]]@(& $meaning -Of $Desired)
            CurrentSubject = [string[]]@(& $subject -Of $Current)
            DesiredSubject = [string[]]@(& $subject -Of $Desired)
        }
        & $script:PreferenceFileEngineDrift @driftArgs
    }
}
