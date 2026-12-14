# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference local groups - PRD-0013, ADR-0011, ADR-0009, project decisions 190-197.
#
# The Groups preference type's Group items. A Group item held in a Groups file (its attributes, its
# Properties element and its Members) and one declared in <side>.preferences.localGroups, in GPMC's
# words, both become one GpoHammer.PreferenceLocalGroup, so the two compare directly. The dialog's
# fields sit in a group: block (decision 197), absent on a delete; identity sits on the item:
# action, groupName and groupSid ('' for a typed name; decision 194). Only what the Local Users and
# Groups probe captured is accepted; anything else is refused by name (docs/reference/live-probes.md,
# Local Users and Groups probe). A Groups file also holds local users (PreferenceLocalUser.ps1);
# this reads its groups alone.
#
# Each local group member is an add or a remove and an ADR-0009 principal (decision 192): { sid,
# name } when picked, { name } when typed, which GPMC stores with sid="". A SID compares by SID and a
# name by name ignoring case (ADR-0009 rules 1 and 4); members keep their order (decision 197). A
# read given SID-to-name names each SID as the directory does, and strips a dead one as a cleanup
# (ADR-0009 rule 7).

$script:PreferenceLocalGroupAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceLocalGroupType = 'Groups'
$script:PreferenceLocalGroupPart = @{
    Machine = 'computer.preferences.localGroups'
    User    = 'user.preferences.localGroups'
}
# Each action: the declared word, Properties' action, and the image GPMC gives it (probe stage 4).
$script:PreferenceLocalGroupAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0' }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1' }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2' }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3' }
)
# The Group element's attributes: those captured, and the Common tab's, as every other type has.
$script:PreferenceLocalGroupAttribute = @(
    'clsid', 'name', 'image', 'changed', 'uid', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
# Decision 195: the User side's current user choice, declared, and userAction as stored; the
# default writes none.
$script:PreferenceLocalGroupCurrentUser = [ordered]@{ add = 'ADD'; remove = 'REMOVE'; doNotConfigure = $null }
$script:PreferenceLocalGroupMemberAction = [ordered]@{ add = 'ADD'; remove = 'REMOVE' }
$script:PreferenceLocalGroupField = @(
    'action', 'groupName', 'groupSid', 'disabled', 'description', 'group', 'options', 'preferenceTargets',
    'targets'
)
$script:PreferenceLocalGroupGroupField = @(
    'renameTo', 'description', 'deleteAllMemberUsers', 'deleteAllMemberGroups', 'currentUser', 'members'
)
$script:PreferenceLocalGroupSidPattern = '^S-1-\d+(-\d+)+$'

# Properties' attributes for an action, in the order GPMC writes them (probe stages 1-5): newName on
# Update alone, the dialog's fields but on a Delete, userAction when the item has one, groupSid when
# the name was picked.
$script:PreferenceLocalGroupProperty = {
    [CmdletBinding()]
    param ([string]$Action, [bool]$HasSid, [bool]$HasUserAction)

    'action'

    if ($Action -ceq 'update') {
        'newName'
    }

    if ($Action -cne 'delete') {
        'description'
        'deleteAllUsers'

        if ($HasUserAction) {
            'userAction'
        }

        'deleteAllGroups'
    }

    'removeAccounts'

    if ($HasSid) {
        'groupSid'
    }

    'groupName'
}

# An attribute's value as written, or $null when the node has none.
$script:PreferenceLocalGroupValue = {
    [CmdletBinding()]
    param ([object]$Node, [string]$Name)

    $found = $null

    foreach ($attribute in $Node.Attribute) {
        if ($attribute.Name -ceq $Name) {
            $found = $attribute.Value
        }
    }

    $found
}

# One local group member in its declared shape: { sid, name } when picked, { name } when typed.
$script:PreferenceLocalGroupMember = {
    [CmdletBinding()]
    param ([string]$Action, [string]$Sid, [string]$Name)

    $principal = [ordered]@{}

    if ($Sid.Length -gt 0) {
        $principal.sid = $Sid
    }

    $principal.name = $Name
    [ordered]@{ action = $Action; principal = $principal }
}

# One local group, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167); Group is the group: block, or null for a delete; DeadSid lists the members a read
# stripped (ADR-0009 rule 7).
$script:PreferenceLocalGroupNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceLocalGroupAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image
    $group = [ordered]@{
        PSTypeName = 'GpoHammer.PreferenceLocalGroup'
        Position   = $Position
        Action     = $Field['Action']
        Image      = $image
        GroupName  = $Field['GroupName']
        GroupSid   = $Field['GroupSid']
        Group      = $Field['Group']
        DeadSid    = [string[]]@($Field['DeadSid'])
        Rewrite    = $Field['Rewrite']
    }

    foreach ($key in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce', 'Target') {
        $group[$key] = $Field[$key]
    }

    $group['Disabled'] = [bool]$Field['Disabled']
    $group['Item'] = $Item
    [pscustomobject]$group
}

# What a local group means: every field, each member by its action and SID, or its name ignoring
# case (ADR-0009 rules 1 and 4), in order (decision 197), and its targets by what they mean. Image
# follows the action; a SID's name is checked against the directory, not compared.
$script:PreferenceLocalGroupMeaning = {
    [CmdletBinding()]
    param ([object]$LocalGroup)

    $block = $null

    if ($null -ne $LocalGroup.Group) {
        $block = [ordered]@{}

        foreach ($key in $LocalGroup.Group.Keys) {
            $block[$key] = $LocalGroup.Group[$key]
        }

        $block['members'] = @(foreach ($member in $LocalGroup.Group['members']) {
                $who = if ($member.principal.Contains('sid')) {
                    $member.principal['sid'].ToUpperInvariant()
                } else {
                    'name:' + $member.principal['name'].ToLowerInvariant()
                }
                "$($member.action) $who"
            })
    }

    $fields = [ordered]@{
        Action    = $LocalGroup.Action
        GroupName = $LocalGroup.GroupName
        GroupSid  = $LocalGroup.GroupSid
        Group     = $block
    }

    foreach ($name in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $LocalGroup.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $LocalGroup.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a local group: its name and its position.
$script:PreferenceLocalGroupSubject = {
    [CmdletBinding()]
    param ([object]$LocalGroup)

    "$($LocalGroup.GroupName) at $($LocalGroup.Position)"
}

# A new Group item for a declared local group, stamped as GPMC stamps an item it saves.
$script:PreferenceLocalGroupNode = {
    [CmdletBinding()]
    param ([object]$LocalGroup, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceLocalGroupType
            })[0].items | Where-Object -FilterScript { $_.element -ceq 'Group' })[0]
    $action = @($script:PreferenceLocalGroupAction | Where-Object -FilterScript {
            $_.Name -ceq $LocalGroup.Action
        })[0]
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    $bit = {
        param ([object]$Flag)

        if ($Flag) { '1' } else { '0' }
    }

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $LocalGroup.GroupName))
    $itemAttributes.Add((& $attribute -Name 'image' -Value $action.Image))
    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    foreach ($common in @(& $script:PreferenceFileEngineCommonAttribute -Item $LocalGroup)) {
        $itemAttributes.Add($common)
    }

    $block = $LocalGroup.Group
    $userAction = $null

    if ($null -ne $block -and $block.Contains('currentUser')) {
        $userAction = $script:PreferenceLocalGroupCurrentUser[$block['currentUser']]
    }

    $propertyArgs = @{
        Action        = $action.Name
        HasSid        = $LocalGroup.GroupSid.Length -gt 0
        HasUserAction = $null -ne $userAction
    }
    $value = @{
        action          = $action.Code
        removeAccounts  = '0'
        groupSid        = $LocalGroup.GroupSid
        groupName       = $LocalGroup.GroupName
        userAction      = $userAction
        newName         = $null
        description     = $null
        deleteAllUsers  = $null
        deleteAllGroups = $null
    }

    if ($null -ne $block) {
        $value['description'] = $block['description']
        $value['deleteAllUsers'] = & $bit -Flag $block['deleteAllMemberUsers']
        $value['deleteAllGroups'] = & $bit -Flag $block['deleteAllMemberGroups']

        if ($block.Contains('renameTo')) {
            $value['newName'] = $block['renameTo']
        }
    }

    $properties = @(foreach ($name in @(& $script:PreferenceLocalGroupProperty @propertyArgs)) {
            & $attribute -Name $name -Value $value[$name]
        })

    $members = @(if ($null -ne $block) {
            foreach ($member in $block['members']) {
                $sid = if ($member.principal.Contains('sid')) { $member.principal['sid'] } else { '' }
                $memberAttributes = @(
                    & $attribute -Name 'name' -Value $member.principal['name']
                    & $attribute -Name 'action' -Value $script:PreferenceLocalGroupMemberAction[$member.action]
                    & $attribute -Name 'sid' -Value $sid
                )
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.PreferenceNode'
                    Name       = 'Member'
                    Attribute  = $memberAttributes
                    Text       = $null
                    Child      = @()
                }
            }
        })

    # Probe stage 1: GPMC writes no Members element for a group with no members.
    $propertyChildren = @(if ($members.Count -gt 0) {
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.PreferenceNode'
                Name       = 'Members'
                Attribute  = @()
                Text       = $null
                Child      = $members
            }
        })

    $children = [System.Collections.Generic.List[object]]::new()
    $children.Add([pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = 'Properties'
            Attribute  = $properties
            Text       = $null
            Child      = $propertyChildren
        })

    # Apply once gets a new id with the new item (decision 141), as GPMC gives one when it is ticked.
    $runOnceId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    $filters = & $script:PreferenceTargetFilters -ItemTarget $LocalGroup.Target -RunOnceId $runOnceId

    if ($null -ne $filters) {
        $children.Add($filters)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $LocalGroup.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $LocalGroup.GroupName
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = [pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = $kind.element
            Attribute  = $itemAttributes.ToArray()
            Text       = $null
            Child      = $children.ToArray()
        }
    }
}

# A held item without the members whose SIDs are dead, as apply keeps it (ADR-0009 rule 7); the
# Members element goes with its last member, as GPMC writes none for a group with no members.
$script:PreferenceLocalGroupStripped = {
    [CmdletBinding()]
    param ([object]$Item, [string[]]$Dead)

    $node = $Item.Node.PSObject.Copy()
    $node.Child = @(foreach ($child in $Item.Node.Child) {
            if ($child.Name -ceq 'Properties') {
                $properties = $child.PSObject.Copy()
                $properties.Child = @(foreach ($held in $child.Child) {
                        $members = $held.PSObject.Copy()
                        $members.Child = @(foreach ($member in $held.Child) {
                                $sid = & $script:PreferenceLocalGroupValue -Node $member -Name 'sid'

                                if ($sid.ToUpperInvariant() -cnotin $Dead) {
                                    $member
                                }
                            })

                        if ($members.Child.Count -gt 0) {
                            $members
                        }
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

# Decision 552: the cleanup reason for a held groupSid=""; apply writes the item without it, as GPMC
# writes a typed name (Local Users and Groups probe stage 3), and a client treats the two alike.
$script:PreferenceLocalGroupBlankSidReason = (
    'groupSid is empty, which a client reads as a typed name; apply writes it as GPMC does, without groupSid')

# Every SID a Groups file's members name, for the snapshot's lookup: read leniently, since a GPO no
# definition manages is never refused for what its members hold.
$script:PreferenceLocalGroupSid = {
    [CmdletBinding()]
    param ([object]$Node)

    foreach ($child in @($Node.Child)) {
        if ($child.Name -ceq 'Member') {
            $sid = & $script:PreferenceLocalGroupValue -Node $child -Name 'sid'

            if ($sid -is [string] -and $sid -match $script:PreferenceLocalGroupSidPattern) {
                $sid.ToUpperInvariant()
            }
        }

        & $script:PreferenceLocalGroupSid -Node $child
    }
}

# Every SID a GPO definition's content declares as a local group member, for plan's lookup: read
# leniently, since load refuses what is malformed.
$script:PreferenceLocalGroupDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]

    foreach ($side in 'computer', 'user') {
        $block = $Content[$side]

        $preferences = if ($block -is $map) { $block['preferences'] } else { $null }
        $groups = if ($preferences -is $map) { @($preferences['localGroups']) } else { @() }

        foreach ($entry in $groups) {
            $members = @(if ($entry -is $map -and $entry['group'] -is $map) { $entry['group']['members'] })

            foreach ($member in $members) {
                $principal = if ($member -is $map) { $member['principal'] } else { $null }
                $sid = if ($principal -is $map) { $principal['sid'] } else { $null }

                if ($sid -is [string] -and $sid -match $script:PreferenceLocalGroupSidPattern) {
                    $sid.ToUpperInvariant()
                }
            }
        }
    }
}

# ADR-0009 rule 4 on a side's declared local groups: each member with a SID is named as the
# directory names it, and a dead one is refused, never stripped (rule 7).
$script:PreferenceLocalGroupCheck = {
    [CmdletBinding()]
    param ([object[]]$LocalGroup, [System.Collections.IDictionary]$NtAccountName, [string]$Part)

    foreach ($one in $LocalGroup) {
        $members = @(if ($null -ne $one.Group) { $one.Group['members'] })

        foreach ($member in $members) {
            if ($member.principal.Contains('sid')) {
                $sid = $member.principal['sid']

                if (-not $NtAccountName.Contains($sid)) {
                    $text = "No name lookup result for $sid"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:PreferenceTargetPrincipalAdr,
                        'group.no-lookup', $null)
                }

                $known = $NtAccountName[$sid]
                $where = "$Part[$($one.Position)] member $sid"

                if ([string]::IsNullOrEmpty($known)) {
                    $text = "$where resolves to no account; a declared SID is never removed silently"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:PreferenceTargetPrincipalAdr,
                        'group.sid-no-account', $null)
                }

                $declaredName = $member.principal['name']

                if (-not [string]::Equals($known, $declaredName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $text = "$where is named '$known', the declaration says '$declaredName'"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:PreferenceTargetPrincipalAdr,
                        'group.name-mismatch', $null)
                }
            }
        }
    }
}


function Get-PreferenceLocalGroup {
    <#
        .SYNOPSIS
            Reads the preference local groups a Groups preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceLocalGroup per Group item, in file order, its local users
            left out: Position (its place among the groups, from 1), Action (create, replace,
            update, delete), Image (the one GPMC writes for the action, whatever the item holds;
            decision 167), GroupName, GroupSid ('' when the name was typed, or the file holds
            groupSid=""; decisions 194, 552), Group (the group: block in its declared shape, null for
            a delete), DeadSid (the members stripped), Rewrite (the cleanup reason for a held
            groupSid="", or null), Description (decision 151), StopOnError, RunAsUser,
            RemoveWhenNotApplied, ApplyOnce, Target (from Get-PreferenceTarget) and Item, the
            GpoHammer.PreferenceItem it was read from (without the members stripped, and without an
            empty groupSid).

            The group: block holds renameTo (update alone), description, deleteAllMemberUsers,
            deleteAllMemberGroups, currentUser (the User side alone: add, remove or doNotConfigure;
            decision 195) and members, each { action, principal }, a principal { sid, name }, or
            { name } for a member stored with sid="".

            Only what the Local Users and Groups probe captured is read. Refused, Category Codec,
            naming the file and group: an attribute or child not captured; what Get-PreferenceTarget
            refuses; a hidden target (decision 143); an action not captured; no image; a Properties
            attribute GPMC does not write for the action, or one missing; userAction on the Computer
            side (decision 195), or not ADD or REMOVE; removeAccounts other than 0 (decision 197);
            a delete-all box not 0 or 1; a groupSid that is not empty or a SID; an empty groupName, or a name
            other than it; Members on a delete, empty, with attributes, or holding anything but
            Member elements; a member whose attributes are not name, action and sid, whose action is
            not ADD or REMOVE, whose sid is not empty or a SID, or whose name is empty; and what the
            Common tab refuses.

        .PARAMETER PreferenceFile
            A Groups preference file, from Get-PreferenceFile.

        .PARAMETER Side
            The side the file is on, Machine or User.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName. Given, each member with a SID is named as the
            directory names it, and one whose SID resolves to no account is stripped and listed in
            DeadSid (ADR-0009 rule 7); each target's group is named likewise, a dead one refused
            (project decision 145). A SID the map lacks is refused, Category Precondition. Left
            out, members and groups keep the names the file holds.

        .EXAMPLE
            $groups = @(Get-PreferenceLocalGroup -PreferenceFile $gpt.MachineGroupsXml -Side Machine)

            Reads the local groups a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceLocalGroup')]
    param (
        # The Groups preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

        # The side the file is on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # SID to name, from the adapter.
        [Parameter()]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $file = if ([string]::IsNullOrEmpty($PreferenceFile.Path)) {
            'Preference file'
        } else {
            "Preference file '$($PreferenceFile.Path)'"
        }

        if ($PreferenceFile.Type -cne $script:PreferenceLocalGroupType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a Groups file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceLocalGroupAdr,
                'group.wrong-file', $null)
        }

        $named = $PSBoundParameters.ContainsKey('NtAccountName')
        $position = 0

        foreach ($item in @($PreferenceFile.Item | Where-Object -FilterScript { $_.Kind -ceq 'Group' })) {
            $position++
            $groupWhere = "$file local group $position"
            $node = $item.Node
            $refuseItem = {
                param (
                    [Parameter(Mandatory)]
                    [string]$Code,

                    [string]$Text
                )

                throw [GpoHammerException]::new("$groupWhere $Text", 'Codec', $script:PreferenceLocalGroupAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceLocalGroupValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceLocalGroupAttribute) {
                    & $refuseItem -Code 'group.attribute' -Text (
                        "has attribute '$($attribute.Name)', which no local group captured has")
                }
            }

            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuseItem -Code 'group.no-image' -Text 'has no image; every local group captured has one'
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuseItem -Code 'group.element' -Text (
                        "holds a '$($child.Name)', which no local group captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuseItem -Code 'group.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every local group captured has one")
            }

            $held = $properties[0]
            $code = & $value -Of $held -Name 'action'
            $action = @($script:PreferenceLocalGroupAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $refuseItem -Code 'group.action' -Text "has action '$code', which is not C, R, U or D"
            }

            $action = $action[0]
            $sid = & $value -Of $held -Name 'groupSid'
            # Tracker P5: a client treats groupSid="" as no groupSid, which is what GPMC writes for a
            # typed name; read it so, and apply writes it without the attribute.
            $blankSid = $null -ne $sid -and $sid.Length -eq 0

            if ($blankSid) {
                $sid = $null
            }

            $userAction = & $value -Of $held -Name 'userAction'

            # Decision 195: the current user choice is the User side's alone.
            if ($null -ne $userAction -and $Side -ceq 'Machine') {
                & $refuseItem -Code 'group.current-user' -Text (
                    "has userAction '$userAction'; GPMC offers the current user on the User side alone")
            }

            $propertyArgs = @{
                Action        = $action.Name
                HasSid        = $null -ne $sid
                HasUserAction = $null -ne $userAction
            }
            $wanted = @(& $script:PreferenceLocalGroupProperty @propertyArgs)

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $wanted -and -not ($blankSid -and $attribute.Name -ceq 'groupSid')) {
                    & $refuseItem -Code 'group.attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which GPMC does not write for" +
                        " action $code")
                }
            }

            foreach ($name in $wanted) {
                if ($null -eq (& $value -Of $held -Name $name)) {
                    & $refuseItem -Code 'group.properties-missing' -Text (
                        "has no Properties attribute '$name'; GPMC writes it for action $code")
                }
            }

            # Decision 197: no control the probe found sets removeAccounts.
            $removeAccounts = & $value -Of $held -Name 'removeAccounts'

            if ($removeAccounts -cne '0') {
                & $refuseItem -Code 'group.remove-accounts' -Text (
                    "has removeAccounts '$removeAccounts'; GPMC writes 0, and no other value is captured")
            }

            if ($null -ne $sid -and $sid -cnotmatch $script:PreferenceLocalGroupSidPattern) {
                & $refuseItem -Code 'group.group-sid' -Text "has groupSid '$sid', which is not empty or a SID"
            }

            $groupName = & $value -Of $held -Name 'groupName'

            if ($groupName.Length -eq 0) {
                & $refuseItem -Code 'group.group-name' -Text 'has an empty groupName'
            }

            $itemName = & $value -Of $node -Name 'name'

            if ($itemName -cne $groupName) {
                & $refuseItem -Code 'group.group-name' -Text (
                    "has name '$itemName'; GPMC writes '$groupName', the group's name")
            }

            $memberNodes = @()
            $membersHeld = @($held.Child)

            foreach ($child in $membersHeld) {
                if ($child.Name -cne 'Members') {
                    & $refuseItem -Code 'group.element' -Text (
                        "holds a '$($child.Name)' in Properties, which GPMC does not write")
                }
            }

            if ($membersHeld.Count -gt 1) {
                & $refuseItem -Code 'group.members-count' -Text (
                    "has $($membersHeld.Count) Members elements; GPMC writes one")
            }

            if ($membersHeld.Count -eq 1) {
                if ($action.Name -ceq 'delete') {
                    & $refuseItem -Code 'group.members-delete' -Text (
                        'has Members for action D; GPMC greys them out for a delete')
                }

                if (@($membersHeld[0].Attribute).Count -gt 0) {
                    & $refuseItem -Code 'group.members-shape' -Text (
                        'has a Members element with attributes, which none captured has')
                }

                $memberNodes = @($membersHeld[0].Child)

                if ($memberNodes.Count -eq 0) {
                    & $refuseItem -Code 'group.members-shape' -Text (
                        'has an empty Members element; GPMC writes none for a group with no members')
                }
            }

            $members = [System.Collections.Generic.List[object]]::new()
            $dead = [System.Collections.Generic.List[string]]::new()
            $index = 0

            foreach ($member in $memberNodes) {
                $index++

                if ($member.Name -cne 'Member') {
                    & $refuseItem -Code 'group.element' -Text (
                        "holds a '$($member.Name)' in Members, which GPMC does not write")
                }

                $names = @($member.Attribute | ForEach-Object -Process { $_.Name })

                $shaped = ($names -join ' ') -ceq 'name action sid'

                if (-not $shaped -or @($member.Child).Count -gt 0 -or $null -ne $member.Text) {
                    & $refuseItem -Code 'group.members-shape' -Text (
                        "member $index is not written as GPMC writes one: name, action and sid")
                }

                $memberAction = & $value -Of $member -Name 'action'
                $declared = @($script:PreferenceLocalGroupMemberAction.Keys | Where-Object -FilterScript {
                        $script:PreferenceLocalGroupMemberAction[$_] -ceq $memberAction
                    })

                if ($declared.Count -eq 0) {
                    & $refuseItem -Code 'group.member-action' -Text (
                        "member $index has action '$memberAction', which is not ADD or REMOVE")
                }

                $memberSid = & $value -Of $member -Name 'sid'
                $memberName = & $value -Of $member -Name 'name'

                if ($memberSid.Length -gt 0 -and $memberSid -cnotmatch $script:PreferenceLocalGroupSidPattern) {
                    & $refuseItem -Code 'group.member-sid' -Text (
                        "member $index has sid '$memberSid', which is not a SID")
                }

                if ($memberName.Length -eq 0) {
                    & $refuseItem -Code 'group.member-name' -Text "member $index has an empty name"
                }

                # ADR-0009 rules 4 and 7: named as the directory names it; a dead SID is stripped.
                if ($named -and $memberSid.Length -gt 0) {
                    $key = $memberSid.ToUpperInvariant()

                    if (-not $NtAccountName.Contains($key)) {
                        $text = "No name lookup result for $key"
                        $adr = $script:PreferenceTargetPrincipalAdr
                        throw [GpoHammerException]::new($text, 'Precondition', $adr, 'group.no-lookup', $null)
                    }

                    $memberName = $NtAccountName[$key]

                    if ([string]::IsNullOrEmpty($memberName)) {
                        $dead.Add($key)
                        continue
                    }
                }

                $memberArgs = @{ Action = $declared[0]; Sid = $memberSid; Name = $memberName }
                $members.Add((& $script:PreferenceLocalGroupMember @memberArgs))
            }

            $flags = @{}

            foreach ($name in 'deleteAllUsers', 'deleteAllGroups') {
                $written = & $value -Of $held -Name $name

                if ($null -ne $written -and $written -cnotin '0', '1') {
                    & $refuseItem -Code 'group.flag' -Text "has $name '$written', which is not 0 or 1"
                }

                $flags[$name] = $written -ceq '1'
            }

            $block = $null

            if ($action.Name -cne 'delete') {
                $block = [ordered]@{}

                if ($action.Name -ceq 'update') {
                    $block.renameTo = & $value -Of $held -Name 'newName'
                }

                $block.description = & $value -Of $held -Name 'description'
                $block.deleteAllMemberUsers = $flags['deleteAllUsers']
                $block.deleteAllMemberGroups = $flags['deleteAllGroups']

                if ($Side -ceq 'User') {
                    $current = @($script:PreferenceLocalGroupCurrentUser.Keys | Where-Object -FilterScript {
                            $script:PreferenceLocalGroupCurrentUser[$_] -ceq $userAction
                        })

                    if ($current.Count -eq 0) {
                        & $refuseItem -Code 'group.user-action' -Text (
                            "has userAction '$userAction', which is not ADD or REMOVE")
                    }

                    $block.currentUser = $current[0]
                }

                $block.members = $members.ToArray()
            }

            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $groupWhere
                Type   = 'Local Users and Groups'
                Refuse = $refuseItem
            }

            if ($named) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs
            $field['Action'] = $action.Name
            $field['GroupName'] = $groupName
            $field['GroupSid'] = if ($null -eq $sid) { '' } else { $sid }
            $field['Group'] = $block
            $field['DeadSid'] = $dead.ToArray()

            $kept = $item

            if ($dead.Count -gt 0) {
                $kept = & $script:PreferenceLocalGroupStripped -Item $kept -Dead $dead.ToArray()
            }

            if ($blankSid) {
                $field['Rewrite'] = $script:PreferenceLocalGroupBlankSidReason
                $kept = & $script:PreferenceFileEngineDropped -Item $kept -Name 'groupSid'
            }

            & $script:PreferenceLocalGroupNew -Position $position -Field $field -Item $kept
        }
    }
}


function New-PreferenceLocalGroup {
    <#
        .SYNOPSIS
            Builds one preference local group from its declaration in <side>.preferences.localGroups.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceLocalGroup, in the shape Get-PreferenceLocalGroup reads,
            Item null. The declaration is in GPMC's words (project decisions 192-197): action,
            groupName, groupSid ('' for a typed name), group (absent on a delete), options and
            targets, and description if it has one (decision 151). The group: block states
            description, deleteAllMemberUsers, deleteAllMemberGroups and members; renameTo on an
            update alone; and currentUser on the User side alone.

            Refused, Category Schema, naming its place: a field not listed, or one missing; an
            action not listed; a groupName that is not text or is empty; a groupSid that is not ''
            or a SID; a group: block on a delete, or none on another action; renameTo on any action
            but update; currentUser on the Computer side (decision 195), or not add, remove or
            doNotConfigure; a description or renameTo that is not text; a box that is not true or
            false; members that are not a list; a member that is not { action, principal }, whose
            action is not add or remove, or whose principal is not { sid, name } or { name } with a
            name and a SID; and what the Common tab refuses.

        .PARAMETER Content
            One local group's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $group = New-PreferenceLocalGroup -Content $items[0] -Position 1 -Side Machine

            Builds the first local group declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceLocalGroup')]
    param (
        # One local group's declaration.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Its place in the list, from 1.
        [Parameter(Mandatory)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$Position,

        # The side it is declared on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side
    )

    process {
        $part = $script:PreferenceLocalGroupPart[$Side]
        $groupAt = "$part[$Position]"
        $declaredRefuse = {
            param ([string]$Text)

            throw [GpoHammerException]::new("$groupAt $Text", 'Schema', $script:PreferenceLocalGroupAdr,
                'group.declared', $null)
        }
        $map = [System.Collections.IDictionary]

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceLocalGroupField) {
                & $declaredRefuse -Text "has field '$key', which a local group does not have"
            }
        }

        foreach ($name in 'action', 'groupName', 'groupSid', 'options', 'targets') {
            if (-not $Content.Contains($name)) {
                & $declaredRefuse -Text "has no $name; every local group states it"
            }
        }

        $action = $Content['action']

        if ($action -cnotin @($script:PreferenceLocalGroupAction.Name)) {
            & $declaredRefuse -Text "has action '$action', which is not create, replace, update or delete"
        }

        $groupName = $Content['groupName']

        if ($groupName -isnot [string] -or $groupName.Length -eq 0) {
            & $declaredRefuse -Text "has groupName '$groupName', which is not a name"
        }

        $groupSid = $Content['groupSid']

        if ($groupSid -isnot [string] -or ($groupSid.Length -gt 0 -and
                $groupSid -cnotmatch $script:PreferenceLocalGroupSidPattern)) {
            $text = "has groupSid '$groupSid', which is not '' or a SID"
            & $declaredRefuse -Text $text
        }

        $block = $null

        # Decision 197: GPMC greys every field of a delete, which declares no group: block.
        if ($action -ceq 'delete') {
            if ($Content.Contains('group')) {
                & $declaredRefuse -Text 'has a group: block; GPMC greys every field for a delete'
            }
        } else {
            $given = $Content['group']

            if ($given -isnot $map) {
                & $declaredRefuse -Text "has no group: block; a local group with action $action states one"
            }

            foreach ($key in $given.Keys) {
                if ([string]$key -cnotin $script:PreferenceLocalGroupGroupField) {
                    & $declaredRefuse -Text "has group.$key, which a local group does not have"
                }
            }

            $wanted = [System.Collections.Generic.List[string]]::new()

            if ($action -ceq 'update') {
                $wanted.Add('renameTo')
            }

            $wanted.AddRange([string[]]@('description', 'deleteAllMemberUsers', 'deleteAllMemberGroups'))

            if ($Side -ceq 'User') {
                $wanted.Add('currentUser')
            }

            $wanted.Add('members')

            if ($given.Contains('renameTo') -and $action -cne 'update') {
                & $declaredRefuse -Text "has group.renameTo; GPMC greys Rename to for action $action"
            }

            if ($given.Contains('currentUser') -and $Side -ceq 'Machine') {
                & $declaredRefuse -Text (
                    'has group.currentUser; GPMC offers the current user on the User side alone')
            }

            $block = [ordered]@{}

            foreach ($name in $wanted) {
                if (-not $given.Contains($name)) {
                    & $declaredRefuse -Text "has no group.$name; a local group with action $action states it"
                }

                $field = $given[$name]

                if ($name -cin 'renameTo', 'description' -and $field -isnot [string]) {
                    & $declaredRefuse -Text "has group.$name '$field', which is not text"
                }

                if ($name -clike 'deleteAll*' -and $field -isnot [bool]) {
                    & $declaredRefuse -Text "has group.$name '$field', which is not true or false"
                }

                if ($name -ceq 'currentUser' -and $field -cnotin @($script:PreferenceLocalGroupCurrentUser.Keys)) {
                    & $declaredRefuse -Text (
                        "has group.currentUser '$field', which is not add, remove or doNotConfigure")
                }

                $block[$name] = $field
            }

            $listed = $given['members']

            if ($listed -is [string] -or $listed -isnot [System.Collections.IEnumerable]) {
                & $declaredRefuse -Text 'has group.members that are not a list'
            }

            $index = 0
            $block['members'] = @(foreach ($member in $listed) {
                    $index++
                    $memberAt = "has group.members[$index]"

                    if ($member -isnot $map -or $member.Count -ne 2 -or -not $member.Contains('action') -or
                        -not $member.Contains('principal')) {
                        & $declaredRefuse -Text "$memberAt, which is not { action, principal }"
                    }

                    if ($member['action'] -cnotin @($script:PreferenceLocalGroupMemberAction.Keys)) {
                        & $declaredRefuse -Text (
                            "$memberAt with action '$($member['action'])', which is not add or remove")
                    }

                    $principal = $member['principal']
                    $shape = $principal -is $map -and $principal.Contains('name') -and
                    ($principal.Count -eq 1 -or ($principal.Count -eq 2 -and $principal.Contains('sid')))

                    if (-not $shape -or $principal['name'] -isnot [string] -or $principal['name'].Length -eq 0) {
                        & $declaredRefuse -Text "$memberAt with a principal that is not { sid, name } or { name }"
                    }

                    $memberSid = ''

                    if ($principal.Contains('sid')) {
                        $memberSid = $principal['sid']

                        $pattern = $script:PreferenceLocalGroupSidPattern

                        if ($memberSid -isnot [string] -or $memberSid -cnotmatch $pattern) {
                            & $declaredRefuse -Text "$memberAt with sid '$memberSid', which is not a SID"
                        }
                    }

                    $memberArgs = @{ Action = $member['action']; Sid = $memberSid; Name = $principal['name'] }
                    & $script:PreferenceLocalGroupMember @memberArgs
                })
        }

        $field = [ordered]@{ Action = $action; GroupName = $groupName; GroupSid = $groupSid; Group = $block }
        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = $groupAt
            Refuse  = $declaredRefuse
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        & $script:PreferenceLocalGroupNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceLocalGroup {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference local groups with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.localGroups or
            user.preferences.localGroups, for each local group not paired, in the order of the
            merged list: Remove for a held one, Current the item, and Add for a declared one,
            Desired the item; and a Change for a pair whose held image GPMC would not write, or
            whose read stripped a dead SID, with that cleanup (decision 167, ADR-0009 rule 7).
            Subject is the group's name and its position in its own list. No item carries a note
            (decision 133). An item changed in one field is one Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's local groups on that side, from Get-PreferenceLocalGroup.

        .PARAMETER Desired
            The definition's local groups on that side, from New-PreferenceLocalGroup.

        .EXAMPLE
            Compare-PreferenceLocalGroup -Gpo 'workstations' -Side Machine -Current $held -Desired $declared

            Emits the local groups apply adds and removes on the Computer side.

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

        # The side compared.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The GPO's local groups on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalGroup')]
        [object[]]$Current,

        # The definition's local groups on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalGroup')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceLocalGroupMeaning -LocalGroup $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceLocalGroupSubject -LocalGroup $one
            }
        }
        $part = $script:PreferenceLocalGroupPart[$Side]
        $driftArgs = @{
            Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $part }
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
