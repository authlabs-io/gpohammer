# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference registry collections - PRD-0010, ADR-0011, project decision 529.
#
# A Registry preference file may hold Collection elements at its top level, each a named group of
# registry items with its own Common tab. The codec (Get-PreferenceFile) reads each as a
# GpoHammer.PreferenceCollection and gives each of its items the collection's name; this layer reads
# a collection's settings into one GpoHammer.PreferenceRegistryCollection. Only what Registry probe 03
# captured is accepted; anything else is refused by name (docs/reference/live-probes.md, "Registry
# probe 03: collections"). Targets and the rest of the Common tab are read as an item's are (the
# engine's PreferenceFile.ps1).

$script:PreferenceRegistryCollectionAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceRegistryCollectionType = 'Registry'
$script:PreferenceRegistryCollectionPart = @{
    Machine = 'computer.preferences.registryCollections'
    User    = 'user.preferences.registryCollections'
}
# The Collection element's attributes captured, in the order GPMC's first Properties save writes them.
$script:PreferenceRegistryCollectionAttribute = @(
    'clsid', 'name', 'status', 'disabled', 'desc', 'userContext', 'bypassErrors', 'changed', 'uid'
)

# An attribute's value as written, or $null when the node has none.
$script:PreferenceRegistryCollectionValue = {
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

# One registry collection, in the shape the read gives.
$script:PreferenceRegistryCollectionNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Collection)

    [pscustomobject]@{
        PSTypeName  = 'GpoHammer.PreferenceRegistryCollection'
        Position    = $Position
        Path        = [string[]]@(if ($null -ne $Field['Path']) { $Field['Path'] })
        Name        = $Field['Name']
        HeldName    = $Field['HeldName']
        Cleanup     = $Field['Cleanup']
        Disabled    = $Field['Disabled']
        StopOnError = $Field['StopOnError']
        RunAsUser   = $Field['RunAsUser']
        Description = $Field['Description']
        Target      = $Field['Target']
        Collection  = $Collection
    }
}

# What a registry collection means: every setting but its place in the file, its targets by what
# they mean, so two are equal exactly when they mean the same.
$script:PreferenceRegistryCollectionMeaning = {
    [CmdletBinding()]
    param ([object]$RegistryCollection)

    $fields = [ordered]@{}
    $fields['Path'] = [string[]]@($RegistryCollection.Path)

    foreach ($name in 'Name', 'Disabled', 'StopOnError', 'RunAsUser', 'Description') {
        $fields[$name] = $RegistryCollection.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $RegistryCollection.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# A declared collection's fields, and its two options (decisions 529, 531).
$script:PreferenceRegistryCollectionField = @(
    'collection', 'name', 'disabled', 'options', 'description', 'preferenceTargets', 'targets'
)
$script:PreferenceRegistryCollectionOption = @('stopOnError', 'runAsUser')

# A new Collection element for a declared registry collection, as GPMC's first save of its Properties
# writes it (Registry probe 03, stage 09): its attributes in the captured order, disabled only when
# disabled, the Common tab's through the shared writer, then changed and uid; Filters as its first
# child. The caller writes its items inside it.
$script:PreferenceRegistryCollectionNode = {
    [CmdletBinding()]
    param ([object]$RegistryCollection, [string]$Uid, [string]$Changed)

    $kind = @($script:PreferenceFileData.types | Where-Object -FilterScript {
            $_.type -ceq $script:PreferenceRegistryCollectionType
        })[0].collection
    $clsid = $kind.clsid
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }

    $attributes = [System.Collections.Generic.List[object]]::new()
    $attributes.Add((& $attribute -Name 'clsid' -Value $clsid))
    $attributes.Add((& $attribute -Name 'name' -Value $RegistryCollection.Name))

    if ($RegistryCollection.Disabled) {
        $attributes.Add((& $attribute -Name 'disabled' -Value '1'))
    }

    $common = [pscustomobject]@{
        Description          = $RegistryCollection.Description
        RunAsUser            = $RegistryCollection.RunAsUser
        RemoveWhenNotApplied = $false
        StopOnError          = $RegistryCollection.StopOnError
    }

    foreach ($written in @(& $script:PreferenceFileEngineCommonAttribute -Item $common)) {
        $attributes.Add($written)
    }

    $attributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $attributes.Add((& $attribute -Name 'uid' -Value $Uid))

    # A collection has no apply once, so its Filters never take the id.
    $filters = & $script:PreferenceTargetFilters -ItemTarget $RegistryCollection.Target -RunOnceId $null

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceCollection'
        Position   = $RegistryCollection.Position
        Name       = $RegistryCollection.Name
        Key        = $RegistryCollection.Name
        Path       = [string[]]@($RegistryCollection.Path)
        Clsid      = $clsid
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = [pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = $kind.element
            Attribute  = $attributes.ToArray()
            Text       = $null
            Child      = @(if ($null -ne $filters) { $filters })
        }
    }
}


function Get-PreferenceRegistryCollection {
    <#
        .SYNOPSIS
            Reads the preference registry collections a Registry preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceRegistryCollection per collection the file holds, at every
            depth, in file order: Position (among its siblings), Path (the key path of its parent),
            Name (its key: the name as written, or for the second and later of one name, that name
            with (2), (3) and so on), HeldName (the name as written), Cleanup (text saying the name
            changes when HeldName differs from Name, else null), Disabled, StopOnError, RunAsUser,
            Description, Target (from
            Get-PreferenceTarget) and Collection, the GpoHammer.PreferenceCollection it was read
            from. A collection written by GPMC's first save of its Properties has the settings the
            Common tab shows: Stop on error (bypassErrors 0), Run in logged-on user's context
            (userContext 1, User side only), description and targeting.

            Only what Registry probe 03 captured is read. Refused, Category Codec, naming the file
            and collection: an attribute not captured; userContext on the Computer side, where GPMC
            greys it out; disabled other than 1; what Get-PreferenceTarget refuses; a hidden target;
            an apply-once target, which a collection does not have; and userContext or bypassErrors
            written other than as captured.

        .PARAMETER PreferenceFile
            A Registry preference file, from Get-PreferenceFile.

        .PARAMETER Side
            The side the file is on, Machine or User.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped. Left out, groups keep the names the file holds.

        .EXAMPLE
            $read = @{ PreferenceFile = $gpt.MachineRegistryXml; Side = 'Machine' }
            $collections = @(Get-PreferenceRegistryCollection @read)

            Reads the registry collections a GPO's Computer side holds.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceRegistryCollection')]
    param (
        # The Registry preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

        # The side the file is on.
        [Parameter(Mandatory)]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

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

        if ($PreferenceFile.Type -cne $script:PreferenceRegistryCollectionType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a Registry file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceRegistryCollectionAdr,
                'regcollection.wrong-file', $null)
        }

        foreach ($held in @($PreferenceFile.PSObject.Properties['Collection']?.Value)) {
            if ($null -eq $held) {
                continue
            }

            $keyPath = @($held.Path) + $held.Key
            $where = "$file registry collection $($held.Position)"

            if (@($held.Path).Count -gt 0) {
                $where = "$file registry collection '$($keyPath -join ' / ')'"
            }

            $node = $held.Node
            $refuseItem = {
                param (
                    [Parameter(Mandatory)]
                    [string]$Code,

                    [string]$Text
                )

                throw [GpoHammerException]::new("$where $Text", 'Codec', $script:PreferenceRegistryCollectionAdr,
                    $Code, $null)
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceRegistryCollectionAttribute) {
                    & $refuseItem -Code 'regcollection.attribute' -Text (
                        "has attribute '$($attribute.Name)', which no registry collection captured has")
                }
            }

            $disabled = & $script:PreferenceRegistryCollectionValue -Node $node -Name 'disabled'

            if ($null -ne $disabled -and $disabled -cnotin '0', '1') {
                & $refuseItem -Code 'regcollection.disabled' -Text (
                    "has disabled '$disabled'; only 0 or 1 is captured, and absent for enabled")
            }

            $userContext = & $script:PreferenceRegistryCollectionValue -Node $node -Name 'userContext'

            if ($null -ne $userContext -and $Side -ceq 'Machine') {
                & $refuseItem -Code 'regcollection.user-context' -Text (
                    'has userContext on the Computer side; GPMC greys out Run in logged-on' +
                    " user's context there")
            }

            $commonArgs = @{
                Node   = $node
                Action = 'update'
                Where  = $where
                Type   = $script:PreferenceRegistryCollectionType
                Refuse = $refuseItem
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs

            if ($field['ApplyOnce']) {
                & $refuseItem -Code 'regcollection.apply-once' -Text (
                    'has an apply-once target, which a registry collection does not have')
            }

            $field['Name'] = $held.Key
            $field['HeldName'] = $held.Name
            $field['Path'] = [string[]]@($held.Path)
            $field['Cleanup'] = $null

            if (-not [string]::Equals($held.Name, $held.Key, [System.StringComparison]::Ordinal)) {
                $field['Cleanup'] = ("two collections here are named '$($held.Name)': " +
                    "this one becomes '$($held.Key)'")
            }

            $field['Disabled'] = $disabled -ceq '1'

            & $script:PreferenceRegistryCollectionNew -Position $held.Position -Field $field -Collection $held
        }
    }
}


function New-PreferenceRegistryCollection {
    <#
        .SYNOPSIS
            Builds one preference registry collection from its declaration in
            <side>.preferences.registryCollections.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceRegistryCollection, in the shape
            Get-PreferenceRegistryCollection reads, Collection null. The declaration is in GPMC's
            words (project decisions 529, 531): name; and, each left out at GPMC's default,
            collection (the path of the names of the collection it sits in, outermost first; none
            at the top, its Path), disabled (false), options stopOnError and runAsUser (each
            false), description (none), preferenceTargets and targets (none). The registry items
            and collections in it name its path in their collection field.

            Refused, Category Schema, naming its place: a field not listed; no name, or a name that
            is not text or is empty; a collection that is not a list of names, or that holds an
            empty name; disabled or an option that is not true or false; options that are not a
            map, or an option not listed; runAsUser on the Computer side, where GPMC greys it out;
            and what the Common tab refuses (a description that is not text, targets
            ConvertFrom-PreferenceTarget refuses). Two collections of one path, and a collection or
            item naming a path its side does not declare, are refused with the definition.

        .PARAMETER Content
            One registry collection's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $collection = New-PreferenceRegistryCollection -Content $collections[0] -Position 1 -Side User

            Builds the first registry collection declared on the User side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceRegistryCollection')]
    param (
        # One registry collection's declaration.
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
        $collectionPart = $script:PreferenceRegistryCollectionPart[$Side]
        $declaredRefuse = {
            param ([string]$Text)

            $at = "$collectionPart[$Position]"
            throw [GpoHammerException]::new("$at $Text", 'Schema', $script:PreferenceRegistryCollectionAdr,
                'regcollection.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceRegistryCollectionField) {
                & $declaredRefuse -Text "has field '$key', which a registry collection does not have"
            }
        }

        if (-not $Content.Contains('name')) {
            & $declaredRefuse -Text 'has no name; every registry collection states it'
        }

        $name = $Content['name']

        if ($name -isnot [string] -or $name.Length -eq 0) {
            & $declaredRefuse -Text "has name '$name', which is not a name"
        }

        $disabled = $false

        if ($Content.Contains('disabled')) {
            $disabled = $Content['disabled']

            if ($disabled -isnot [bool]) {
                & $declaredRefuse -Text "has disabled '$disabled', which is not true or false"
            }
        }

        # Every option a collection has not is off, so the shared Common tab reads it as an item's.
        $options = [ordered]@{
            stopOnError = $false; runAsUser = $false; removeWhenNotApplied = $false; applyOnce = $false
        }

        if ($Content.Contains('options')) {
            $declared = $Content['options']

            if ($declared -isnot [System.Collections.IDictionary]) {
                & $declaredRefuse -Text 'has options that are not a map'
            }

            foreach ($key in $declared.Keys) {
                if ([string]$key -cnotin $script:PreferenceRegistryCollectionOption) {
                    & $declaredRefuse -Text "has option '$key', which a registry collection does not have"
                }

                if ($declared[$key] -isnot [bool]) {
                    & $declaredRefuse -Text "has option $key '$($declared[$key])', which is not true or false"
                }

                $options[[string]$key] = $declared[$key]
            }
        }

        if ($options['runAsUser'] -and $Side -ceq 'Machine') {
            & $declaredRefuse -Text ('has option runAsUser on the Computer side; GPMC greys out Run in logged-on' +
                " user's context there")
        }

        $common = [ordered]@{ options = $options; targets = '' }

        foreach ($key in 'description', 'preferenceTargets', 'targets') {
            if ($Content.Contains($key)) {
                $common[$key] = $Content[$key]
            }
        }

        $commonArgs = @{
            Content = $common
            Action  = 'update'
            Where   = "$collectionPart[$Position]"
            Refuse  = $declaredRefuse
        }
        $field = & $script:PreferenceFileEngineDeclaredCommon @commonArgs
        $field['Name'] = $name
        $field['Disabled'] = $disabled
        $field['Path'] = [string[]]@()

        # Decision 531: the collection it sits in, as the path of its names, outermost first.
        if ($Content.Contains('collection')) {
            $parent = $Content['collection']
            $shown = "'" + (@($parent) -join "', '") + "'"
            $isPath = $parent -is [System.Collections.IList] -and $parent.Count -gt 0

            foreach ($parentName in @(if ($isPath) { $parent })) {
                if ($parentName -isnot [string] -or $parentName.Length -eq 0) {
                    $isPath = $false
                }
            }

            if (-not $isPath) {
                & $declaredRefuse -Text "has collection $shown, which is not a list of collection names"
            }

            $field['Path'] = [string[]]@($parent)
        }

        & $script:PreferenceRegistryCollectionNew -Position $Position -Field $field -Collection $null
    }
}


function Compare-PreferenceRegistryCollection {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference registry collections with its definition's, as
            drift items.

        .DESCRIPTION
            Pairs the two lists by key path, the parent's path then the name, so a collection's place
            in the file is no drift. Emits a GpoHammer.DriftItem, Part
            computer.preferences.registryCollections or user.preferences.registryCollections, Subject
            the key path joined with ' / ': a Remove for each held collection no declared one names, in
            held order, then, in declared order, an Add for a declared collection the GPO does not
            hold, or one Change for each of Name (a held collection whose name a sibling shares, with
            its Cleanup text), Disabled, StopOnError, RunAsUser, Description and Target in which a
            paired pair differ, its Note naming the field. A rename or move is a Remove and an Add.
            Current and Desired are the two collections. An item moving between collections shows in
            Compare-PreferenceRegistryItem, as its meaning holds its collection, so it is not shown
            here.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's registry collections on that side, from Get-PreferenceRegistryCollection.

        .PARAMETER Desired
            The definition's registry collections on that side, from New-PreferenceRegistryCollection.

        .EXAMPLE
            $compare = @{ Gpo = 'tier0-dc'; Side = 'Machine'; Current = $held; Desired = $declared }
            Compare-PreferenceRegistryCollection @compare

            Emits the registry collection changes apply makes on the Computer side.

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

        # The GPO's registry collections on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryCollection')]
        [object[]]$Current,

        # The definition's registry collections on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceRegistryCollection')]
        [object[]]$Desired
    )

    process {
        $where = @{
            Kind       = 'gpo'
            Definition = $Gpo
            Part       = $script:PreferenceRegistryCollectionPart[$Side]
        }
        # Decision 531: a collection is its key path (its parent's path, then its name), compared ordinally.
        $heldByPath = [System.Collections.Generic.Dictionary[string, object]]::new(
            [System.StringComparer]::Ordinal)
        $wantedByPath = [System.Collections.Generic.Dictionary[string, object]]::new(
            [System.StringComparer]::Ordinal)
        $pathText = $script:PreferenceFilePathText

        foreach ($one in $Current) {
            $heldByPath[(& $pathText -Part (@($one.Path) + $one.Name))] = $one
        }

        foreach ($one in $Desired) {
            $wantedByPath[(& $pathText -Part (@($one.Path) + $one.Name))] = $one
        }

        foreach ($one in $Current) {
            if (-not $wantedByPath.ContainsKey((& $pathText -Part (@($one.Path) + $one.Name)))) {
                $subject = (@($one.Path) + $one.Name) -join ' / '
                New-DriftItem @where -Subject $subject -Action Remove -Current $one -Desired $null
            }
        }

        foreach ($one in $Desired) {
            $subject = (@($one.Path) + $one.Name) -join ' / '
            $pathKey = & $pathText -Part (@($one.Path) + $one.Name)

            if (-not $heldByPath.ContainsKey($pathKey)) {
                New-DriftItem @where -Subject $subject -Action Add -Current $null -Desired $one

                continue
            }

            $held = $heldByPath[$pathKey]
            $heldCleanup = $held.PSObject.Properties['Cleanup']?.Value

            # A held name a sibling shares: apply writes the key, so the plan lists the rename.
            if (-not [string]::IsNullOrEmpty($heldCleanup)) {
                $changeArgs = @{ Current = $held; Desired = $one; Note = 'Name differs'; Cleanup = $heldCleanup }
                New-DriftItem @where -Subject $subject -Action Change @changeArgs
            }

            foreach ($field in 'Disabled', 'StopOnError', 'RunAsUser', 'Description') {
                if ("$($held.$field)" -cne "$($one.$field)") {
                    $changeArgs = @{ Current = $held; Desired = $one; Note = "$field differs" }
                    New-DriftItem @where -Subject $subject -Action Change @changeArgs
                }
            }

            $heldTarget = & $script:PreferenceTargetMeaning -ItemTarget $held.Target
            $wantedTarget = & $script:PreferenceTargetMeaning -ItemTarget $one.Target

            if ($heldTarget -cne $wantedTarget) {
                $changeArgs = @{ Current = $held; Desired = $one; Note = 'Target differs' }
                New-DriftItem @where -Subject $subject -Action Change @changeArgs
            }
        }
    }
}
