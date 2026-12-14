# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference managed folders - PRD-0011, ADR-0011, project decisions 154-156.
#
# The Folders preference type's layer over the preference file codec. A Folder item held in a
# Folders file (its attributes and its Properties element) and one declared in
# <side>.preferences.folders, in GPMC's words, both become one GpoHammer.PreferenceManagedFolder, so
# the two compare directly. Only what the Folders probe captured is accepted; anything else is
# refused by name (docs/reference/live-probes.md, Folders probe). Targets, apply once and the rest of
# the Common tab are shared with every type (the engine's PreferenceFile.ps1).
#
# Fields GPMC greys out are left out (decision 156): the delete options exist on replace and delete
# alone, and a delete has no attributes; what GPMC still writes for them is checked as 0 or 1 and
# ignored. The path compares exactly, and a declared one with whitespace at an edge is refused
# (decision 154).

$script:PreferenceManagedFolderAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceManagedFolderType = 'Folders'
$script:PreferenceManagedFolderPart = @{
    Machine = 'computer.preferences.folders'
    User    = 'user.preferences.folders'
}
# Each action: the declared word, Properties' action, and the image GPMC gives it (Folders probe).
$script:PreferenceManagedFolderAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0' }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1' }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2' }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3' }
)
# The Folder element's attributes: those captured, and the Common tab's, as every other type has.
$script:PreferenceManagedFolderAttribute = @(
    'clsid', 'name', 'status', 'image', 'changed', 'uid', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
# Each delete option, declared in GPMC's words, and the attribute it is written as, in the order
# GPMC writes them (decision 156).
$script:PreferenceManagedFolderDeleteOption = [ordered]@{
    deleteThisFolderIfEmptied                      = 'deleteFolder'
    recursivelyDeleteAllSubfoldersIfEmptied        = 'deleteSubFolders'
    deleteAllFilesInTheFolders                     = 'deleteFiles'
    allowDeletionOfReadOnlyFilesFolders            = 'deleteReadOnly'
    ignoreErrorsForFilesFoldersThatCannotBeDeleted = 'deleteIgnoreErrors'
}
# Properties' attributes, in the order GPMC writes them; the delete options are written for
# replace and delete alone.
$script:PreferenceManagedFolderProperty = @(
    @('action', 'path') + @($script:PreferenceManagedFolderDeleteOption.Values) +
    @('readOnly', 'archive', 'hidden')
)
# What GPMC writes for a delete's greyed attributes (Folders probe, item probe-d).
$script:PreferenceManagedFolderDeleteFlag = [ordered]@{ readOnly = '0'; archive = '1'; hidden = '0' }
$script:PreferenceManagedFolderField = @(
    @('action', 'path') + @($script:PreferenceManagedFolderDeleteOption.Keys) +
    @('readOnly', 'hidden', 'archive', 'disabled', 'description', 'options', 'preferenceTargets',
        'targets')
)

# An attribute's value as written, or $null when the node has none.
$script:PreferenceManagedFolderValue = {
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

# The last part of a path: the name and status GPMC gives an item.
$script:PreferenceManagedFolderLeaf = {
    [CmdletBinding()]
    param ([string]$Path)

    @($Path -split '\\')[-1]
}

# A field's property name: the declared key with its first letter in upper case.
$script:PreferenceManagedFolderKey = {
    [CmdletBinding()]
    param ([string]$Name)

    $Name.Substring(0, 1).ToUpperInvariant() + $Name.Substring(1)
}

# One managed folder, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167).
$script:PreferenceManagedFolderNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceManagedFolderAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image
    $folder = [ordered]@{
        PSTypeName = 'GpoHammer.PreferenceManagedFolder'
        Position   = $Position
        Action     = $Field['Action']
        Image      = $image
        Path       = $Field['Path']
    }

    foreach ($name in $script:PreferenceManagedFolderDeleteOption.Keys) {
        $key = & $script:PreferenceManagedFolderKey -Name $name
        $folder[$key] = $Field[$key]
    }

    foreach ($key in 'ReadOnly', 'Hidden', 'Archive', 'Description', 'StopOnError', 'RunAsUser',
        'RemoveWhenNotApplied', 'ApplyOnce', 'Target') {
        $folder[$key] = $Field[$key]
    }

    $folder['Disabled'] = [bool]$Field['Disabled']
    $folder['Rewrite'] = $Field['Rewrite']
    $folder['Item'] = $Item
    [pscustomobject]$folder
}

# What a managed folder means: every field, the path exactly (decision 154), its targets by what
# they mean, so two are equal exactly when they mean the same. Image is not a field: it follows the
# action.
$script:PreferenceManagedFolderMeaning = {
    [CmdletBinding()]
    param ([object]$ManagedFolder)

    $fields = [ordered]@{ Action = $ManagedFolder.Action; Path = $ManagedFolder.Path }

    foreach ($name in $script:PreferenceManagedFolderDeleteOption.Keys) {
        $key = & $script:PreferenceManagedFolderKey -Name $name
        $fields[$key] = $ManagedFolder.$key
    }

    foreach ($name in 'ReadOnly', 'Hidden', 'Archive', 'Description', 'StopOnError', 'RunAsUser',
        'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $ManagedFolder.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $ManagedFolder.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a managed folder: its path and its position.
$script:PreferenceManagedFolderSubject = {
    [CmdletBinding()]
    param ([object]$ManagedFolder)

    "$($ManagedFolder.Path) at $($ManagedFolder.Position)"
}

# A new Folder item for a declared managed folder, stamped as GPMC stamps an item it saves.
$script:PreferenceManagedFolderNode = {
    [CmdletBinding()]
    param ([object]$ManagedFolder, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceManagedFolderType
            })[0].items)[0]
    $action = @($script:PreferenceManagedFolderAction | Where-Object -FilterScript {
            $_.Name -ceq $ManagedFolder.Action
        })[0]
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    $bit = {
        param ([object]$Flag)

        if ($Flag) { '1' } else { '0' }
    }

    $name = & $script:PreferenceManagedFolderLeaf -Path $ManagedFolder.Path

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'status' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'image' -Value $action.Image))
    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    foreach ($common in @(& $script:PreferenceFileEngineCommonAttribute -Item $ManagedFolder)) {
        $itemAttributes.Add($common)
    }

    $properties = [System.Collections.Generic.List[object]]::new()
    $properties.Add((& $attribute -Name 'action' -Value $action.Code))
    $properties.Add((& $attribute -Name 'path' -Value $ManagedFolder.Path))

    # Decision 156: the delete options are written for replace and delete alone.
    if ($action.Name -cin 'replace', 'delete') {
        foreach ($option in $script:PreferenceManagedFolderDeleteOption.Keys) {
            $key = & $script:PreferenceManagedFolderKey -Name $option
            $written = $script:PreferenceManagedFolderDeleteOption[$option]
            $properties.Add((& $attribute -Name $written -Value (& $bit -Flag $ManagedFolder.$key)))
        }
    }

    if ($action.Name -ceq 'delete') {
        foreach ($flag in $script:PreferenceManagedFolderDeleteFlag.Keys) {
            $properties.Add((& $attribute -Name $flag -Value $script:PreferenceManagedFolderDeleteFlag[$flag]))
        }
    } else {
        $properties.Add((& $attribute -Name 'readOnly' -Value (& $bit -Flag $ManagedFolder.ReadOnly)))
        $properties.Add((& $attribute -Name 'archive' -Value (& $bit -Flag $ManagedFolder.Archive)))
        $properties.Add((& $attribute -Name 'hidden' -Value (& $bit -Flag $ManagedFolder.Hidden)))
    }

    $children = [System.Collections.Generic.List[object]]::new()
    $children.Add([pscustomobject]@{
            PSTypeName = 'GpoHammer.PreferenceNode'
            Name       = 'Properties'
            Attribute  = $properties.ToArray()
            Text       = $null
            Child      = @()
        })

    # Apply once gets a new id with the new item (decision 141), as GPMC gives one when it is ticked.
    $runOnceId = '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
    $filters = & $script:PreferenceTargetFilters -ItemTarget $ManagedFolder.Target -RunOnceId $runOnceId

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
        Position   = $ManagedFolder.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $name
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = $node
    }
}


function Get-PreferenceManagedFolder {
    <#
        .SYNOPSIS
            Reads the preference managed folders a Folders preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceManagedFolder per Folder item, in file order: Position,
            Action (create, replace, update, delete), Image (the one GPMC writes for the action,
            whatever the item holds; decision 167), Path, the five delete options
            (DeleteThisFolderIfEmptied, RecursivelyDeleteAllSubfoldersIfEmptied,
            DeleteAllFilesInTheFolders, AllowDeletionOfReadOnlyFilesFolders,
            IgnoreErrorsForFilesFoldersThatCannotBeDeleted; null for create and update), ReadOnly,
            Hidden and Archive (null for delete), Description (decision 151), StopOnError,
            RunAsUser, RemoveWhenNotApplied, ApplyOnce, Target (from Get-PreferenceTarget), Rewrite
            and Item, the GpoHammer.PreferenceItem it was read from. The path is read as held,
            whitespace at an edge included (decision 154). An update holding delete options, which a
            client ignores, reads as GPMC writes it: Rewrite gives the cleanup reason and Item is
            without them (decision 553); Rewrite is null otherwise.

            Only what the Folders probe captured is read. Refused, Category Codec, naming the file
            and item: an attribute or child not captured; what
            Get-PreferenceTarget refuses; a hidden target (decision 143); a Properties attribute not
            captured, or missing; a delete option on a create, or none on a replace or
            delete; an action not captured; no image; a path that is empty; an attribute not 0 or
            1; a name or status other than the path's last part; Remove this item when it is no
            longer applied without Replace or with apply once; and userContext, removePolicy or
            bypassErrors written other than as captured.

        .PARAMETER PreferenceFile
            A Folders preference file, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped (project decision 145). Left out, groups keep the
            names the file holds.

        .EXAMPLE
            $items = @(Get-PreferenceManagedFolder -PreferenceFile $gpt.MachineFoldersXml)

            Reads the managed folders a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceManagedFolder')]
    param (
        # The Folders preference file.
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

        if ($PreferenceFile.Type -cne $script:PreferenceManagedFolderType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a Folders file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceManagedFolderAdr,
                'folder.wrong-file', $null)
        }

        foreach ($item in $PreferenceFile.Item) {
            $where = "$file managed folder $($item.Position)"
            $node = $item.Node
            $refuse = {
                param ([string]$Text, [Parameter(Mandatory)][string]$Code)

                throw [GpoHammerException]::new("$where $Text", 'Codec', $script:PreferenceManagedFolderAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceManagedFolderValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceManagedFolderAttribute) {
                    & $refuse -Code 'folder.item-attribute' -Text (
                        "has attribute '$($attribute.Name)', which no managed folder captured has")
                }
            }

            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuse -Code 'folder.image' -Text 'has no image; every managed folder captured has one'
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuse -Code 'folder.item-child' -Text (
                        "holds a '$($child.Name)', which no managed folder captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuse -Code 'folder.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every managed folder captured has one")
            }

            $held = $properties[0]

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceManagedFolderProperty) {
                    & $refuse -Code 'folder.properties-attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which no managed folder captured has")
                }
            }

            if (@($held.Child).Count -gt 0) {
                & $refuse -Code 'folder.properties-child' -Text (
                    "holds a Properties child '$(@($held.Child)[0].Name)' GPMC does not write")
            }

            foreach ($name in 'action', 'path', 'readOnly', 'archive', 'hidden') {
                if ($null -eq (& $value -Of $held -Name $name)) {
                    & $refuse -Code 'folder.properties-missing' -Text (
                        "has no Properties attribute '$name'; every managed folder captured has it")
                }
            }

            $code = & $value -Of $held -Name 'action'
            $action = @($script:PreferenceManagedFolderAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $refuse -Code 'folder.action' -Text "has action '$code', which is not C, R, U or D"
            }

            $action = $action[0]
            $isDelete = $action.Name -ceq 'delete'
            $hasOptions = $action.Name -cin 'replace', 'delete'
            $path = & $value -Of $held -Name 'path'

            if ($path.Length -eq 0) {
                & $refuse -Code 'folder.path' -Text 'has an empty path'
            }

            # Decision 156: GPMC writes the delete options for Replace and Delete alone. Decision 553: a
            # client ignores them on Update, so an Update holding them reads as GPMC's, with a cleanup.
            $ignored = [System.Collections.Generic.List[string]]::new()

            foreach ($written in $script:PreferenceManagedFolderDeleteOption.Values) {
                $present = $null -ne (& $value -Of $held -Name $written)

                if ($present -and $action.Name -ceq 'update') {
                    $ignored.Add($written)
                } elseif ($present -and -not $hasOptions) {
                    & $refuse -Code 'folder.action-field' -Text (
                        "has $written for action $code; GPMC writes it for Replace and Delete alone")
                }

                if ($hasOptions -and -not $present) {
                    & $refuse -Code 'folder.action-field' -Text (
                        "has no Properties attribute '$written'; GPMC writes it for action $code")
                }
            }

            $flags = @{}

            foreach ($name in $script:PreferenceManagedFolderProperty[2..9]) {
                $written = & $value -Of $held -Name $name

                if ($null -ne $written -and $written -cnotin '0', '1') {
                    & $refuse -Code 'folder.flag' -Text "has $name '$written', which is not 0 or 1"
                }

                $flags[$name] = $written -ceq '1'
            }

            $leaf = & $script:PreferenceManagedFolderLeaf -Path $path

            foreach ($name in 'name', 'status') {
                $written = & $value -Of $node -Name $name

                if ($written -cne $leaf) {
                    & $refuse -Code 'folder.leaf' -Text (
                        "has $name '$written'; GPMC writes '$leaf', the path's last part")
                }
            }

            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $where
                Type   = 'Folders'
                Refuse = $refuse
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs
            $field['Action'] = $action.Name
            $field['Path'] = $path

            if ($hasOptions) {
                foreach ($option in $script:PreferenceManagedFolderDeleteOption.Keys) {
                    $key = & $script:PreferenceManagedFolderKey -Name $option
                    $field[$key] = $flags[$script:PreferenceManagedFolderDeleteOption[$option]]
                }
            }

            # Decision 156: a delete's attributes are greyed out in GPMC, and ignored.
            if (-not $isDelete) {
                $field['ReadOnly'] = $flags['readOnly']
                $field['Hidden'] = $flags['hidden']
                $field['Archive'] = $flags['archive']
            }

            $kept = $item

            if ($ignored.Count -gt 0) {
                $field['Rewrite'] = (
                    "has $($ignored -join ', ') on Update, which a client ignores; apply writes it as GPMC does," +
                    ' without them')
                $kept = & $script:PreferenceFileEngineDropped -Item $item -Name $ignored.ToArray()
            }

            & $script:PreferenceManagedFolderNew -Position $item.Position -Field $field -Item $kept
        }
    }
}


function New-PreferenceManagedFolder {
    <#
        .SYNOPSIS
            Builds one preference managed folder from its declaration in <side>.preferences.folders.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceManagedFolder, in the shape Get-PreferenceManagedFolder
            reads, Item null. The declaration is in GPMC's words (project decision 156): action,
            path, options and targets; the five delete options for replace and delete; readOnly,
            hidden and archive unless it is a delete; and description if it has one (decision 151).

            Refused, Category Schema, naming its place: a field not listed; a field missing, or one
            GPMC greys out for the action; an action not listed; a path that is not text, is empty,
            starts or ends with whitespace (decision 154), or ends with a backslash; a delete option
            or attribute that is not true or false; and what the Common tab refuses (options,
            removeWhenNotApplied without replace or with applyOnce, targets
            ConvertFrom-PreferenceTarget refuses).

        .PARAMETER Content
            One managed folder's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $item = New-PreferenceManagedFolder -Content $items[0] -Position 1 -Side Machine

            Builds the first managed folder declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceManagedFolder')]
    param (
        # One managed folder's declaration.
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
        $part = $script:PreferenceManagedFolderPart[$Side]
        $reject = {
            param ([string]$Text)

            $at = "$part[$Position]"
            throw [GpoHammerException]::new("$at $Text", 'Schema', $script:PreferenceManagedFolderAdr,
                'folder.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceManagedFolderField) {
                & $reject -Text "has field '$key', which a managed folder does not have"
            }
        }

        foreach ($name in 'action', 'path', 'options', 'targets') {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; every managed folder states it"
            }
        }

        $action = $Content['action']

        if ($action -cnotin @($script:PreferenceManagedFolderAction.Name)) {
            & $reject -Text "has action '$action', which is not create, replace, update or delete"
        }

        $path = $Content['path']

        if ($path -isnot [string] -or $path.Length -eq 0) {
            & $reject -Text "has path '$path', which is not a path"
        }

        if ($path.Trim() -cne $path) {
            & $reject -Text "has path '$path', which starts or ends with whitespace"
        }

        if ($path.EndsWith('\')) {
            & $reject -Text "has path '$path', which ends with a backslash"
        }

        # Decision 156: which fields the action has, the rest being greyed out in GPMC.
        $wanted = [System.Collections.Generic.List[string]]::new()

        if ($action -cin 'replace', 'delete') {
            $wanted.AddRange([string[]]@($script:PreferenceManagedFolderDeleteOption.Keys))
        }

        if ($action -cne 'delete') {
            $wanted.AddRange([string[]]@('readOnly', 'hidden', 'archive'))
        }

        foreach ($name in $script:PreferenceManagedFolderField[2..9]) {
            if ($Content.Contains($name) -and -not $wanted.Contains($name)) {
                & $reject -Text "has $name, which GPMC greys out for action $action"
            }
        }

        $field = [ordered]@{ Action = $action; Path = $path }

        foreach ($name in $wanted) {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; a managed folder with action $action states it"
            }

            $given = $Content[$name]

            if ($given -isnot [bool]) {
                & $reject -Text "has $name '$given', which is not true or false"
            }

            $field[(& $script:PreferenceManagedFolderKey -Name $name)] = $given
        }

        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = "$part[$Position]"
            Refuse  = $reject
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        & $script:PreferenceManagedFolderNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceManagedFolder {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference managed folders with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.folders or user.preferences.folders, for
            each managed folder not paired, in the order of the merged list: Remove for a held one,
            Current the item, and Add for a declared one, Desired the item; and a Change for a pair
            whose held image GPMC would not write, with that cleanup (decision 167). Subject is the
            path and its position in its own list. No item carries a note (decision 133). An item
            changed in one field is one Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's managed folders on that side, from Get-PreferenceManagedFolder.

        .PARAMETER Desired
            The definition's managed folders on that side, from New-PreferenceManagedFolder.

        .EXAMPLE
            Compare-PreferenceManagedFolder -Gpo 'workstations' -Side Machine -Current $held -Desired $declared

            Emits the managed folders apply adds and removes on the Computer side.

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

        # The GPO's managed folders on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFolder')]
        [object[]]$Current,

        # The definition's managed folders on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFolder')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceManagedFolderMeaning -ManagedFolder $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceManagedFolderSubject -ManagedFolder $one
            }
        }
        $part = $script:PreferenceManagedFolderPart[$Side]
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
