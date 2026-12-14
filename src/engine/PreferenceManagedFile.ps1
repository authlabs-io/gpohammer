# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference managed files - PRD-0011, ADR-0011, project decisions 153-155 and 166.
#
# The Files preference type's layer over the preference file codec. A File item held in a Files
# file (its attributes and its Properties element) and one declared in <side>.preferences.files, in
# GPMC's words, both become one GpoHammer.PreferenceManagedFile, so the two compare directly. Only
# what the Files probe captured is accepted; anything else is refused by name
# (docs/reference/live-probes.md, Files probe). Targets, apply once and the rest of the Common tab
# are shared with every type (the engine's PreferenceFile.ps1).
#
# The file has no field for file or folder: GPMC relabels the destination Destination Folder when
# the source holds a wildcard, so the destination is read as destinationFolder exactly then
# (decision 153). Fields GPMC greys out are left out: a delete has deleteFiles alone, a create no
# suppressErrors; what GPMC still writes for them is checked as 0 or 1 and ignored. Paths compare
# exactly, and a declared one with whitespace at an edge is refused (decision 154).

$script:PreferenceManagedFileAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceManagedFileType = 'Files'
$script:PreferenceManagedFilePart = @{
    Machine = 'computer.preferences.files'
    User    = 'user.preferences.files'
}
# Each action: the declared word, Properties' action, and the image GPMC gives it (Files probe).
$script:PreferenceManagedFileAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0' }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1' }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2' }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3' }
)
# The File element's attributes captured; GPMC writes the Common tab's after uid (Files probe 03).
$script:PreferenceManagedFileAttribute = @(
    'clsid', 'name', 'status', 'image', 'changed', 'uid', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
# Properties' attributes, in the order GPMC writes them; fromPath is absent for Delete, suppress
# for Create.
$script:PreferenceManagedFileProperty = @(
    'action', 'fromPath', 'targetPath', 'readOnly', 'archive', 'hidden', 'suppress'
)
# The attributes, each a declared field, in the order a declaration lists them.
$script:PreferenceManagedFileFlag = [ordered]@{
    suppressErrors = 'suppress'
    readOnly       = 'readOnly'
    hidden         = 'hidden'
    archive        = 'archive'
}
# What GPMC writes for a Delete's greyed attributes (Files probe, item probe-d.txt).
$script:PreferenceManagedFileDeleteFlag = [ordered]@{ readOnly = '0'; archive = '1'; hidden = '0'; suppress = '0' }
$script:PreferenceManagedFileField = @(
    'action', 'sourceFiles', 'destinationFile', 'destinationFolder', 'deleteFiles', 'suppressErrors', 'readOnly',
    'hidden', 'archive', 'disabled', 'description', 'options', 'preferenceTargets', 'targets'
)
$script:PreferenceManagedFilePath = @('sourceFiles', 'destinationFile', 'destinationFolder', 'deleteFiles')
$script:PreferenceManagedFileWildcard = '[*?]'

# An attribute's value as written, or $null when the node has none.
$script:PreferenceManagedFileValue = {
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
$script:PreferenceManagedFileLeaf = {
    [CmdletBinding()]
    param ([string]$Path)

    @($Path -split '\\')[-1]
}

# Whether a path starts or ends with whitespace (decision 154).
$script:PreferenceManagedFileEdge = {
    [CmdletBinding()]
    param ([string]$Path)

    $Path.Length -gt 0 -and ([char]::IsWhiteSpace($Path[0]) -or [char]::IsWhiteSpace($Path[-1]))
}

# The path a managed file's name comes from: its destination, or for a delete its deleteFiles.
$script:PreferenceManagedFileTarget = {
    [CmdletBinding()]
    param ([object]$ManagedFile)

    if ($null -ne $ManagedFile.DeleteFiles) {
        $ManagedFile.DeleteFiles
    } elseif ($null -ne $ManagedFile.DestinationFolder) {
        $ManagedFile.DestinationFolder
    } else {
        $ManagedFile.DestinationFile
    }
}

# One managed file, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167).
$script:PreferenceManagedFileNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceManagedFileAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image

    [pscustomobject]@{
        PSTypeName           = 'GpoHammer.PreferenceManagedFile'
        Position             = $Position
        Action               = $Field['Action']
        Image                = $image
        SourceFiles          = $Field['SourceFiles']
        DestinationFile      = $Field['DestinationFile']
        DestinationFolder    = $Field['DestinationFolder']
        DeleteFiles          = $Field['DeleteFiles']
        SuppressErrors       = $Field['SuppressErrors']
        ReadOnly             = $Field['ReadOnly']
        Hidden               = $Field['Hidden']
        Archive              = $Field['Archive']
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

# What a managed file means: every field, paths exactly (decision 154), its targets by what they
# mean, so two are equal exactly when they mean the same.
$script:PreferenceManagedFileMeaning = {
    [CmdletBinding()]
    param ([object]$ManagedFile)

    $fields = [ordered]@{}

    foreach ($name in 'Action', 'SourceFiles', 'DestinationFile', 'DestinationFolder', 'DeleteFiles',
        'SuppressErrors', 'ReadOnly', 'Hidden', 'Archive', 'Description', 'StopOnError', 'RunAsUser',
        'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $ManagedFile.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $ManagedFile.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a managed file: the path it writes or deletes, and its position.
$script:PreferenceManagedFileSubject = {
    [CmdletBinding()]
    param ([object]$ManagedFile)

    "$(& $script:PreferenceManagedFileTarget -ManagedFile $ManagedFile) at $($ManagedFile.Position)"
}

# A new File item for a declared managed file, stamped as GPMC stamps an item it saves.
$script:PreferenceManagedFileNode = {
    [CmdletBinding()]
    param ([object]$ManagedFile, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceManagedFileType
            })[0].items)[0]
    $action = @($script:PreferenceManagedFileAction | Where-Object -FilterScript {
            $_.Name -ceq $ManagedFile.Action
        })[0]
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    $bit = {
        param ([object]$Flag)

        if ($Flag) { '1' } else { '0' }
    }

    $target = & $script:PreferenceManagedFileTarget -ManagedFile $ManagedFile
    $name = & $script:PreferenceManagedFileLeaf -Path $target

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'status' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'image' -Value $action.Image))
    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    foreach ($common in @(& $script:PreferenceFileEngineCommonAttribute -Item $ManagedFile)) {
        $itemAttributes.Add($common)
    }

    $properties = [System.Collections.Generic.List[object]]::new()
    $properties.Add((& $attribute -Name 'action' -Value $action.Code))

    if ($action.Name -ceq 'delete') {
        $properties.Add((& $attribute -Name 'targetPath' -Value $target))

        foreach ($flag in $script:PreferenceManagedFileDeleteFlag.Keys) {
            $properties.Add((& $attribute -Name $flag -Value $script:PreferenceManagedFileDeleteFlag[$flag]))
        }
    } else {
        $properties.Add((& $attribute -Name 'fromPath' -Value $ManagedFile.SourceFiles))
        $properties.Add((& $attribute -Name 'targetPath' -Value $target))
        $properties.Add((& $attribute -Name 'readOnly' -Value (& $bit -Flag $ManagedFile.ReadOnly)))
        $properties.Add((& $attribute -Name 'archive' -Value (& $bit -Flag $ManagedFile.Archive)))
        $properties.Add((& $attribute -Name 'hidden' -Value (& $bit -Flag $ManagedFile.Hidden)))

        # Decision 155 rule 6: suppress is written exactly when the action is not create.
        if ($action.Name -cne 'create') {
            $properties.Add((& $attribute -Name 'suppress' -Value (& $bit -Flag $ManagedFile.SuppressErrors)))
        }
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
    $filters = & $script:PreferenceTargetFilters -ItemTarget $ManagedFile.Target -RunOnceId $runOnceId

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
        Position   = $ManagedFile.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $name
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = $node
    }
}


function Get-PreferenceManagedFile {
    <#
        .SYNOPSIS
            Reads the preference managed files a Files preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceManagedFile per File item, in file order: Position,
            Action (create, replace, update, delete), Image (the one GPMC writes for the action,
            whatever the item holds; decision 167), SourceFiles, DestinationFile or
            DestinationFolder (the folder exactly when the source holds * or ?), DeleteFiles (a
            delete's path, the others null), SuppressErrors (null for create and delete), ReadOnly,
            Hidden and Archive (null for delete), Description (decision 151), StopOnError,
            RunAsUser, RemoveWhenNotApplied, ApplyOnce, Target (from Get-PreferenceTarget) and Item,
            the GpoHammer.PreferenceItem it was read from. Paths are read as held, whitespace at an
            edge included (decision 154). A held item without suppress reads as SuppressErrors
            false (decision 155).

            Only what the Files probe captured is read. Refused, Category Codec, naming the file and
            item: an attribute or child not captured; what Get-PreferenceTarget
            refuses; a hidden target (decision 143); a Properties attribute not captured, or
            missing; fromPath on a delete, or none on another action; no image; an action not
            captured; a path that is empty; an attribute not 0 or 1; a name or status other than
            the target path's last part; Remove this item when it is no longer applied without
            Replace or with apply once; and userContext, removePolicy or bypassErrors written other
            than as captured.

        .PARAMETER PreferenceFile
            A Files preference file, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped (project decision 145). Left out, groups keep the
            names the file holds.

        .EXAMPLE
            $items = @(Get-PreferenceManagedFile -PreferenceFile $gpt.MachineFilesXml)

            Reads the managed files a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceManagedFile')]
    param (
        # The Files preference file.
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

        if ($PreferenceFile.Type -cne $script:PreferenceManagedFileType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a Files file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceManagedFileAdr,
                'filecopy.wrong-file', $null)
        }

        foreach ($item in $PreferenceFile.Item) {
            $where = "$file managed file $($item.Position)"
            $node = $item.Node
            $refuse = {
                param ([string]$Text, [Parameter(Mandatory)][string]$Code)

                throw [GpoHammerException]::new("$where $Text", 'Codec', $script:PreferenceManagedFileAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceManagedFileValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceManagedFileAttribute) {
                    & $refuse -Code 'filecopy.item-attribute' -Text (
                        "has attribute '$($attribute.Name)', which no managed file captured has")
                }
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuse -Code 'filecopy.item-child' -Text (
                        "holds a '$($child.Name)', which no managed file captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuse -Code 'filecopy.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every managed file captured has one")
            }

            $held = $properties[0]

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceManagedFileProperty) {
                    & $refuse -Code 'filecopy.properties-attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which no managed file captured has")
                }
            }

            if (@($held.Child).Count -gt 0) {
                & $refuse -Code 'filecopy.properties-child' -Text (
                    "holds a Properties child '$(@($held.Child)[0].Name)' GPMC does not write")
            }

            foreach ($name in 'action', 'targetPath', 'readOnly', 'archive', 'hidden') {
                if ($null -eq (& $value -Of $held -Name $name)) {
                    & $refuse -Code 'filecopy.properties-missing' -Text (
                        "has no Properties attribute '$name'; every managed file captured has it")
                }
            }

            $code = & $value -Of $held -Name 'action'
            $action = @($script:PreferenceManagedFileAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $refuse -Code 'filecopy.action' -Text "has action '$code', which is not C, R, U or D"
            }

            $action = $action[0]
            $isDelete = $action.Name -ceq 'delete'
            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuse -Code 'filecopy.image' -Text 'has no image; every managed file captured has one'
            }

            $source = & $value -Of $held -Name 'fromPath'
            $target = & $value -Of $held -Name 'targetPath'

            if ($isDelete -and $null -ne $source) {
                & $refuse -Code 'filecopy.action-field' -Text (
                    "is a delete with fromPath '$source'; GPMC writes none for Delete")
            }

            if (-not $isDelete -and [string]::IsNullOrEmpty($source)) {
                & $refuse -Code 'filecopy.action-field' -Text "has no fromPath; GPMC writes one for action $code"
            }

            if ($target.Length -eq 0) {
                & $refuse -Code 'filecopy.target-path' -Text 'has an empty targetPath'
            }

            $flags = @{}

            foreach ($name in $script:PreferenceManagedFileProperty[3..6]) {
                $written = & $value -Of $held -Name $name

                if ($null -ne $written -and $written -cnotin '0', '1') {
                    & $refuse -Code 'filecopy.flag' -Text "has $name '$written', which is not 0 or 1"
                }

                $flags[$name] = $written -ceq '1'
            }

            $leaf = & $script:PreferenceManagedFileLeaf -Path $target

            foreach ($name in 'name', 'status') {
                $written = & $value -Of $node -Name $name

                if ($written -cne $leaf) {
                    & $refuse -Code 'filecopy.leaf' -Text (
                        "has $name '$written'; GPMC writes '$leaf', the target path's last part")
                }
            }

            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $where
                Type   = 'Files'
                Refuse = $refuse
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs
            $field['Action'] = $action.Name

            # Decision 153: a delete has its path alone; the attributes GPMC greys out are ignored.
            if ($isDelete) {
                $field['DeleteFiles'] = $target
            } else {
                $field['SourceFiles'] = $source

                if ($source -match $script:PreferenceManagedFileWildcard) {
                    $field['DestinationFolder'] = $target
                } else {
                    $field['DestinationFile'] = $target
                }

                if ($action.Name -cne 'create') {
                    $field['SuppressErrors'] = $flags['suppress']
                }

                $field['ReadOnly'] = $flags['readOnly']
                $field['Hidden'] = $flags['hidden']
                $field['Archive'] = $flags['archive']
            }

            & $script:PreferenceManagedFileNew -Position $item.Position -Field $field -Item $item
        }
    }
}


function New-PreferenceManagedFile {
    <#
        .SYNOPSIS
            Builds one preference managed file from its declaration in <side>.preferences.files.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceManagedFile, in the shape Get-PreferenceManagedFile reads,
            Item null. The declaration is in GPMC's words (project decision 153): action, options
            and targets; for a delete, deleteFiles alone; for any other action, sourceFiles, exactly
            one of destinationFile and destinationFolder (the folder exactly when sourceFiles holds
            * or ?), readOnly, hidden and archive, and suppressErrors unless it is a create; and
            description if it has one (decision 151).

            Refused, Category Schema, naming its place: a field not listed; a field missing, or one
            GPMC greys out for the action; an action not listed; a path that is not text, is empty,
            starts or ends with whitespace (decision 154), or ends with a backslash; the
            destination key the source's wildcards do not call for; an
            attribute that is not true or false; and what the Common tab refuses (options,
            removeWhenNotApplied without replace or with applyOnce, targets
            ConvertFrom-PreferenceTarget refuses).

        .PARAMETER Content
            One managed file's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $item = New-PreferenceManagedFile -Content $items[0] -Position 1 -Side Machine

            Builds the first managed file declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceManagedFile')]
    param (
        # One managed file's declaration.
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
        $part = $script:PreferenceManagedFilePart[$Side]
        $reject = {
            param ([string]$Text)

            $at = "$part[$Position]"
            throw [GpoHammerException]::new("$at $Text", 'Schema', $script:PreferenceManagedFileAdr,
                'filecopy.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceManagedFileField) {
                & $reject -Text "has field '$key', which a managed file does not have"
            }
        }

        foreach ($name in 'action', 'options', 'targets') {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; every managed file states it"
            }
        }

        $action = $Content['action']

        if ($action -cnotin @($script:PreferenceManagedFileAction.Name)) {
            & $reject -Text "has action '$action', which is not create, replace, update or delete"
        }

        $isDelete = $action -ceq 'delete'
        $source = $null

        # Decision 153: which fields the action has, the rest being greyed out in GPMC.
        $wanted = [System.Collections.Generic.List[string]]::new()

        if ($isDelete) {
            $wanted.Add('deleteFiles')
        } else {
            $wanted.Add('sourceFiles')
            $source = $Content['sourceFiles']

            if ($source -is [string] -and $source -match $script:PreferenceManagedFileWildcard) {
                $wanted.Add('destinationFolder')
            } else {
                $wanted.Add('destinationFile')
            }

            if ($action -cne 'create') {
                $wanted.Add('suppressErrors')
            }

            $wanted.AddRange([string[]]@('readOnly', 'hidden', 'archive'))
        }

        foreach ($name in $script:PreferenceManagedFileField[1..8]) {
            if ($Content.Contains($name) -and -not $wanted.Contains($name)) {
                $text = if ($name -cin 'destinationFile', 'destinationFolder' -and -not $isDelete) {
                    "has $name, but sourceFiles '$source' calls for " + @($wanted)[1] + (
                        ' (destinationFolder exactly when it holds * or ?)')
                } else {
                    "has $name, which GPMC greys out for action $action"
                }

                & $reject -Text $text
            }
        }

        foreach ($name in $wanted) {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; a managed file with action $action states it"
            }
        }

        $field = [ordered]@{ Action = $action }

        foreach ($name in $wanted) {
            $given = $Content[$name]
            $key = $name.Substring(0, 1).ToUpperInvariant() + $name.Substring(1)

            if ($name -cin $script:PreferenceManagedFilePath) {
                if ($given -isnot [string] -or $given.Length -eq 0) {
                    & $reject -Text "has $name '$given', which is not a path"
                }

                if (& $script:PreferenceManagedFileEdge -Path $given) {
                    & $reject -Text (
                        "has $name '$given', which starts or ends with whitespace")
                }

                if ($given.EndsWith('\')) {
                    & $reject -Text "has $name '$given', which ends with a backslash"
                }
            } elseif ($given -isnot [bool]) {
                & $reject -Text "has $name '$given', which is not true or false"
            }

            $field[$key] = $given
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

        & $script:PreferenceManagedFileNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceManagedFile {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference managed files with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.files or user.preferences.files, for each
            managed file not paired, in the order of the merged list: Remove for a held one, Current
            the item, and Add for a declared one, Desired the item. Subject is the path it writes
            or deletes and its position in its own list. No item carries a note (decision 133). An
            item changed in one field is one Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's managed files on that side, from Get-PreferenceManagedFile.

        .PARAMETER Desired
            The definition's managed files on that side, from New-PreferenceManagedFile.

        .EXAMPLE
            Compare-PreferenceManagedFile -Gpo 'workstations' -Side Machine -Current $held -Desired $declared

            Emits the managed files apply adds and removes on the Computer side.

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

        # The GPO's managed files on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFile')]
        [object[]]$Current,

        # The definition's managed files on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceManagedFile')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceManagedFileMeaning -ManagedFile $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceManagedFileSubject -ManagedFile $one
            }
        }
        $driftArgs = @{
            Where          = @{ Kind = 'gpo'; Definition = $Gpo; Part = $script:PreferenceManagedFilePart[$Side] }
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
