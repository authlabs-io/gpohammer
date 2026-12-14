# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference shortcuts - PRD-0011, ADR-0011, project decisions 154, 158-160, 163, 165.
#
# The Shortcuts preference type's layer over the preference file codec. A Shortcut item held in a
# Shortcuts file (its attributes and its Properties element) and one declared in
# <side>.preferences.shortcuts, in GPMC's words, both become one GpoHammer.PreferenceShortcut, so the
# two compare directly. Only what the Shortcuts probes captured is accepted; anything else is refused
# by name (docs/reference/live-probes.md, Shortcuts probe and Shortcuts Location probe). Targets,
# apply once and the rest of the Common tab are shared with every type (the engine's
# PreferenceFile.ps1).
#
# The shortcut's own path is declared as GPMC stores it, its variable included (decision 163). Fields
# GPMC greys out are left out (decision 165): a delete has only its path and target type, and a URL
# has no arguments, start in, run or comment; what GPMC writes for them must be empty or 0. A Shell
# Object shortcut is refused for good (decision 306).

$script:PreferenceShortcutAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceShortcutType = 'Shortcuts'
$script:PreferenceShortcutPart = @{
    Machine = 'computer.preferences.shortcuts'
    User    = 'user.preferences.shortcuts'
}
# Each action: the declared word, Properties' action, and the image GPMC gives it (Shortcuts probe).
$script:PreferenceShortcutAction = @(
    [pscustomobject]@{ Name = 'create'; Code = 'C'; Image = '0' }
    [pscustomobject]@{ Name = 'replace'; Code = 'R'; Image = '1' }
    [pscustomobject]@{ Name = 'update'; Code = 'U'; Image = '2' }
    [pscustomobject]@{ Name = 'delete'; Code = 'D'; Image = '3' }
)
# The Shortcut element's attributes: those captured, and the Common tab's, as every other type has.
$script:PreferenceShortcutAttribute = @(
    'clsid', 'name', 'status', 'image', 'changed', 'uid', 'desc', 'userContext', 'removePolicy', 'bypassErrors',
    'disabled'
)
# Properties' attributes, in the order GPMC writes them; every captured item writes all of them.
$script:PreferenceShortcutProperty = @(
    'pidl', 'targetType', 'action', 'comment', 'shortcutKey', 'startIn', 'arguments', 'iconIndex',
    'targetPath', 'iconPath', 'window', 'shortcutPath'
)
# Each target type, declared, and as stored (decision 306: a Shell Object is refused for good).
$script:PreferenceShortcutTargetType = [ordered]@{ fileSystem = 'FILESYSTEM'; url = 'URL' }
# Each Run label, declared, and as stored in window (decision 165 item 2).
$script:PreferenceShortcutRun = [ordered]@{ normalWindow = ''; minimized = 'MIN'; maximized = 'MAX' }
# The modifiers of a shortcut key, in the order GPMC's box shows them, and their bits in the hotkey
# word's high byte (decision 158). Up also sets the extended-key bit, which is never declared.
$script:PreferenceShortcutModifier = [ordered]@{ Ctrl = 2; Shift = 1; Alt = 4 }
$script:PreferenceShortcutExtended = 8
# The keys named (decision 158): A-Z, 0-9, F1-F24 and Up, each with its virtual-key code.
$script:PreferenceShortcutVirtualKey = & {
    $keys = [ordered]@{}

    foreach ($code in @(65..90) + @(48..57)) {
        $keys[[string][char]$code] = $code
    }

    foreach ($number in 1..24) {
        $keys["F$number"] = 0x6F + $number
    }

    $keys['Up'] = 0x26
    $keys
}
# Declared fields, in GPMC's order (decision 165), and those GPMC greys out.
$script:PreferenceShortcutField = @(
    'action', 'shortcutPath', 'targetType', 'targetPath', 'arguments', 'startIn', 'shortcutKey', 'run',
    'comment', 'iconFilePath', 'iconIndex', 'disabled', 'description', 'options', 'preferenceTargets', 'targets'
)
$script:PreferenceShortcutUrlGreyed = @('arguments', 'startIn', 'run', 'comment')
$script:PreferenceShortcutDeleteGreyed = @(
    'targetPath', 'arguments', 'startIn', 'shortcutKey', 'run', 'comment', 'iconFilePath', 'iconIndex'
)
# Each greyed field, declared, and the Properties attribute GPMC writes for it, empty or 0.
$script:PreferenceShortcutGreyedProperty = [ordered]@{
    targetPath   = @('targetPath', '')
    arguments    = @('arguments', '')
    startIn      = @('startIn', '')
    shortcutKey  = @('shortcutKey', '0')
    run          = @('window', '')
    comment      = @('comment', '')
    iconFilePath = @('iconPath', '')
    iconIndex    = @('iconIndex', '0')
}

# An attribute's value as written, or $null when the node has none.
$script:PreferenceShortcutValue = {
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
$script:PreferenceShortcutLeaf = {
    [CmdletBinding()]
    param ([string]$Path)

    @($Path -split '\\')[-1]
}

# A field's property name: the declared key with its first letter in upper case.
$script:PreferenceShortcutKey = {
    [CmdletBinding()]
    param ([string]$Name)

    $Name.Substring(0, 1).ToUpperInvariant() + $Name.Substring(1)
}

# Decision 158: the keys a stored hotkey word names, modifiers first ('Ctrl+Alt+P'), '' for 0, or
# $null when it names a key not listed, no modifier, a bit not captured, or an extended-key bit that
# does not match its key.
$script:PreferenceShortcutKeyName = {
    [CmdletBinding()]
    param ([string]$Written)

    $number = -1

    if ($Written -cmatch '^(0|[1-9][0-9]{0,4})$') {
        $number = [int]$Written
    }

    if ($number -eq 0) {
        ''
    } elseif ($number -gt 0 -and $number -le 0x0FFF) {
        $high = $number -shr 8
        $low = $number -band 0xFF
        $name = $null

        foreach ($key in $script:PreferenceShortcutVirtualKey.Keys) {
            if ($script:PreferenceShortcutVirtualKey[$key] -eq $low) {
                $name = $key
            }
        }

        $modifiers = @(foreach ($modifier in $script:PreferenceShortcutModifier.Keys) {
                if ($high -band $script:PreferenceShortcutModifier[$modifier]) {
                    $modifier
                }
            })
        $extended = ($high -band $script:PreferenceShortcutExtended) -ne 0

        if ($null -ne $name -and $modifiers.Count -gt 0 -and $extended -eq ($name -ceq 'Up')) {
            (@($modifiers) + @($name)) -join '+'
        }
    }
}

# Decision 158: the hotkey word for declared keys, matched without case or spaces, or $null when
# they are not modifiers each once and then one key listed. The caller spells the word back with
# PreferenceShortcutKeyName and refuses any other spelling.
$script:PreferenceShortcutKeyCode = {
    [CmdletBinding()]
    param ([string]$Keys)

    if ($Keys.Length -eq 0) {
        0
    } else {
        $parts = @($Keys -split '\+' | ForEach-Object -Process { $_.Trim() })
        $high = 0
        $known = $true

        for ($index = 0; $index -lt $parts.Count - 1; $index++) {
            $bit = 0

            if ($script:PreferenceShortcutModifier.Contains($parts[$index])) {
                $bit = $script:PreferenceShortcutModifier[$parts[$index]]
            }

            if ($bit -eq 0 -or ($high -band $bit)) {
                $known = $false
            }

            $high = $high -bor $bit
        }

        $key = $parts[-1]

        if (-not $script:PreferenceShortcutVirtualKey.Contains($key)) {
            $known = $false
        }

        if ($known) {
            if ($key -eq 'Up') {
                $high = $high -bor $script:PreferenceShortcutExtended
            }

            ($high -shl 8) + $script:PreferenceShortcutVirtualKey[$key]
        }
    }
}

# One shortcut, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167); a field GPMC greys out is null.
$script:PreferenceShortcutNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceShortcutAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image
    $shortcut = [ordered]@{
        PSTypeName = 'GpoHammer.PreferenceShortcut'
        Position   = $Position
        Action     = $Field['Action']
        Image      = $image
    }

    foreach ($name in $script:PreferenceShortcutField[1..10]) {
        $key = & $script:PreferenceShortcutKey -Name $name
        $shortcut[$key] = $Field[$key]
    }

    foreach ($key in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce', 'Target') {
        $shortcut[$key] = $Field[$key]
    }

    $shortcut['Disabled'] = [bool]$Field['Disabled']
    $shortcut['Item'] = $Item
    [pscustomobject]$shortcut
}

# What a shortcut means: every field, the paths exactly (decision 154), its targets by what they
# mean, so two are equal exactly when they mean the same. Image is not a field: it follows the
# action.
$script:PreferenceShortcutMeaning = {
    [CmdletBinding()]
    param ([object]$Shortcut)

    $fields = [ordered]@{ Action = $Shortcut.Action }

    foreach ($name in $script:PreferenceShortcutField[1..10]) {
        $key = & $script:PreferenceShortcutKey -Name $name
        $fields[$key] = $Shortcut.$key
    }

    foreach ($name in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $Shortcut.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $Shortcut.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a shortcut: its path and its position.
$script:PreferenceShortcutSubject = {
    [CmdletBinding()]
    param ([object]$Shortcut)

    "$($Shortcut.ShortcutPath) at $($Shortcut.Position)"
}

# A new Shortcut item for a declared shortcut, stamped as GPMC stamps an item it saves. The Common
# tab is written after uid, as the other types write it, though GPMC wrote userContext straight
# after clsid on a Shortcut (Shortcuts probe; decision 172 item 1); a greyed field is written empty
# or 0, as GPMC writes it.
$script:PreferenceShortcutNode = {
    [CmdletBinding()]
    param ([object]$Shortcut, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceShortcutType
            })[0].items)[0]
    $action = @($script:PreferenceShortcutAction | Where-Object -FilterScript {
            $_.Name -ceq $Shortcut.Action
        })[0]
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }
    $text = {
        param ([object]$Given, [string]$Blank)

        if ($null -eq $Given) { $Blank } else { [string]$Given }
    }

    $name = & $script:PreferenceShortcutLeaf -Path $Shortcut.ShortcutPath

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'status' -Value $name))
    $itemAttributes.Add((& $attribute -Name 'image' -Value $action.Image))
    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    foreach ($one in @(& $script:PreferenceFileEngineCommonAttribute -Item $Shortcut)) {
        $itemAttributes.Add($one)
    }

    $keyCode = 0

    if ($null -ne $Shortcut.ShortcutKey) {
        $keyCode = & $script:PreferenceShortcutKeyCode -Keys $Shortcut.ShortcutKey
    }

    $window = ''

    if ($null -ne $Shortcut.Run) {
        $window = $script:PreferenceShortcutRun[$Shortcut.Run]
    }

    $written = [ordered]@{
        pidl         = ''
        targetType   = $script:PreferenceShortcutTargetType[$Shortcut.TargetType]
        action       = $action.Code
        comment      = & $text -Given $Shortcut.Comment -Blank ''
        shortcutKey  = [string]$keyCode
        startIn      = & $text -Given $Shortcut.StartIn -Blank ''
        arguments    = & $text -Given $Shortcut.Arguments -Blank ''
        iconIndex    = & $text -Given $Shortcut.IconIndex -Blank '0'
        targetPath   = & $text -Given $Shortcut.TargetPath -Blank ''
        iconPath     = & $text -Given $Shortcut.IconFilePath -Blank ''
        window       = $window
        shortcutPath = $Shortcut.ShortcutPath
    }
    $properties = @(foreach ($property in $script:PreferenceShortcutProperty) {
            & $attribute -Name $property -Value $written[$property]
        })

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
    $filters = & $script:PreferenceTargetFilters -ItemTarget $Shortcut.Target -RunOnceId $runOnceId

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
        Position   = $Shortcut.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $name
        Uid        = $Uid
        Changed    = $Changed
        Comment    = @()
        Node       = $node
    }
}


function Get-PreferenceShortcut {
    <#
        .SYNOPSIS
            Reads the preference shortcuts a Shortcuts preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceShortcut per Shortcut item, in file order: Position,
            Action (create, replace, update, delete), Image (the one GPMC writes for the action,
            whatever the item holds; decision 167), ShortcutPath, TargetType (fileSystem or url),
            TargetPath, Arguments, StartIn, ShortcutKey (the keys, 'Ctrl+Alt+P', '' for none;
            decision 158), Run (normalWindow, minimized, maximized), Comment, IconFilePath,
            IconIndex, Description (decision 151), StopOnError, RunAsUser, RemoveWhenNotApplied,
            ApplyOnce, Target (from Get-PreferenceTarget) and Item, the GpoHammer.PreferenceItem it
            was read from. A field GPMC greys out is null: all but ShortcutPath and TargetType on a
            delete, and Arguments, StartIn, Run and Comment on a URL (decision 165). The paths are
            read as held, whitespace at an edge included (decision 154).

            Only what the Shortcuts probes captured is read. Refused, Category Codec, naming the
            file and item: an attribute or child not captured; what
            Get-PreferenceTarget refuses; a hidden target (decision 143); a Properties attribute not
            captured, or missing; a Shell Object (decision 306, refused for good) or another target type
            not captured; a pidl on any other; an action not captured; no image; an empty shortcut
            path or target path; a shortcut key that names no key listed, no modifier or a wrong
            extended-key bit; a window, or an icon index, not captured; a greyed field not empty or
            0; a name or status other than the path's last part; Remove this item when it is no
            longer applied without Replace or with apply once; and userContext, removePolicy or
            bypassErrors written other than as captured.

        .PARAMETER PreferenceFile
            A Shortcuts preference file, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName, for import: given, each target's group is named as
            the directory names it, and a group whose SID resolves to no account is refused,
            Category Precondition, never stripped (project decision 145). Left out, groups keep the
            names the file holds.

        .EXAMPLE
            $items = @(Get-PreferenceShortcut -PreferenceFile $gpt.MachineShortcutsXml)

            Reads the shortcuts a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceShortcut')]
    param (
        # The Shortcuts preference file.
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

        if ($PreferenceFile.Type -cne $script:PreferenceShortcutType) {
            $text = "$file is a $($PreferenceFile.Type) file, not a Shortcuts file"
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceShortcutAdr,
                'shortcut.wrong-file', $null)
        }

        foreach ($item in $PreferenceFile.Item) {
            $where = "$file shortcut $($item.Position)"
            $node = $item.Node
            $refuse = {
                param ([string]$Text, [Parameter(Mandatory)][string]$Code)

                throw [GpoHammerException]::new("$where $Text", 'Codec', $script:PreferenceShortcutAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceShortcutValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceShortcutAttribute) {
                    & $refuse -Code 'shortcut.item-attribute' -Text (
                        "has attribute '$($attribute.Name)', which no shortcut captured has")
                }
            }

            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuse -Code 'shortcut.image' -Text 'has no image; every shortcut captured has one'
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuse -Code 'shortcut.item-child' -Text (
                        "holds a '$($child.Name)', which no shortcut captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuse -Code 'shortcut.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every shortcut captured has one")
            }

            $held = $properties[0]

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceShortcutProperty) {
                    & $refuse -Code 'shortcut.properties-attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which no shortcut captured has")
                }
            }

            if (@($held.Child).Count -gt 0) {
                & $refuse -Code 'shortcut.properties-child' -Text (
                    "holds a Properties child '$(@($held.Child)[0].Name)' GPMC does not write")
            }

            $written = @{}

            foreach ($name in $script:PreferenceShortcutProperty) {
                $written[$name] = & $value -Of $held -Name $name

                if ($null -eq $written[$name]) {
                    & $refuse -Code 'shortcut.properties-missing' -Text (
                        "has no Properties attribute '$name'; every shortcut captured has it")
                }
            }

            # Decision 306: a Shell Object is refused for good, never carried forward.
            if ($written['targetType'] -ceq 'SHELL') {
                & $refuse -Code 'shortcut.shell-object' -Text (
                    'is a Shell Object shortcut, which is refused for good: its target is a ' +
                    'shell item ID no declaration can check')
            }

            $targetType = $null

            foreach ($declared in $script:PreferenceShortcutTargetType.Keys) {
                if ($script:PreferenceShortcutTargetType[$declared] -ceq $written['targetType']) {
                    $targetType = $declared
                }
            }

            if ($null -eq $targetType) {
                & $refuse -Code 'shortcut.target-type' -Text (
                    "has targetType '$($written['targetType'])', which is not FILESYSTEM or URL")
            }

            if ($written['pidl'].Length -gt 0) {
                & $refuse -Code 'shortcut.pidl' -Text (
                    "has pidl '$($written['pidl'])'; GPMC writes one for a Shell Object alone")
            }

            $code = $written['action']
            $action = @($script:PreferenceShortcutAction | Where-Object -FilterScript { $_.Code -ceq $code })

            if ($action.Count -eq 0) {
                & $refuse -Code 'shortcut.action' -Text "has action '$code', which is not C, R, U or D"
            }

            $action = $action[0]
            $path = $written['shortcutPath']

            if ($path.Length -eq 0) {
                & $refuse -Code 'shortcut.path' -Text 'has an empty shortcutPath'
            }

            # Decision 165: GPMC greys these out, and writes them empty or 0.
            $greyed = @()

            if ($action.Name -ceq 'delete') {
                $greyed = $script:PreferenceShortcutDeleteGreyed
            } elseif ($targetType -ceq 'url') {
                $greyed = $script:PreferenceShortcutUrlGreyed
            }

            foreach ($name in $greyed) {
                $stored = $script:PreferenceShortcutGreyedProperty[$name]

                if ($written[$stored[0]] -cne $stored[1]) {
                    $kind = if ($action.Name -ceq 'delete') { 'a delete' } else { 'a URL' }
                    & $refuse -Code 'shortcut.target-field' -Text (
                        "has $($stored[0]) '$($written[$stored[0]])'; GPMC greys it out for $kind and writes " +
                        "'$($stored[1])'")
                }
            }

            $field = [ordered]@{
                Action       = $action.Name
                ShortcutPath = $path
                TargetType   = $targetType
                TargetPath   = $null
                Arguments    = $null
                StartIn      = $null
                ShortcutKey  = $null
                Run          = $null
                Comment      = $null
                IconFilePath = $null
                IconIndex    = $null
            }

            if ($action.Name -cne 'delete') {
                if ($written['targetPath'].Length -eq 0) {
                    & $refuse -Code 'shortcut.target-path' -Text 'has an empty targetPath'
                }

                $keys = & $script:PreferenceShortcutKeyName -Written $written['shortcutKey']

                if ($null -eq $keys) {
                    & $refuse -Code 'shortcut.key' -Text (
                        "has shortcutKey '$($written['shortcutKey'])', which names no keys GPOHammer names")
                }

                if ($written['iconIndex'] -cnotmatch '^(0|[1-9][0-9]{0,8})$') {
                    & $refuse -Code 'shortcut.icon-index' -Text (
                        "has iconIndex '$($written['iconIndex'])', which is not an index")
                }

                $field['TargetPath'] = $written['targetPath']
                $field['ShortcutKey'] = $keys
                $field['IconFilePath'] = $written['iconPath']
                $field['IconIndex'] = [int]$written['iconIndex']

                if ($targetType -ceq 'fileSystem') {
                    $run = $null

                    foreach ($declared in $script:PreferenceShortcutRun.Keys) {
                        if ($script:PreferenceShortcutRun[$declared] -ceq $written['window']) {
                            $run = $declared
                        }
                    }

                    if ($null -eq $run) {
                        & $refuse -Code 'shortcut.window' -Text (
                            "has window '$($written['window'])', which is not empty, MIN or MAX")
                    }

                    $field['Arguments'] = $written['arguments']
                    $field['StartIn'] = $written['startIn']
                    $field['Run'] = $run
                    $field['Comment'] = $written['comment']
                }
            }

            $leaf = & $script:PreferenceShortcutLeaf -Path $path

            foreach ($name in 'name', 'status') {
                $stamped = & $value -Of $node -Name $name

                if ($stamped -cne $leaf) {
                    & $refuse -Code 'shortcut.leaf' -Text (
                        "has $name '$stamped'; GPMC writes '$leaf', the path's last part")
                }
            }

            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $where
                Type   = 'Shortcuts'
                Refuse = $refuse
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $common = & $script:PreferenceFileEngineHeldCommon @commonArgs

            foreach ($key in $common.Keys) {
                $field[$key] = $common[$key]
            }

            & $script:PreferenceShortcutNew -Position $item.Position -Field $field -Item $item
        }
    }
}


function New-PreferenceShortcut {
    <#
        .SYNOPSIS
            Builds one preference shortcut from its declaration in <side>.preferences.shortcuts.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceShortcut, in the shape Get-PreferenceShortcut reads, Item
            null. The declaration is in GPMC's words (project decision 165): action, shortcutPath
            (decision 163), targetType, options and targets; unless it is a delete, targetPath,
            shortcutKey (decision 158), iconFilePath and iconIndex, and for a fileSystem target
            arguments, startIn, run and comment too; and description if it has one (decision 151).

            Refused, Category Schema, naming its place: a field not listed; a field missing, or one
            GPMC greys out for the action or target type; an action or target type not listed; a
            shortcutPath that is not text, is empty, starts or ends with whitespace (decision 154),
            or ends with a backslash; a targetPath or iconFilePath that is not text or has
            whitespace at an edge, or an empty targetPath; arguments, startIn or comment not text; a
            shortcutKey that is not keys listed with a modifier, or is spelled other than
            'Ctrl+Shift+Alt+W' (the message gives the spelling); a run not listed; an iconIndex that
            is not a whole number from 0; and what the Common tab refuses (options,
            removeWhenNotApplied without replace or with applyOnce, targets
            ConvertFrom-PreferenceTarget refuses).

        .PARAMETER Content
            One shortcut's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $item = New-PreferenceShortcut -Content $items[0] -Position 1 -Side User

            Builds the first shortcut declared on the User side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceShortcut')]
    param (
        # One shortcut's declaration.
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
        $part = $script:PreferenceShortcutPart[$Side]
        $reject = {
            param ([string]$Text)

            $at = "$part[$Position]"
            throw [GpoHammerException]::new("$at $Text", 'Schema', $script:PreferenceShortcutAdr,
                'shortcut.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceShortcutField) {
                & $reject -Text "has field '$key', which a shortcut does not have"
            }
        }

        foreach ($name in 'action', 'shortcutPath', 'targetType', 'options', 'targets') {
            if (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; every shortcut states it"
            }
        }

        $action = $Content['action']

        if ($action -cnotin @($script:PreferenceShortcutAction.Name)) {
            & $reject -Text "has action '$action', which is not create, replace, update or delete"
        }

        $targetType = $Content['targetType']

        if ($targetType -isnot [string] -or $targetType -cnotin @($script:PreferenceShortcutTargetType.Keys)) {
            & $reject -Text "has targetType '$targetType', which is not fileSystem or url"
        }

        $path = $Content['shortcutPath']

        if ($path -isnot [string] -or $path.Length -eq 0) {
            & $reject -Text "has shortcutPath '$path', which is not a path"
        }

        if ($path.Trim() -cne $path) {
            & $reject -Text "has shortcutPath '$path', which starts or ends with whitespace"
        }

        if ($path.EndsWith('\')) {
            & $reject -Text "has shortcutPath '$path', which ends with a backslash"
        }

        # Decision 165: which fields the action and target type have, the rest greyed out in GPMC.
        $greyed = @()

        if ($action -ceq 'delete') {
            $greyed = $script:PreferenceShortcutDeleteGreyed
        } elseif ($targetType -ceq 'url') {
            $greyed = $script:PreferenceShortcutUrlGreyed
        }

        foreach ($name in $script:PreferenceShortcutField[3..10]) {
            if ($name -cin $greyed) {
                if ($Content.Contains($name)) {
                    & $reject -Text (
                        "has $name, which GPMC greys out for action $action and targetType $targetType")
                }
            } elseif (-not $Content.Contains($name)) {
                & $reject -Text "has no $name; a shortcut with action $action and targetType $targetType states it"
            }
        }

        $field = [ordered]@{
            Action       = $action
            ShortcutPath = $path
            TargetType   = $targetType
            TargetPath   = $null
            Arguments    = $null
            StartIn      = $null
            ShortcutKey  = $null
            Run          = $null
            Comment      = $null
            IconFilePath = $null
            IconIndex    = $null
        }

        foreach ($name in 'targetPath', 'arguments', 'startIn', 'comment', 'iconFilePath') {
            if ($name -cnotin $greyed) {
                $given = $Content[$name]

                if ($given -isnot [string]) {
                    & $reject -Text "has $name '$given', which is not text"
                }

                # Decision 165 item 6: the target and icon paths follow decision 154.
                if ($name -cin 'targetPath', 'iconFilePath' -and $given.Trim() -cne $given) {
                    & $reject -Text (
                        "has $name '$given', which starts or ends with whitespace")
                }

                $field[(& $script:PreferenceShortcutKey -Name $name)] = $given
            }
        }

        if ($action -cne 'delete') {
            if ($field['TargetPath'].Length -eq 0) {
                & $reject -Text 'has an empty targetPath'
            }

            $keys = $Content['shortcutKey']

            if ($keys -isnot [string]) {
                & $reject -Text "has shortcutKey '$keys', which is not text"
            }

            $keyCode = & $script:PreferenceShortcutKeyCode -Keys $keys
            $spelled = $null

            if ($null -ne $keyCode) {
                $spelled = & $script:PreferenceShortcutKeyName -Written ([string]$keyCode)
            }

            if ($null -eq $spelled) {
                & $reject -Text (
                    "has shortcutKey '$keys', which is not Ctrl, Shift or Alt then one of A-Z, 0-9, F1-F24 " +
                    "or Up, or '' for none")
            }

            if ($spelled -cne $keys) {
                & $reject -Text "has shortcutKey '$keys'; write it '$spelled'"
            }

            $field['ShortcutKey'] = $spelled
            $index = $Content['iconIndex']

            if (($index -isnot [int] -and $index -isnot [long]) -or $index -lt 0 -or $index -gt [int]::MaxValue) {
                & $reject -Text "has iconIndex '$index', which is not a whole number from 0"
            }

            $field['IconIndex'] = [int]$index

            if ($targetType -ceq 'fileSystem') {
                $run = $Content['run']

                if ($run -isnot [string] -or $run -cnotin @($script:PreferenceShortcutRun.Keys)) {
                    & $reject -Text "has run '$run', which is not normalWindow, minimized or maximized"
                }

                $field['Run'] = $run
            }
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

        & $script:PreferenceShortcutNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceShortcut {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference shortcuts with its definition's, as drift items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.shortcuts or user.preferences.shortcuts,
            for each shortcut not paired, in the order of the merged list: Remove for a held one,
            Current the item, and Add for a declared one, Desired the item; and a Change for a pair
            whose held image GPMC would not write, with that cleanup (decision 167). Subject is the
            shortcut path and its position in its own list. No item carries a note (decision 133).
            An item changed in one field is one Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's shortcuts on that side, from Get-PreferenceShortcut.

        .PARAMETER Desired
            The definition's shortcuts on that side, from New-PreferenceShortcut.

        .EXAMPLE
            Compare-PreferenceShortcut -Gpo 'workstations' -Side User -Current $held -Desired $declared

            Emits the shortcuts apply adds and removes on the User side.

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

        # The GPO's shortcuts on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceShortcut')]
        [object[]]$Current,

        # The definition's shortcuts on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceShortcut')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceShortcutMeaning -Shortcut $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceShortcutSubject -Shortcut $one
            }
        }
        $part = $script:PreferenceShortcutPart[$Side]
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
