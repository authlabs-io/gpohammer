# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Preference local users - PRD-0013, ADR-0011, project decisions 190-197.
#
# The Groups preference type's User items. A User item held in a Groups file and one declared in
# <side>.preferences.localUsers, in GPMC's words, both become one GpoHammer.PreferenceLocalUser, so
# the two compare directly. A local user is only ever updated or deleted: GPMC blocks a create or a
# replace, which would carry a password (MS14-025; decisions 190 and 193), and refuses to delete a
# built-in user. The dialog's fields sit in a user: block, absent on a delete (decision 197); a
# built-in account is named beside its name (builtInAccount, RID_ADMIN or RID_GUEST; decisions 194,
# 422). GPMC writes cpassword="" on every update, which the codec accepts there alone (decision 191).
# Only what the Local Users and Groups probe captured is accepted, and RID_GUEST from GPMC's list
# (decision 422); anything else is refused by name.

$script:PreferenceLocalUserAdr = 'docs/adr/0011-group-policy-preferences.md'
$script:PreferenceLocalUserPart = @{
    Machine = 'computer.preferences.localUsers'
    User    = 'user.preferences.localUsers'
}
# Decision 193: a local user is updated or deleted; GPMC blocks the rest.
$script:PreferenceLocalUserAction = @('update', 'delete')
# Decision 422: RID_GUEST for GPMC's Guest (built-in), from GPMC's list without a capture.
$script:PreferenceLocalUserBuiltIn = @('', 'RID_ADMIN', 'RID_GUEST')
$script:PreferenceLocalUserField = @(
    'action', 'userName', 'builtInAccount', 'disabled', 'description', 'user', 'options', 'preferenceTargets',
    'targets'
)
# Each box: its declared name and the Properties attribute GPMC stores it in.
$script:PreferenceLocalUserFlag = [ordered]@{
    userMustChangePasswordAtNextLogon = 'changeLogon'
    userCannotChangePassword          = 'noChange'
    passwordNeverExpires              = 'neverExpires'
    accountIsDisabled                 = 'acctDisabled'
}
$script:PreferenceLocalUserUserField = @(
    'renameTo', 'fullName', 'description', 'userMustChangePasswordAtNextLogon', 'userCannotChangePassword',
    'passwordNeverExpires', 'accountIsDisabled', 'accountExpires'
)
$script:PreferenceLocalUserDatePattern = '^\d{4}-\d{2}-\d{2}$'

# Properties' attributes for an action, in the order GPMC writes them (probe stages 7-9): every
# field on an update, subAuthority for a built-in, expires last when the account expires; a delete
# writes subAuthority empty.
$script:PreferenceLocalUserProperty = {
    [CmdletBinding()]
    param ([string]$Action, [bool]$BuiltIn, [bool]$Expires)

    'action'

    if ($Action -ceq 'update') {
        'newName'
        'fullName'
        'description'
        'cpassword'
        'changeLogon'
        'noChange'
        'neverExpires'
        'acctDisabled'

        if ($BuiltIn) {
            'subAuthority'
        }
    } else {
        'subAuthority'
    }

    'userName'

    if ($Expires) {
        'expires'
    }
}

# Decision 196: an expiry date is a real day, written yyyy-MM-dd.
$script:PreferenceLocalUserDate = {
    [CmdletBinding()]
    param ([object]$Text)

    $day = [datetime]::MinValue
    $Text -is [string] -and $Text -cmatch $script:PreferenceLocalUserDatePattern -and
    [datetime]::TryParseExact($Text, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::None, [ref]$day)
}

# One local user, in the shape both reads give. Image is the one GPMC writes for the action
# (decision 167); User is the user: block, or null for a delete.
$script:PreferenceLocalUserNew = {
    [CmdletBinding()]
    param ([int]$Position, [System.Collections.IDictionary]$Field, [object]$Item)

    $image = @($script:PreferenceLocalGroupAction | Where-Object -FilterScript {
            $_.Name -ceq $Field['Action']
        })[0].Image
    $localUser = [ordered]@{
        PSTypeName     = 'GpoHammer.PreferenceLocalUser'
        Position       = $Position
        Action         = $Field['Action']
        Image          = $image
        UserName       = $Field['UserName']
        BuiltInAccount = $Field['BuiltInAccount']
        User           = $Field['User']
    }

    foreach ($key in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce', 'Target') {
        $localUser[$key] = $Field[$key]
    }

    $localUser['Disabled'] = [bool]$Field['Disabled']
    $localUser['Item'] = $Item
    [pscustomobject]$localUser
}

# What a local user means: every field, and its targets by what they mean. Image follows the action.
$script:PreferenceLocalUserMeaning = {
    [CmdletBinding()]
    param ([object]$LocalUser)

    $fields = [ordered]@{
        Action         = $LocalUser.Action
        UserName       = $LocalUser.UserName
        BuiltInAccount = $LocalUser.BuiltInAccount
        User           = $LocalUser.User
    }

    foreach ($name in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $fields[$name] = $LocalUser.$name
    }

    $fields['Target'] = & $script:PreferenceTargetMeaning -ItemTarget $LocalUser.Target

    ConvertTo-Json -InputObject $fields -Compress -Depth 8
}

# How a drift item names a local user: its name and its position.
$script:PreferenceLocalUserSubject = {
    [CmdletBinding()]
    param ([object]$LocalUser)

    "$($LocalUser.UserName) at $($LocalUser.Position)"
}

# A new User item for a declared local user, stamped as GPMC stamps an item it saves.
$script:PreferenceLocalUserNode = {
    [CmdletBinding()]
    param ([object]$LocalUser, [string]$Uid, [string]$Changed)

    $kind = @(@($script:PreferenceFileData.types | Where-Object -FilterScript {
                $_.type -ceq $script:PreferenceLocalGroupType
            })[0].items | Where-Object -FilterScript { $_.element -ceq 'User' })[0]
    $action = @($script:PreferenceLocalGroupAction | Where-Object -FilterScript {
            $_.Name -ceq $LocalUser.Action
        })[0]
    $attribute = {
        param ([string]$Name, [string]$Value)

        [pscustomobject]@{ PSTypeName = 'GpoHammer.PreferenceAttribute'; Name = $Name; Value = $Value }
    }

    $itemAttributes = [System.Collections.Generic.List[object]]::new()
    $itemAttributes.Add((& $attribute -Name 'clsid' -Value $kind.clsid))
    $itemAttributes.Add((& $attribute -Name 'name' -Value $LocalUser.UserName))
    $itemAttributes.Add((& $attribute -Name 'image' -Value $action.Image))
    $itemAttributes.Add((& $attribute -Name 'changed' -Value $Changed))
    $itemAttributes.Add((& $attribute -Name 'uid' -Value $Uid))

    foreach ($common in @(& $script:PreferenceFileEngineCommonAttribute -Item $LocalUser)) {
        $itemAttributes.Add($common)
    }

    $block = $LocalUser.User
    $value = @{
        action       = $action.Code
        subAuthority = $LocalUser.BuiltInAccount
        userName     = $LocalUser.UserName
        cpassword    = ''
    }
    $expires = $false

    if ($null -ne $block) {
        $value['newName'] = $block['renameTo']
        $value['fullName'] = $block['fullName']
        $value['description'] = $block['description']

        foreach ($name in $script:PreferenceLocalUserFlag.Keys) {
            $value[$script:PreferenceLocalUserFlag[$name]] = if ($block[$name]) { '1' } else { '0' }
        }

        $expires = $block['accountExpires'] -cne 'never'
        $value['expires'] = $block['accountExpires']
    }

    $propertyArgs = @{
        Action  = $action.Name
        BuiltIn = $LocalUser.BuiltInAccount.Length -gt 0
        Expires = $expires
    }
    $properties = @(foreach ($name in @(& $script:PreferenceLocalUserProperty @propertyArgs)) {
            & $attribute -Name $name -Value $value[$name]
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
    $filters = & $script:PreferenceTargetFilters -ItemTarget $LocalUser.Target -RunOnceId $runOnceId

    if ($null -ne $filters) {
        $children.Add($filters)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.PreferenceItem'
        Position   = $LocalUser.Position
        Kind       = $kind.element
        Clsid      = $kind.clsid
        Name       = $LocalUser.UserName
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


function Get-PreferenceLocalUser {
    <#
        .SYNOPSIS
            Reads the preference local users a Groups preference file holds.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceLocalUser per User item, in file order, its local groups
            left out: Position (its place among the users, from 1), Action (update or delete), Image
            (the one GPMC writes for the action, whatever the item holds; decision 167), UserName,
            BuiltInAccount (RID_ADMIN for the built-in Administrator, RID_GUEST for the built-in
            Guest, '' otherwise; decisions 194, 422), User (the user: block in its declared shape,
            null for a delete), Description (decision 151), StopOnError, RunAsUser,
            RemoveWhenNotApplied, ApplyOnce, Target (from Get-PreferenceTarget) and Item, the
            GpoHammer.PreferenceItem it was read from.

            The user: block holds renameTo, fullName, description,
            userMustChangePasswordAtNextLogon, userCannotChangePassword, passwordNeverExpires,
            accountIsDisabled and accountExpires (never, or the day, yyyy-MM-dd; decision 196).

            Only what the Local Users and Groups probe captured is read. Refused, Category Codec,
            naming the file and user: an attribute or child not captured; what Get-PreferenceTarget
            refuses; a hidden target (decision 143); a create or a replace, which GPMC blocks
            (MS14-025; decision 193), or another action; no image; a Properties attribute GPMC does
            not write for the action, or one missing; a cpassword that is not empty (decision 191);
            a subAuthority other than RID_ADMIN or RID_GUEST on an update, or other than empty on a delete; a box
            not 0 or 1; must change password with cannot change password or never expires, which
            GPMC greys out; an expiry that is not a day; an empty userName, or a name other than
            it; and what the Common tab refuses.

        .PARAMETER PreferenceFile
            A Groups preference file, from Get-PreferenceFile.

        .PARAMETER NtAccountName
            SID to name, from Get-NtAccountName. Given, each target's group is named as the
            directory names it, a dead one refused (project decision 145).

        .EXAMPLE
            $users = @(Get-PreferenceLocalUser -PreferenceFile $gpt.MachineGroupsXml)

            Reads the local users a GPO's Computer side holds, in the order a client applies them.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceLocalUser')]
    param (
        # The Groups preference file.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.PreferenceFile')]
        [pscustomobject]$PreferenceFile,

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
            throw [GpoHammerException]::new($text, 'Codec', $script:PreferenceLocalUserAdr,
                'localuser.wrong-file', $null)
        }

        $position = 0

        foreach ($item in @($PreferenceFile.Item | Where-Object -FilterScript { $_.Kind -ceq 'User' })) {
            $position++
            $userWhere = "$file local user $position"
            $node = $item.Node
            $refuseItem = {
                param (
                    [Parameter(Mandatory)]
                    [string]$Code,

                    [string]$Text
                )

                throw [GpoHammerException]::new("$userWhere $Text", 'Codec', $script:PreferenceLocalUserAdr,
                    $Code, $null)
            }
            $value = {
                param ([object]$Of, [string]$Name)

                & $script:PreferenceLocalGroupValue -Node $Of -Name $Name
            }

            foreach ($attribute in $node.Attribute) {
                if ($attribute.Name -cnotin $script:PreferenceLocalGroupAttribute) {
                    & $refuseItem -Code 'localuser.attribute' -Text (
                        "has attribute '$($attribute.Name)', which no local user captured has")
                }
            }

            if ($null -eq (& $value -Of $node -Name 'image')) {
                & $refuseItem -Code 'localuser.no-image' -Text 'has no image; every local user captured has one'
            }

            foreach ($child in $node.Child) {
                if ($child.Name -cnotin 'Properties', 'Filters') {
                    & $refuseItem -Code 'localuser.element' -Text (
                        "holds a '$($child.Name)', which no local user captured has")
                }
            }

            $properties = @($node.Child | Where-Object -FilterScript { $_.Name -ceq 'Properties' })

            if ($properties.Count -ne 1) {
                & $refuseItem -Code 'localuser.properties-count' -Text (
                    "has $($properties.Count) Properties elements; every local user captured has one")
            }

            $held = $properties[0]

            if (@($held.Child).Count -gt 0 -or $null -ne $held.Text) {
                & $refuseItem -Code 'localuser.properties-content' -Text (
                    'has content in Properties, which no local user captured has')
            }

            $code = & $value -Of $held -Name 'action'

            if ($code -cin 'C', 'R') {
                & $refuseItem -Code 'localuser.create-replace' -Text (
                    "has action $code; GPMC blocks creating or replacing a local user, which would carry a" +
                    ' password (MS14-025)')
            }

            $action = @($script:PreferenceLocalGroupAction | Where-Object -FilterScript {
                    $_.Code -ceq $code -and $_.Name -cin $script:PreferenceLocalUserAction
                })

            if ($action.Count -eq 0) {
                & $refuseItem -Code 'localuser.action' -Text "has action '$code', which is not U or D"
            }

            $action = $action[0]
            $subAuthority = & $value -Of $held -Name 'subAuthority'
            $expires = & $value -Of $held -Name 'expires'

            if ($action.Name -ceq 'update' -and $null -ne $subAuthority -and
                $subAuthority -cnotin 'RID_ADMIN', 'RID_GUEST') {
                & $refuseItem -Code 'localuser.sub-authority' -Text (
                    "has subAuthority '$subAuthority'; only RID_ADMIN or RID_GUEST is known on an update")
            }

            if ($action.Name -ceq 'delete' -and $null -ne $subAuthority -and $subAuthority.Length -gt 0) {
                & $refuseItem -Code 'localuser.delete-builtin' -Text (
                    "has subAuthority '$subAuthority' with action D; GPMC refuses to delete a built-in user")
            }

            $propertyArgs = @{
                Action  = $action.Name
                BuiltIn = $action.Name -ceq 'update' -and $null -ne $subAuthority
                Expires = $null -ne $expires
            }
            $wanted = @(& $script:PreferenceLocalUserProperty @propertyArgs)

            foreach ($attribute in $held.Attribute) {
                if ($attribute.Name -cnotin $wanted) {
                    & $refuseItem -Code 'localuser.attribute' -Text (
                        "has Properties attribute '$($attribute.Name)', which GPMC does not write for" +
                        " action $code")
                }
            }

            foreach ($name in $wanted) {
                if ($null -eq (& $value -Of $held -Name $name)) {
                    & $refuseItem -Code 'localuser.properties-missing' -Text (
                        "has no Properties attribute '$name'; GPMC writes it for action $code")
                }
            }

            # Decision 191: the codec lets only an empty one through; the read says so again.
            $password = & $value -Of $held -Name 'cpassword'

            if ($null -ne $password -and $password.Length -gt 0) {
                & $refuseItem -Code 'localuser.cpassword' -Text (
                    'has a cpassword (MS14-025); GPOHammer never reads or writes one')
            }

            $userName = & $value -Of $held -Name 'userName'

            if ($userName.Length -eq 0) {
                & $refuseItem -Code 'localuser.user-name' -Text 'has an empty userName'
            }

            $itemName = & $value -Of $node -Name 'name'

            if ($itemName -cne $userName) {
                & $refuseItem -Code 'localuser.user-name' -Text (
                    "has name '$itemName'; GPMC writes '$userName', the user's name")
            }

            $block = $null

            if ($action.Name -ceq 'update') {
                $block = [ordered]@{
                    renameTo    = & $value -Of $held -Name 'newName'
                    fullName    = & $value -Of $held -Name 'fullName'
                    description = & $value -Of $held -Name 'description'
                }

                foreach ($name in $script:PreferenceLocalUserFlag.Keys) {
                    $stored = $script:PreferenceLocalUserFlag[$name]
                    $written = & $value -Of $held -Name $stored

                    if ($written -cnotin '0', '1') {
                        & $refuseItem -Code 'localuser.flag' -Text "has $stored '$written', which is not 0 or 1"
                    }

                    $block[$name] = $written -ceq '1'
                }

                if ($block.userMustChangePasswordAtNextLogon -and
                    ($block.userCannotChangePassword -or $block.passwordNeverExpires)) {
                    & $refuseItem -Code 'localuser.password-flags' -Text (
                        'has changeLogon with noChange or neverExpires; GPMC greys both out when the user' +
                        ' must change the password')
                }

                if ($null -ne $expires -and -not (& $script:PreferenceLocalUserDate -Text $expires)) {
                    & $refuseItem -Code 'localuser.expires' -Text (
                        "has expires '$expires', which is not a day written yyyy-MM-dd")
                }

                $block.accountExpires = if ($null -eq $expires) { 'never' } else { $expires }
            }

            $commonArgs = @{
                Node   = $node
                Action = $action.Name
                Where  = $userWhere
                Type   = 'Local Users and Groups'
                Refuse = $refuseItem
            }

            if ($PSBoundParameters.ContainsKey('NtAccountName')) {
                $commonArgs['NtAccountName'] = $NtAccountName
            }

            $field = & $script:PreferenceFileEngineHeldCommon @commonArgs
            $field['Action'] = $action.Name
            $field['UserName'] = $userName
            $field['BuiltInAccount'] = if ($action.Name -ceq 'update' -and $null -ne $subAuthority) {
                $subAuthority
            } else {
                ''
            }
            $field['User'] = $block

            & $script:PreferenceLocalUserNew -Position $position -Field $field -Item $item
        }
    }
}


function New-PreferenceLocalUser {
    <#
        .SYNOPSIS
            Builds one preference local user from its declaration in <side>.preferences.localUsers.

        .DESCRIPTION
            Emits one GpoHammer.PreferenceLocalUser, in the shape Get-PreferenceLocalUser reads,
            Item null. The declaration is in GPMC's words (project decisions 192-197): action
            (update or delete), userName, builtInAccount ('', RID_ADMIN or RID_GUEST), user (absent on a
            delete), options and targets, and description if it has one (decision 151). The user:
            block states renameTo, fullName, description, userMustChangePasswordAtNextLogon,
            userCannotChangePassword, passwordNeverExpires, accountIsDisabled and accountExpires.

            Refused, Category Schema, naming its place: a field not listed, or one missing; a
            create or a replace, which GPMC blocks (MS14-025; decision 193), or another action; a
            userName that is not text or is empty; a builtInAccount other than '', RID_ADMIN or RID_GUEST; a
            delete of a built-in user, which GPMC refuses; a user: block on a delete, or none on an
            update; a field of it missing or not listed; text that is not text; a box that is not
            true or false; must change password with cannot change password or never expires,
            which GPMC greys out; an accountExpires that is not never or a day written yyyy-MM-dd
            (decision 196); and what the Common tab refuses.

        .PARAMETER Content
            One local user's declaration, a map from the definition's content.

        .PARAMETER Position
            Its place in the list, from 1.

        .PARAMETER Side
            The side it is declared on, Machine or User.

        .EXAMPLE
            $user = New-PreferenceLocalUser -Content $items[0] -Position 1 -Side Machine

            Builds the first local user declared on the Computer side, to compare with the GPO's.

        .LINK
            docs/adr/0011-group-policy-preferences.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PreferenceLocalUser')]
    param (
        # One local user's declaration.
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
        $part = $script:PreferenceLocalUserPart[$Side]
        $userAt = "$part[$Position]"
        $declaredRefuse = {
            param ([string]$Text)

            throw [GpoHammerException]::new("$userAt $Text", 'Schema', $script:PreferenceLocalUserAdr,
                'localuser.declared', $null)
        }

        foreach ($key in $Content.Keys) {
            if ([string]$key -cnotin $script:PreferenceLocalUserField) {
                & $declaredRefuse -Text "has field '$key', which a local user does not have"
            }
        }

        foreach ($name in 'action', 'userName', 'builtInAccount', 'options', 'targets') {
            if (-not $Content.Contains($name)) {
                & $declaredRefuse -Text "has no $name; every local user states it"
            }
        }

        $action = $Content['action']

        if ($action -cin 'create', 'replace') {
            & $declaredRefuse -Text (
                "has action $action; GPMC blocks creating or replacing a local user, which would carry a" +
                ' password (MS14-025)')
        }

        if ($action -cnotin $script:PreferenceLocalUserAction) {
            & $declaredRefuse -Text "has action '$action', which is not update or delete"
        }

        $userName = $Content['userName']

        if ($userName -isnot [string] -or $userName.Length -eq 0) {
            & $declaredRefuse -Text "has userName '$userName', which is not a name"
        }

        $builtIn = $Content['builtInAccount']

        if ($builtIn -isnot [string] -or $builtIn -cnotin $script:PreferenceLocalUserBuiltIn) {
            & $declaredRefuse -Text (
                "has builtInAccount '$builtIn', which is not '', RID_ADMIN or RID_GUEST")
        }

        $block = $null

        if ($action -ceq 'delete') {
            if ($builtIn.Length -gt 0) {
                & $declaredRefuse -Text 'deletes a built-in user; GPMC refuses: a built-in user cannot be deleted'
            }

            if ($Content.Contains('user')) {
                & $declaredRefuse -Text 'has a user: block; GPMC greys every field for a delete'
            }
        } else {
            $given = $Content['user']

            if ($given -isnot [System.Collections.IDictionary]) {
                & $declaredRefuse -Text 'has no user: block; a local user with action update states one'
            }

            foreach ($key in $given.Keys) {
                if ([string]$key -cnotin $script:PreferenceLocalUserUserField) {
                    & $declaredRefuse -Text "has user.$key, which a local user does not have"
                }
            }

            $block = [ordered]@{}

            foreach ($name in $script:PreferenceLocalUserUserField) {
                if (-not $given.Contains($name)) {
                    & $declaredRefuse -Text "has no user.$name; a local user with action update states it"
                }

                $field = $given[$name]

                if ($name -cin 'renameTo', 'fullName', 'description' -and $field -isnot [string]) {
                    & $declaredRefuse -Text "has user.$name '$field', which is not text"
                }

                if ($script:PreferenceLocalUserFlag.Contains($name) -and $field -isnot [bool]) {
                    & $declaredRefuse -Text "has user.$name '$field', which is not true or false"
                }

                if ($name -ceq 'accountExpires' -and $field -cne 'never' -and
                    -not (& $script:PreferenceLocalUserDate -Text $field)) {
                    & $declaredRefuse -Text (
                        "has user.accountExpires '$field', which is not never or a quoted day written yyyy-MM-dd")
                }

                $block[$name] = $field
            }

            if ($block['userMustChangePasswordAtNextLogon'] -and
                ($block['userCannotChangePassword'] -or $block['passwordNeverExpires'])) {
                & $declaredRefuse -Text (
                    'has userMustChangePasswordAtNextLogon with userCannotChangePassword or' +
                    ' passwordNeverExpires; GPMC greys both out when the user must change the password')
            }
        }

        $field = [ordered]@{ Action = $action; UserName = $userName; BuiltInAccount = $builtIn; User = $block }
        $commonArgs = @{
            Content = $Content
            Action  = $action
            Where   = $userAt
            Refuse  = $declaredRefuse
        }
        $common = & $script:PreferenceFileEngineDeclaredCommon @commonArgs

        foreach ($key in $common.Keys) {
            $field[$key] = $common[$key]
        }

        & $script:PreferenceLocalUserNew -Position $Position -Field $field -Item $null
    }
}


function Compare-PreferenceLocalUser {
    <#
        .SYNOPSIS
            Compares one side of a GPO's preference local users with its definition's, as drift
            items.

        .DESCRIPTION
            Pairs the two lists by meaning, in order (project decision 127), and emits a
            GpoHammer.DriftItem, Part computer.preferences.localUsers or
            user.preferences.localUsers, for each local user not paired, in the order of the merged
            list: Remove for a held one, Current the item, and Add for a declared one, Desired the
            item; and a Change for a pair whose held image GPMC would not write, with that cleanup
            (decision 167). Subject is the user's name and its position in its own list. No item
            carries a note (decision 133). An item changed in one field is one Remove and one Add.

        .PARAMETER Gpo
            The GPO definition's definition name.

        .PARAMETER Side
            The side compared, Machine or User.

        .PARAMETER Current
            The GPO's local users on that side, from Get-PreferenceLocalUser.

        .PARAMETER Desired
            The definition's local users on that side, from New-PreferenceLocalUser.

        .EXAMPLE
            Compare-PreferenceLocalUser -Gpo 'workstations' -Side Machine -Current $held -Desired $declared

            Emits the local users apply adds and removes on the Computer side.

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

        # The GPO's local users on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalUser')]
        [object[]]$Current,

        # The definition's local users on that side.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.PreferenceLocalUser')]
        [object[]]$Desired
    )

    process {
        $meaning = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceLocalUserMeaning -LocalUser $one
            }
        }
        $subject = {
            param ([object[]]$Of)

            foreach ($one in $Of) {
                & $script:PreferenceLocalUserSubject -LocalUser $one
            }
        }
        $part = $script:PreferenceLocalUserPart[$Side]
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
