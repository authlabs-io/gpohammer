# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The result JSON - ADR-0012; project decision 161.
#
# The shipped script's -Output Json: one document made from a run result or an import result, which
# it never changes. Every value is projected: a typed object to the fields its type exposes, never
# serialized as it happens to be, so a new field on an internal object cannot reach the contract.
# GUIDs are braced upper-case, bytes upper-case hex, a list always an array. A drift item's and a
# write's values carry their text beside them, the result table's short form.

$script:ResultJsonFormatVersion = 2

# A GUID as SYSVOL and the bindings file spell it, or null.
$script:ResultJsonGuid = {
    [CmdletBinding()]
    param ([object]$Id)

    if ($null -ne $Id) {
        '{' + ([guid]$Id).ToString().ToUpperInvariant() + '}'
    }
}

# A list as an array, empty when there is none; each item through the scriptblock given. The comma
# keeps an empty or one-item array whole.
$script:ResultJsonList = {
    [CmdletBinding()]
    param ([object]$Item, [scriptblock]$Each)

    $out = [System.Collections.Generic.List[object]]::new()

    foreach ($one in $Item) {
        $out.Add((& $Each $one))
    }

    , [object[]]$out.ToArray()
}

# A principal: a SID with its name, or a bare SID read before its name was found.
$script:ResultJsonPrincipal = {
    [CmdletBinding()]
    param ([object]$Principal)

    if ($Principal -is [string]) {
        [ordered]@{ Sid = $Principal; Name = $null }
    } elseif ($null -ne $Principal) {
        [ordered]@{ Sid = $Principal.Sid; Name = $Principal.Name }
    }
}

# A preference item's targets: the list, apply once and the hidden targets, each term a condition
# or a collection of terms (PreferenceTarget.ps1).
$script:ResultJsonTerm = {
    [CmdletBinding()]
    param ([object]$Term)

    $condition = $null

    # Every kind but a security group holds what it matches as one field (PRD-0015).
    if ($null -ne $Term.Target -and $Term.Target.Kind -cne 'securityGroup') {
        $condition = [ordered]@{
            Name  = $Term.Target.Name
            Kind  = $Term.Target.Kind
            Field = $Term.Target.Field
        }
    } elseif ($null -ne $Term.Target) {
        $condition = [ordered]@{
            Name                      = $Term.Target.Name
            Kind                      = $Term.Target.Kind
            Group                     = & $script:ResultJsonPrincipal -Principal $Term.Target.Group
            GroupMemberObjectType     = $Term.Target.GroupMemberObjectType
            MustBeObjectsPrimaryGroup = $Term.Target.MustBeObjectsPrimaryGroup
        }
    }

    [ordered]@{
        Not    = $Term.Not
        Join   = $Term.Join
        Target = $condition
        Item   = & $script:ResultJsonList -Item $Term.Item -Each $script:ResultJsonTerm
    }
}
$script:ResultJsonTarget = {
    [CmdletBinding()]
    param ([object]$ItemTarget)

    if ($null -ne $ItemTarget) {
        [ordered]@{
            Join      = $ItemTarget.Join
            Item      = & $script:ResultJsonList -Item $ItemTarget.Item -Each $script:ResultJsonTerm
            ApplyOnce = $ItemTarget.ApplyOnce
            Hidden    = & $script:ResultJsonList -Item $ItemTarget.Hidden -Each $script:ResultJsonTerm
        }
    }
}

# The common tab of every preference type (ADR-0011), after the type's own fields.
$script:ResultJsonCommon = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Field, [object]$Preference)

    foreach ($name in 'Description', 'StopOnError', 'RunAsUser', 'RemoveWhenNotApplied', 'ApplyOnce') {
        $Field[$name] = $Preference.$name
    }

    $Field['Target'] = & $script:ResultJsonTarget -ItemTarget $Preference.Target
    $Field
}

# Each projected type's name in the contract, Object (decision 162 item 1): written here, never
# derived from the engine's type name, so renaming an engine type cannot change the JSON. A spec
# holds its keys to the projections'.
$script:ResultJsonObject = [ordered]@{
    'GpoHammer.GpoPermission'                = 'GpoPermission'
    'GpoHammer.SecurityTemplateSetting'      = 'SecurityTemplateSetting'
    'GpoHammer.RegistryPolRecord'            = 'RegistryPolRecord'
    'GpoHammer.RegistryPolFile'              = 'RegistryPolFile'
    'GpoHammer.AdmxPolicy'                   = 'AdmxPolicy'
    'GpoHammer.Certificate'                  = 'Certificate'
    'GpoHammer.PreferenceDriveMap'           = 'PreferenceDriveMap'
    'GpoHammer.PreferenceRegistryItem'       = 'PreferenceRegistryItem'
    'GpoHammer.PreferenceRegistryCollection' = 'PreferenceRegistryCollection'
    'GpoHammer.PreferenceManagedFile'        = 'PreferenceManagedFile'
    'GpoHammer.PreferenceManagedFolder'      = 'PreferenceManagedFolder'
    'GpoHammer.PreferenceShortcut'           = 'PreferenceShortcut'
    'GpoHammer.PreferenceScheduledTask'      = 'PreferenceScheduledTask'
    'GpoHammer.PreferenceLocalGroup'         = 'PreferenceLocalGroup'
    'GpoHammer.PreferenceLocalUser'          = 'PreferenceLocalUser'
    'GpoHammer.PreferenceSetting'            = 'PreferenceSetting'
    'GpoHammer.EmptyContentFile'             = 'EmptyContentFile'
    'GpoHammer.AuditSubcategory'             = 'AuditSubcategory'
    'GpoHammer.GlobalAuditEntry'             = 'GlobalAuditEntry'
    'GpoHammer.RedirectedFolder'             = 'RedirectedFolder'
    'GpoHammer.FirewallRule'                 = 'FirewallRule'
    'GpoHammer.ConnectionSecurityRule'       = 'ConnectionSecurityRule'
    'GpoHammer.MainModeRule'                 = 'MainModeRule'
    'GpoHammer.AppLockerRule'                = 'AppLockerRule'
}

# Each value type's projection (ADR-0012 rule 4), by type name: the fields it exposes, in order,
# after its Object. Position and the raw item a read keeps are left out: they are where a value
# was found, not what it is.
$script:ResultJsonProjection = [ordered]@{
    'GpoHammer.GpoPermission'                = {
        param ([object]$Value)

        $custom = $null

        if ($null -ne $Value.Custom) {
            $custom = [ordered]@{ Directory = $Value.Custom.Directory; Sysvol = $Value.Custom.Sysvol }
        }

        [ordered]@{
            Principal = & $script:ResultJsonPrincipal -Principal $Value.Principal
            Level     = $Value.Level
            DenyApply = $Value.DenyApply
            Custom    = $custom
            Cleanup   = $Value.Cleanup
            Dead      = $Value.Dead
        }
    }
    'GpoHammer.SecurityTemplateSetting'      = {
        param ([object]$Value)

        # Its value by its kind: principals, a service's start mode and SDDL, or plain values.
        $setting = if ($Value.Kind -in 'PrincipalList', 'GroupMembership') {
            , (& $script:ResultJsonList -Item $Value.Value -Each $script:ResultJsonPrincipal)
        } elseif ($Value.Kind -eq 'Service') {
            [ordered]@{ StartMode = $Value.Value.StartMode; Sddl = $Value.Value.Sddl }
        } elseif ($Value.Kind -eq 'ObjectSecurity') {
            [ordered]@{ Propagation = $Value.Value.Propagation; Sddl = $Value.Value.Sddl }
        } else {
            , (& $script:ResultJsonValue -Value $Value.Value)
        }

        [ordered]@{
            Section      = $Value.Section
            Kind         = $Value.Kind
            Key          = $Value.Key
            Identity     = $Value.Identity
            Group        = & $script:ResultJsonPrincipal -Principal $Value.Group
            Relation     = $Value.Relation
            RegistryType = $Value.RegistryType
            Value        = $setting
            DeadSid      = & $script:ResultJsonList -Item $Value.DeadSid -Each { param ($Sid) [string]$Sid }
            DeadGroup    = $Value.DeadGroup
            Line         = [string]$Value.Line.Raw
        }
    }
    'GpoHammer.RegistryPolRecord'            = {
        param ([object]$Value)

        [ordered]@{
            Key      = $Value.Key
            Value    = $Value.Value
            Type     = $Value.Type
            TypeName = $Value.TypeName
            Data     = [System.Convert]::ToHexString([byte[]]$Value.Data)
        }
    }
    'GpoHammer.RegistryPolFile'              = {
        param ([object]$Value)

        [ordered]@{
            Path   = $Value.Path
            Record = & $script:ResultJsonList -Item $Value.Record -Each $script:ResultJsonValue
        }
    }
    'GpoHammer.AdmxPolicy'                   = {
        param ([object]$Value)

        # The ADMX definition is left out: it is the central store's, not the policy's value.
        $element = [ordered]@{}

        foreach ($id in & $script:ResultJsonElementId -Policy $Value) {
            $element[$id] = & $script:ResultJsonElement -Value $Value.Element[$id]
        }

        [ordered]@{ Name = $Value.Name; Display = $Value.Display; State = $Value.State; Element = $element }
    }
    'GpoHammer.Certificate'                  = {
        param ([object]$Value)

        $provider = $null

        if ($null -ne $Value.KeyProvider) {
            $key = $Value.KeyProvider
            $provider = [ordered]@{ Container = $key.Container; Provider = $key.Provider }
        }

        $certificate = [ordered]@{
            Side        = $Value.Side
            Store       = $Value.Store
            Thumbprint  = $Value.Thumbprint
            Der         = [System.Convert]::ToHexString([byte[]]$Value.Der)
            File        = $Value.File
            Owner       = & $script:ResultJsonPrincipal -Principal $Value.Owner
            KeyProvider = $provider
            Order       = $Value.Order
        }

        # The Properties dialog's settings (decision 608): null when left out, a list as an array.
        foreach ($setting in $script:CertificateDialog) {
            $shown = $null

            if ($null -ne $Value.PSObject.Properties[$setting.Field]) {
                $shown = $Value.PSObject.Properties[$setting.Field].Value
            }

            if ($shown -is [array]) {
                $shown = [string[]]@($shown)
            }
            $certificate[$setting.Field] = $shown
        }

        $certificate
    }
    'GpoHammer.PreferenceDriveMap'           = {
        param ([object]$Value)

        $field = [ordered]@{}

        foreach ($name in 'Letter', 'FirstAvailableFrom', 'Action', 'Location', 'Label', 'Reconnect', 'ThisDrive',
            'AllDrives') {
            $field[$name] = $Value.$name
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceRegistryItem'       = {
        param ([object]$Value)

        $field = [ordered]@{}

        foreach ($name in 'Action', 'Hive', 'KeyPath', 'ValueName', 'ValueType') {
            $field[$name] = $Value.$name
        }

        $field['ValueData'] = & $script:ResultJsonValue -Value $Value.ValueData
        # Decision 529: the registry collection the item sits in, empty at the top of the file.
        $field['Collection'] = & $script:ResultJsonList -Item $Value.Collection -Each {
            param ($Name)
            [string]$Name
        }
        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceRegistryCollection' = {
        # Decision 529: a registry collection's own settings; its items are values of their own.
        param ([object]$Value)

        # Decision 531: the collections it sits in, outermost first, empty at the top of the file.
        $parents = & $script:ResultJsonList -Item $Value.Path -Each {
            param ($Name)
            [string]$Name
        }

        [ordered]@{
            Name        = $Value.Name
            Path        = $parents
            Disabled    = $Value.Disabled
            StopOnError = $Value.StopOnError
            RunAsUser   = $Value.RunAsUser
            Description = $Value.Description
            Target      = & $script:ResultJsonTarget -ItemTarget $Value.Target
        }
    }
    'GpoHammer.PreferenceManagedFile'        = {
        param ([object]$Value)

        $field = [ordered]@{}

        foreach ($name in 'Action', 'SourceFiles', 'DestinationFile', 'DestinationFolder', 'DeleteFiles',
            'SuppressErrors', 'ReadOnly', 'Hidden', 'Archive') {
            $field[$name] = $Value.$name
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceManagedFolder'      = {
        param ([object]$Value)

        $field = [ordered]@{}

        foreach ($name in 'Action', 'Path', 'DeleteThisFolderIfEmptied', 'RecursivelyDeleteAllSubfoldersIfEmptied',
            'DeleteAllFilesInTheFolders', 'AllowDeletionOfReadOnlyFilesFolders',
            'IgnoreErrorsForFilesFoldersThatCannotBeDeleted', 'ReadOnly', 'Hidden', 'Archive') {
            $field[$name] = $Value.$name
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceShortcut'           = {
        param ([object]$Value)

        $field = [ordered]@{}

        foreach ($name in 'Action', 'ShortcutPath', 'TargetType', 'TargetPath', 'Arguments', 'StartIn',
            'ShortcutKey', 'Run', 'Comment', 'IconFilePath', 'IconIndex') {
            $field[$name] = $Value.$name
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceScheduledTask'      = {
        # The task as declared (PRD-0012); its Author is stamped, never compared (decision 177).
        param ([object]$Value)

        $field = [ordered]@{
            Type   = $Value.Type
            Name   = $Value.Name
            Action = $Value.Action
            Task   = & $script:ResultJsonValue -Value $Value.Task
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceLocalGroup'         = {
        # The group as declared (PRD-0013); the members a read stripped are a cleanup, not a value.
        param ([object]$Value)

        $field = [ordered]@{
            Action    = $Value.Action
            GroupName = $Value.GroupName
            GroupSid  = $Value.GroupSid
            Group     = & $script:ResultJsonValue -Value $Value.Group
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceLocalUser'          = {
        param ([object]$Value)

        $field = [ordered]@{
            Action         = $Value.Action
            UserName       = $Value.UserName
            BuiltInAccount = $Value.BuiltInAccount
            User           = & $script:ResultJsonValue -Value $Value.User
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.PreferenceSetting'            = {
        # A preference setting as declared (decision 205): its type's table names the properties.
        param ([object]$Value)

        $field = [ordered]@{
            Type     = $Value.Type
            Kind     = $Value.Kind
            Action   = $Value.Action
            Name     = $Value.Name
            Property = & $script:ResultJsonValue -Value $Value.Property
            List     = & $script:ResultJsonValue -Value $Value.List
        }

        & $script:ResultJsonCommon -Field $field -Preference $Value
    }
    'GpoHammer.EmptyContentFile'             = {
        param ([object]$Value)

        [ordered]@{
            Id          = & $script:ResultJsonGuid -Id $Value.Id
            DisplayName = $Value.DisplayName
            Path        = $Value.Path
            Reason      = $Value.Reason
        }
    }
    'GpoHammer.AuditSubcategory'             = {
        param ([object]$Value)

        [ordered]@{
            Name      = $Value.Name
            Guid      = $Value.Guid
            Inclusion = $Value.Inclusion
        }
    }
    'GpoHammer.GlobalAuditEntry'             = {
        param ([object]$Value)

        # A machine-relative principal (decision 216) is its word, never a SID.
        $principal = if ($Value.Principal -is [string]) {
            $Value.Principal
        } else {
            & $script:ResultJsonPrincipal -Principal $Value.Principal
        }

        [ordered]@{
            List      = $Value.List
            Principal = $principal
            Audit     = $Value.Audit
            Rights    = & $script:ResultJsonList -Item $Value.Rights -Each { param ($Word) [string]$Word }
            Mask      = $Value.Mask
            Dead      = $Value.Dead
        }
    }
    'GpoHammer.RedirectedFolder'             = {
        param ([object]$Value)

        $targetOf = {
            param ([object]$Target)

            [ordered]@{
                Group                = & $script:ResultJsonPrincipal -Principal $Target
                TargetFolderLocation = $Target.TargetFolderLocation
                RootPath             = $Target.RootPath
            }
        }

        $targets = & $script:ResultJsonList -Item $Value.RedirectionTarget -Each $targetOf

        [ordered]@{
            Folder                          = $Value.Folder
            Name                            = $Value.Name
            Id                              = $Value.Id
            Setting                         = $Value.Setting
            RedirectionTarget               = $targets
            GrantTheUserExclusiveRights     = $Value.GrantTheUserExclusiveRights
            MoveTheContentsToTheNewLocation = $Value.MoveTheContentsToTheNewLocation
            PolicyRemoval                   = $Value.PolicyRemoval
        }
    }
    'GpoHammer.FirewallRule'                 = {
        param ([object]$Value)

        # PRD-0017: the rule as declared; Id and Version are the GPO's (null for a rule not yet held).
        [ordered]@{
            Direction = $Value.Direction
            Id        = $Value.Id
            Version   = $Value.Version
            Name      = $Value.Name
            Rule      = & $script:ResultJsonValue -Value $Value.Rule
            Platform  = $Value.Platform
            DeadSid   = & $script:ResultJsonList -Item $Value.DeadSid -Each { param ($Sid) [string]$Sid }
        }
    }
    'GpoHammer.ConnectionSecurityRule'       = {
        param ([object]$Value)

        # PRD-0018: the rule as declared; Id and Version are the GPO's (null for a rule not yet held).
        [ordered]@{
            Id      = $Value.Id
            Version = $Value.Version
            Name    = $Value.Name
            Rule    = & $script:ResultJsonValue -Value $Value.Rule
        }
    }
    'GpoHammer.MainModeRule'                 = {
        param ([object]$Value)

        # Decision 568: the rule as declared; Id and Version are the GPO's (null for a rule not yet held).
        [ordered]@{
            Id      = $Value.Id
            Version = $Value.Version
            Name    = $Value.Name
            Rule    = & $script:ResultJsonValue -Value $Value.Rule
        }
    }
    'GpoHammer.AppLockerRule'                = {
        param ([object]$Value)

        # PRD-0023: the rule as declared, in its collection; the stored text is not what it is.
        [ordered]@{
            Collection = $Value.Collection
            Id         = $Value.Id
            Name       = $Value.Name
            Rule       = & $script:ResultJsonValue -Value $Value.Rule
        }
    }
}

# The engine's preference types that are never a drift item's value: parts of one, or a read's raw
# form. A spec holds every type made in src/engine/Preference*.ps1 to this list or the projections.
$script:ResultJsonNotValue = @(
    'GpoHammer.PreferenceFile', 'GpoHammer.PreferenceItem', 'GpoHammer.PreferenceNode',
    'GpoHammer.PreferenceAttribute', 'GpoHammer.PreferenceTarget', 'GpoHammer.PreferenceTargetTerm',
    'GpoHammer.PreferenceItemTarget', 'GpoHammer.PreferenceTargetContent', 'GpoHammer.PreferenceCollection'
)

# An ADMX policy's element IDs in ADMX order; none for a policy that holds no elements.
$script:ResultJsonElementId = {
    [CmdletBinding()]
    param ([object]$Policy)

    if ($null -ne $Policy.Element) {
        @($Policy.Element.Keys)
    }
}

# An ADMX element's value: a .pol read's typed value unwrapped; text, a number, a boolean, a list,
# or an explicit-value list as an object of its pairs.
$script:ResultJsonElement = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($null -ne $Value -and $Value.PSObject.TypeNames -contains 'GpoHammer.AdmxElementValue') {
        & $script:ResultJsonValue -Value $Value.Value
    } else {
        & $script:ResultJsonValue -Value $Value
    }
}

# Whether a dictionary is a link order's link: its flags, and its order unless only they changed.
$script:ResultJsonIsLink = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Value)

    $keys = @($Value.Keys | ForEach-Object -Process { [string]$_ })
    $other = @($keys | Where-Object -FilterScript { $_ -cnotin 'order', 'enabled', 'noOverride' })

    $other.Count -eq 0 -and $keys -ccontains 'enabled' -and $keys -ccontains 'noOverride'
}

# Any value: a scalar as itself, a GUID braced, bytes as hex, a link by its order and flags, a
# dictionary as an object, a list as an array, a typed object by its projection. Anything else is
# marked Unprojected with its type: it was added to the engine without a projection.
$script:ResultJsonValue = {
    [CmdletBinding()]
    param ([object]$Value)

    $typeName = if ($null -ne $Value) { $Value.PSObject.TypeNames[0] }

    if ($null -eq $Value) {
        $null
    } elseif ($Value -is [string]) {
        [string]$Value
    } elseif ($Value -is [bool] -or ($Value.GetType().IsPrimitive -and $Value -isnot [char])) {
        $Value
    } elseif ($Value -is [guid]) {
        & $script:ResultJsonGuid -Id $Value
    } elseif ($Value -is [byte[]]) {
        [System.Convert]::ToHexString($Value)
    } elseif ($script:ResultJsonProjection.Contains($typeName)) {
        $projected = [ordered]@{ Object = $script:ResultJsonObject[$typeName] }

        foreach ($pair in (& $script:ResultJsonProjection[$typeName] $Value).GetEnumerator()) {
            $projected[$pair.Key] = $pair.Value
        }

        $projected
    } elseif ($Value -is [System.Collections.IDictionary] -and (& $script:ResultJsonIsLink -Value $Value)) {
        # A link order's link (LinkOrder.ps1); a change to its flags alone carries no order.
        [ordered]@{
            Object     = 'Link'
            Order      = $Value['order']
            Enabled    = $Value['enabled']
            NoOverride = $Value['noOverride']
        }
    } elseif ($Value -is [System.Collections.IDictionary]) {
        $pairs = [ordered]@{}

        foreach ($key in $Value.Keys) {
            $pairs[[string]$key] = & $script:ResultJsonValue -Value $Value[$key]
        }

        $pairs
    } elseif ($Value -is [System.Collections.IEnumerable]) {
        , (& $script:ResultJsonList -Item $Value -Each $script:ResultJsonValue)
    } else {
        # Decision 162 item 3: not a throw, which would lose an apply's whole record after its
        # writes. The value's text still carries it; a spec fails on the type in the engine.
        [ordered]@{ Object = 'Unprojected'; Type = $typeName }
    }
}

# A value's text: the result table's short form, an ADMX policy as its state and elements, or null
# for no value.
$script:ResultJsonText = {
    [CmdletBinding()]
    param ([string]$Part, [object]$Value)

    if ($null -eq $Value) {
        $null
    } elseif ($Value.PSObject.TypeNames[0] -eq 'GpoHammer.AdmxPolicy') {
        $elements = @(foreach ($id in & $script:ResultJsonElementId -Policy $Value) {
                $one = $Value.Element[$id]

                if ($null -ne $one -and $one.PSObject.TypeNames -contains 'GpoHammer.AdmxElementValue') {
                    $one = $one.Value
                }

                "${id}: $(& $script:ResultTableElement -Value $one)"
            })
        $text = [string]$Value.State

        if ($elements.Count -gt 0) {
            $text += '; ' + ($elements -join ', ')
        }

        $text
    } else {
        [string](& $script:ResultTableValue -Part $Part -Value $Value)
    }
}

# A drift item, with its values' texts after its values.
$script:ResultJsonDrift = {
    [CmdletBinding()]
    param ([object]$Item)

    $drift = [ordered]@{
        Kind        = $Item.Kind
        Definition  = $Item.Definition
        Part        = $Item.Part
        Subject     = & $script:ResultJsonValue -Value $Item.Subject
        Action      = $Item.Action
        Current     = & $script:ResultJsonValue -Value $Item.Current
        Desired     = & $script:ResultJsonValue -Value $Item.Desired
        CurrentText = & $script:ResultJsonText -Part $Item.Part -Value $Item.Current
        DesiredText = & $script:ResultJsonText -Part $Item.Part -Value $Item.Desired
        Cleanup     = $Item.Cleanup
        Note        = $Item.Note
    }

    # Decision 512 item 21: the owning team, written only when plan set one (a teams file exists).
    $team = $Item.PSObject.Properties['Team']

    if ($null -ne $team -and $null -ne $team.Value) {
        $drift['Team'] = [string]$team.Value
    }

    $drift
}

# A write: what apply changed, by its target, with its values' texts.
$script:ResultJsonWrite = {
    [CmdletBinding()]
    param ([object]$Item)

    [ordered]@{
        Kind        = $Item.Kind
        Definition  = $Item.Definition
        Target      = $Item.Target
        Action      = $Item.Action
        Current     = & $script:ResultJsonValue -Value $Item.Current
        Desired     = & $script:ResultJsonValue -Value $Item.Desired
        CurrentText = & $script:ResultJsonText -Part $Item.Target -Value $Item.Current
        DesiredText = & $script:ResultJsonText -Part $Item.Target -Value $Item.Desired
    }
}

# A refusal: its category and message (decision 502: no ADR); the exception is .NET's shape, not the contract.
$script:ResultJsonRefusal = {
    [CmdletBinding()]
    param ([object]$Refusal)

    if ($null -ne $Refusal) {
        [ordered]@{ Category = $Refusal.Category; Message = $Refusal.Message }
    }
}

# The envelope's head, the same for both results.
$script:ResultJsonHead = {
    [CmdletBinding()]
    param ([string]$Result, [object]$From)

    [ordered]@{
        FormatVersion = $script:ResultJsonFormatVersion
        Result        = $Result
        Mode          = $From.Mode
        Outcome       = $From.Outcome
        ExitCode      = $From.ExitCode
        Path          = $From.Path
        Server        = $From.Server
    }
}

# A validation result's document (decisions 380, 390): no Server, as validate reads no domain. A
# report row is written field for field; its Value is the declared value, already JSON's types.
$script:ResultJsonValidation = {
    [CmdletBinding()]
    param ([object]$Result)

    $document = [ordered]@{
        FormatVersion   = $script:ResultJsonFormatVersion
        Result          = 'Validate'
        Mode            = $Result.Mode
        Outcome         = $Result.Outcome
        ExitCode        = $Result.ExitCode
        Path            = $Result.Path
        WorkingMode     = $Result.WorkingMode
        ReapplyInterval = $Result.ReapplyInterval
        CentralStore    = [ordered]@{ Path = $Result.CentralStore.Path; From = $Result.CentralStore.From }
    }
    $document['Error'] = & $script:ResultJsonList -Item $Result.Error -Each {
        param ($One)

        [ordered]@{
            RuleId   = $One.RuleId
            Category = $One.Category
            File     = $One.File
            Line     = $One.Line
            Column   = $One.Column
            Path     = $One.Path
            Given    = $One.Given
            Allowed  = if ($null -ne $One.Allowed) { , [string[]]@($One.Allowed) } else { $null }
            Message  = $One.Message
        }
    }
    $document['LeftToPlan'] = & $script:ResultJsonList -Item $Result.LeftToPlan -Each {
        param ($One)

        [ordered]@{ Kind = $One.Kind; Count = $One.Count; Subject = [string[]]@($One.Subject) }
    }
    $document['Report'] = & $script:ResultJsonList -Item $Result.Report -Each $script:ResultJsonReportRow
    $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $Result.Refusal
    $document
}


# A settings report row, written field for field; its Value is the declared value, already JSON's types.
# The validation result's Report and the modeling report's settings share it (decisions 390, 472). A
# modeling report's rows are made from the definitions in memory, so their Source is null.
$script:ResultJsonReportRow = {
    [CmdletBinding()]
    param ([object]$One)

    $rowSource = $null

    if ($null -ne $One.Source) {
        $rowSource = [ordered]@{ Path = $One.Source.Path; Sha256 = $One.Source.Sha256 }
    }

    [ordered]@{
        Definition      = $One.Definition
        Node            = $One.Node
        Gpmc            = $One.Gpmc
        Heading         = [string[]]@($One.Heading)
        Label           = $One.Label
        Value           = $One.Value
        Display         = $One.Display
        IsDefault       = $One.IsDefault
        Pointer         = $One.Pointer
        EntryId         = $One.EntryId
        Source          = $rowSource
        CatalogVersion  = $One.CatalogVersion
        AdmxCatalogHash = $One.AdmxCatalogHash
    }
}

# A computer or user the modeling report walked, or null when none was given.
$script:ResultJsonModelingSubject = {
    [CmdletBinding()]
    param ([object]$Subject)

    if ($null -ne $Subject) {
        [ordered]@{
            Kind               = $Subject.Kind
            Name               = $Subject.Name
            DistinguishedName  = $Subject.DistinguishedName
            Domain             = $Subject.Domain
            Sid                = $Subject.Sid
            GroupSid           = [string[]]@($Subject.GroupSid)
            IsDomainController = [bool]$Subject.IsDomainController
            Path               = [string[]]@($Subject.Path)
        }
    }
}

# A modeling report's document (decision 472): no Mode, Outcome or Server, as modeling is no run. The
# lists are always arrays; a refused report has empty ones and its Refusal.
$script:ResultJsonModeling = {
    [CmdletBinding()]
    param ([object]$Report)

    $document = [ordered]@{
        FormatVersion = $script:ResultJsonFormatVersion
        Result        = 'Modeling'
        Computer      = & $script:ResultJsonModelingSubject -Subject $Report.Computer
        User          = & $script:ResultJsonModelingSubject -Subject $Report.User
        Site          = $Report.Site
    }

    if ($null -ne $Report.Loopback) {
        $document['Loopback'] = [ordered]@{
            Mode      = $Report.Loopback.Mode
            Gpo       = $Report.Loopback.Gpo
            Condition = $Report.Loopback.Condition
        }
    } else {
        $document['Loopback'] = $null
    }

    $document['Gpo'] = & $script:ResultJsonList -Item $Report.Gpo -Each {
        param ($One)

        [ordered]@{
            Side       = $One.Side
            Name       = $One.Name
            Domain     = $One.Domain
            GpoId      = & $script:ResultJsonGuid -Id $One.GpoId
            Scope      = $One.Scope
            LinkOrder  = $One.LinkOrder
            Enforced   = [bool]$One.Enforced
            Applies    = [bool]$One.Applies
            Reason     = $One.Reason
            Group      = $One.Group
            Condition  = $One.Condition
            Foreign    = [bool]$One.Foreign
            Precedence = $One.Precedence
        }
    }
    $document['Setting'] = & $script:ResultJsonList -Item $Report.Setting -Each {
        param ($One)

        [ordered]@{
            Side      = $One.Side
            Kind      = $One.Kind
            Key       = $One.Key
            Gpo       = $One.Gpo
            Condition = $One.Condition
            RunOrder  = $One.RunOrder
            Row       = & $script:ResultJsonList -Item $One.Row -Each $script:ResultJsonReportRow
        }
    }
    $document['Difference'] = & $script:ResultJsonList -Item $Report.Difference -Each {
        param ($One)

        [ordered]@{ Scope = $One.Scope; Gpo = $One.Gpo; Text = $One.Text }
    }
    $document['Note'] = & $script:ResultJsonList -Item $Report.Note -Each {
        param ($One)

        [string]$One
    }
    $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $Report.Refusal
    $document
}

function ConvertTo-ResultJson {
    <#
        .SYNOPSIS
            Renders a run, import, validation or modeling result as the result JSON, one versioned
            document.

        .DESCRIPTION
            Emits one string: the result as JSON, described by src/schema/result.schema.json
. FormatVersion comes first, then Result (Run or Import), then the result's
            own properties under their own names. For a run: Mode, Outcome, ExitCode, Path,
            WorkingMode, CleanTreeGate, Server, Drift, EmptyContentFile, Binding, Write, Remaining,
            Note and Refusal. For an import: Mode, Outcome, ExitCode, Path, Server, File, Cleanup,
            Note and Refusal. For a mirror (Result Mirror): Outcome, ExitCode, Path, Server, Written,
            Removed, PushOutcome, Unreadable (Id, DistinguishedName, Definition), Note and Refusal.
            For a requirements run (Result Requirements): Outcome, ExitCode, Path, SeedFile,
            Requirement (Kind, Name, NamedBy, State) and Refusal. For a seed run (Result Seed):
            Outcome, ExitCode, Path, SeedFile, Gpo (Blueprint, Definition), File (Path, Kind,
            Action), Kept (Scope, Gpo, Id, Enabled, NoOverride), Cleanup (Kind, Definition, Part,
            Subject, Reason), Failure (Entry, Reason) and Refusal. For a central store run (Result
            CentralStore): Outcome, ExitCode, Path, Server, File (Path, Kind, Action) and Refusal.
            For a validation (Result Validate): Mode,
            Outcome, ExitCode, Path, WorkingMode, CentralStore, Error, LeftToPlan, Report and
            Refusal. For a modeling report (Result Modeling): Computer, User, Site,
            Loopback, Gpo, Setting, Difference, Note and Refusal; its settings' rows are a
            validation's Report rows.

            A drift item's and a write's Current and Desired are projected by their type to the
            fields it exposes, with an Object property naming the type, and CurrentText and
            DesiredText beside them: the result table's short form. A refusal is its Category
            and Message, never its exception. GUIDs are braced upper-case, bytes upper-case hex;
            every property is present, a list an array. A value of a type with no projection is
            written { Object: Unprojected, Type }, its text still beside it.

        .PARAMETER RunResult
            A GpoHammer.RunResult, from Invoke-GpoHammer.

        .PARAMETER ImportResult
            A GpoHammer.ImportResult, from Import-DeclarationSet or Import-ScopesFile.

        .PARAMETER MirrorResult
            A GpoHammer.MirrorResult, from Invoke-Mirror.

        .PARAMETER RequirementResult
            A GpoHammer.RequirementResult, from Get-Requirement.

        .PARAMETER SeedResult
            A GpoHammer.SeedResult, from Invoke-Seed.

        .PARAMETER CentralStoreResult
            A GpoHammer.CentralStoreResult, from Set-CentralStore.

        .PARAMETER ValidationResult
            A GpoHammer.ValidationResult, from Invoke-GpoHammer -Mode Validate.

        .PARAMETER ModelingReport
            A GpoHammer.ModelingReport, from Get-ModelingReport.

        .EXAMPLE
            ConvertTo-ResultJson -RunResult (Invoke-GpoHammer -Mode Plan -Path $policy)

            Returns the plan as one JSON document.

        .EXAMPLE
            Get-ModelingReport -Path $policy -Computer PC01 | ConvertTo-ResultJson | Set-Content modeling.json

            Writes the modeling report as one JSON document, for the Studio's Modeling view.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Run')]
    [OutputType([string])]
    param (
        # A run result.
        [Parameter(Mandatory, ParameterSetName = 'Run')]
        [PSTypeName('GpoHammer.RunResult')]
        [object]$RunResult,

        # An import result.
        [Parameter(Mandatory, ParameterSetName = 'Import')]
        [PSTypeName('GpoHammer.ImportResult')]
        [object]$ImportResult,

        # A mirror result.
        [Parameter(Mandatory, ParameterSetName = 'Mirror')]
        [PSTypeName('GpoHammer.MirrorResult')]
        [object]$MirrorResult,

        # A requirements result.
        [Parameter(Mandatory, ParameterSetName = 'Requirement')]
        [PSTypeName('GpoHammer.RequirementResult')]
        [object]$RequirementResult,

        # A seed result.
        [Parameter(Mandatory, ParameterSetName = 'Seed')]
        [PSTypeName('GpoHammer.SeedResult')]
        [object]$SeedResult,

        # A central store result.
        [Parameter(Mandatory, ParameterSetName = 'CentralStore')]
        [PSTypeName('GpoHammer.CentralStoreResult')]
        [object]$CentralStoreResult,

        # A validation result.
        [Parameter(Mandatory, ParameterSetName = 'Validate')]
        [PSTypeName('GpoHammer.ValidationResult')]
        [object]$ValidationResult,

        # A modeling report.
        [Parameter(Mandatory, ParameterSetName = 'Modeling', ValueFromPipeline)]
        [PSTypeName('GpoHammer.ModelingReport')]
        [object]$ModelingReport
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Run') {
            $document = & $script:ResultJsonHead -Result 'Run' -From $RunResult
            # Decision 408 item 10: how the run's policy/ reaches the domain, after Path.
            $document.Insert(6, 'WorkingMode', $RunResult.WorkingMode)
            $document.Insert(7, 'ReapplyInterval', $RunResult.ReapplyInterval)
            $document.Insert(8, 'CleanTreeGate', $RunResult.CleanTreeGate)
            $document['Drift'] = & $script:ResultJsonList -Item $RunResult.Drift -Each $script:ResultJsonDrift
            $document['EmptyContentFile'] = & $script:ResultJsonList -Item $RunResult.EmptyContentFile -Each {
                param ($One)

                $empty = & $script:ResultJsonValue -Value $One
                $empty.Remove('Object')
                $empty
            }
            $document['Binding'] = & $script:ResultJsonList -Item $RunResult.Binding -Each {
                param ($One)

                [ordered]@{
                    Kind       = $One.Kind
                    Definition = $One.Definition
                    Id         = & $script:ResultJsonGuid -Id $One.Id
                    Source     = $One.Source
                    Name       = $One.Name
                }
            }
            $document['Write'] = & $script:ResultJsonList -Item $RunResult.Write -Each $script:ResultJsonWrite
            $left = $RunResult.Remaining
            $document['Remaining'] = & $script:ResultJsonList -Item $left -Each $script:ResultJsonDrift
            $document['Note'] = & $script:ResultJsonList -Item $RunResult.Note -Each {
                param ($One)

                [string]$One
            }

            # Decision 572 item 8: the reference GPOs, after Note; a run result made before them has none.
            $referenceFound = $RunResult.PSObject.Properties['Reference']

            if ($null -ne $referenceFound) {
                $document['Reference'] = & $script:ResultJsonList -Item $referenceFound.Value -Each {
                    param ($One)

                    [ordered]@{
                        Definition = [string]$One.Definition
                        Name       = [string]$One.Name
                        Kind       = [string]$One.Kind
                        Note       = $One.Note
                        Part       = @(foreach ($part in @($One.Part)) {
                                [ordered]@{ Part = $part.Part; At = $part.At; Reason = $part.Reason }
                            })
                        Computer   = [int]$One.Computer
                        User       = [int]$One.User
                        Date       = $One.Date
                        By         = $One.By
                        Notice     = @(foreach ($notice in @($One.Notice)) {
                                [ordered]@{ Code = $notice.Code; Text = $notice.Text }
                            })
                    }
                }
            }

            $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $RunResult.Refusal
        } elseif ($PSCmdlet.ParameterSetName -eq 'Import') {
            $document = & $script:ResultJsonHead -Result 'Import' -From $ImportResult
            $document['File'] = & $script:ResultJsonList -Item $ImportResult.File -Each {
                param ($One)

                [ordered]@{ Path = $One.Path; Kind = $One.Kind; Action = $One.Action }
            }
            $document['Cleanup'] = & $script:ResultJsonList -Item $ImportResult.Cleanup -Each {
                param ($One)

                [ordered]@{
                    Kind       = $One.Kind
                    Definition = $One.Definition
                    Part       = $One.Part
                    Subject    = $One.Subject
                    Reason     = $One.Reason
                }
            }
            $document['Note'] = & $script:ResultJsonList -Item $ImportResult.Note -Each {
                param ($One)

                [string]$One
            }
            $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $ImportResult.Refusal
        } elseif ($PSCmdlet.ParameterSetName -eq 'Mirror') {
            # A mirror has no Mode: it reads the whole domain, always.
            $document = [ordered]@{
                FormatVersion = $script:ResultJsonFormatVersion
                Result        = 'Mirror'
                Outcome       = $MirrorResult.Outcome
                ExitCode      = $MirrorResult.ExitCode
                Path          = $MirrorResult.Path
                Server        = $MirrorResult.Server
            }
            $document['Written'] = & $script:ResultJsonList -Item $MirrorResult.Written -Each {
                param ($One)

                [string]$One
            }
            $document['Removed'] = & $script:ResultJsonList -Item $MirrorResult.Removed -Each {
                param ($One)

                [string]$One
            }
            $document['PushOutcome'] = $MirrorResult.PushOutcome
            $document['Unreadable'] = & $script:ResultJsonList -Item $MirrorResult.Unreadable -Each {
                param ($One)

                [ordered]@{
                    Id                = & $script:ResultJsonGuid -Id $One.Id
                    DistinguishedName = $One.DistinguishedName
                    Definition        = $One.Definition
                }
            }
            $document['Note'] = & $script:ResultJsonList -Item $MirrorResult.Note -Each {
                param ($One)

                [string]$One
            }
            $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $MirrorResult.Refusal
        } elseif ($PSCmdlet.ParameterSetName -eq 'Requirement') {
            # Like a mirror, a requirements run has no Mode.
            $document = [ordered]@{
                FormatVersion = $script:ResultJsonFormatVersion
                Result        = 'Requirements'
                Outcome       = $RequirementResult.Outcome
                ExitCode      = $RequirementResult.ExitCode
                Path          = $RequirementResult.Path
                SeedFile      = $RequirementResult.SeedFile
            }
            $document['Requirement'] = & $script:ResultJsonList -Item $RequirementResult.Requirement -Each {
                param ($One)

                [ordered]@{ Kind = $One.Kind; Name = $One.Name; NamedBy = $One.NamedBy; State = $One.State }
            }
            $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $RequirementResult.Refusal
        } elseif ($PSCmdlet.ParameterSetName -eq 'Seed') {
            $document = [ordered]@{
                FormatVersion = $script:ResultJsonFormatVersion
                Result        = 'Seed'
                Outcome       = $SeedResult.Outcome
                ExitCode      = $SeedResult.ExitCode
                Path          = $SeedResult.Path
                SeedFile      = $SeedResult.SeedFile
            }
            $document['Gpo'] = & $script:ResultJsonList -Item $SeedResult.Gpo -Each {
                param ($One)

                [ordered]@{ Blueprint = $One.Blueprint; Definition = $One.Definition }
            }
            $document['File'] = & $script:ResultJsonList -Item $SeedResult.Files -Each {
                param ($One)

                [ordered]@{ Path = $One.Path; Kind = $One.Kind; Action = $One.Action }
            }
            # Decision 589: each link a seeded scope held and keeps, and what apply will remove.
            $document['Kept'] = & $script:ResultJsonList -Item $SeedResult.Kept -Each {
                param ($One)

                [ordered]@{
                    Scope      = $One.Scope
                    Gpo        = $One.Gpo
                    Id         = & $script:ResultJsonGuid -Id $One.Id
                    Enabled    = [bool]$One.Enabled
                    NoOverride = [bool]$One.NoOverride
                }
            }
            $document['Cleanup'] = & $script:ResultJsonList -Item $SeedResult.Cleanup -Each {
                param ($One)

                [ordered]@{
                    Kind       = $One.Kind
                    Definition = $One.Definition
                    Part       = $One.Part
                    Subject    = $One.Subject
                    Reason     = $One.Reason
                }
            }
            $document['Failure'] = & $script:ResultJsonList -Item $SeedResult.Failures -Each {
                param ($One)

                [ordered]@{ Entry = $One.Entry; Reason = $One.Reason }
            }
            $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $SeedResult.Refusal
        } elseif ($PSCmdlet.ParameterSetName -eq 'CentralStore') {
            $document = [ordered]@{
                FormatVersion = $script:ResultJsonFormatVersion
                Result        = 'CentralStore'
                Outcome       = $CentralStoreResult.Outcome
                ExitCode      = $CentralStoreResult.ExitCode
                Path          = $CentralStoreResult.Path
                Server        = $CentralStoreResult.Server
            }
            $document['File'] = & $script:ResultJsonList -Item $CentralStoreResult.File -Each {
                param ($One)

                [ordered]@{ Path = $One.Path; Kind = $One.Kind; Action = $One.Action }
            }
            $document['Refusal'] = & $script:ResultJsonRefusal -Refusal $CentralStoreResult.Refusal
        } elseif ($PSCmdlet.ParameterSetName -eq 'Validate') {
            $document = & $script:ResultJsonValidation -Result $ValidationResult
        } elseif ($PSCmdlet.ParameterSetName -eq 'Modeling') {
            $document = & $script:ResultJsonModeling -Report $ModelingReport
        }

        ConvertTo-Json -InputObject $document -Depth 100
    }
}
