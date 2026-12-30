# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Plan's compare pass - project decisions 49, 62, 74, 76, 116 and 117. Pure: the declaration set, the
# domain snapshot and the bindings are read and resolved already; every difference comes from a
# compare with its own spec, except the two items decision 76 adds and an orphan's Remove.

$script:DriftAdr = 'docs/adr/0006-output-and-errors.md'
$script:DriftNewNote = 'apply creates this GPO with New-GPO, then writes the items that follow'
# Decision 117: an orphan's Remove, by its kind, and the cleanup when its object is already gone.
$script:DriftOrphan = @{
    'gpo'        = [pscustomobject]@{
        Part = '(gpo)'
        Note = 'its definition was deleted; apply -AllowDelete deletes this GPO with Remove-GPO'
        Gone = 'its definition was deleted and the domain no longer holds the GPO; apply drops its binding'
    }
    'wmi-filter' = [pscustomobject]@{
        Part = '(wmi-filter)'
        Note = 'its definition was deleted; apply -AllowDelete deletes this WMI filter'
        Gone = 'its definition was deleted and the domain no longer holds the filter; apply drops its binding'
    }
}
# Decision 572 item 3: a reference orphan's Unbind, which never deletes the GPO.
$script:DriftUnbindNote = 'its definition was deleted; it was a reference GPO, so apply drops its binding and ' +
'keeps the GPO, which no definition then binds'

# An orphan's one drift item (project decision 117): a Remove, Subject and Current its object's name,
# or its braced GUID with a cleanup when the domain no longer holds it. A reference orphan's is an
# Unbind instead (decision 572 item 3), with the same cleanup when its GPO is gone.
$script:DriftOrphanItem = {
    [CmdletBinding()]
    param ([object]$Binding)

    $about = $script:DriftOrphan[[string]$Binding.Kind]
    $isReference = $Binding.Source -ceq 'ReferenceOrphan'
    $itemArgs = @{
        Kind       = $Binding.Kind
        Definition = $Binding.Definition
        Part       = $about.Part
        Action     = if ($isReference) { 'Unbind' } else { 'Remove' }
        Desired    = $null
    }

    if ($null -eq $Binding.Name) {
        $braced = & $script:DriftBraced -Id $Binding.Id
        New-DriftItem @itemArgs -Subject $braced -Current $braced -Cleanup $about.Gone
    } else {
        $orphanNote = if ($isReference) { $script:DriftUnbindNote } else { $about.Note }
        New-DriftItem @itemArgs -Subject $Binding.Name -Current $Binding.Name -Note $orphanNote
    }
}

# Decision 97 item 2: the command that imports the GPO into this policy/.
$script:DriftUnboundNote = 'no definition binds this GPO, so it is not managed; to manage it: ' +
"Import-DeclarationSet -Path '{0}' -Gpo '{1}'"

# A GUID as SYSVOL and the bindings file spell it.
$script:DriftBraced = {
    [CmdletBinding()]
    param ([guid]$Id)

    '{' + $Id.ToString().ToUpperInvariant() + '}'
}

# The filter a gPCWQLFilter points at, '[<domain>;{GUID};0]' (MS-GPOL 2.2.2), as its ID; null for
# none. Anything else is refused: the container adapter returns the attribute as stored.
$script:DriftFilterId = {
    [CmdletBinding()]
    param ([string]$Reference, [string]$Gpo)

    if (-not [string]::IsNullOrEmpty($Reference)) {
        if ($Reference -notmatch '^\[[^;\]]+;(\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\});0\]$') {
            $text = "GPO definition '$Gpo': the GPO's WMI filter reference '$Reference' is not " +
            "'[<domain>;{GUID};0]'"
            throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0003-declaration-model.md')
        }

        [guid]$Matches[1]
    }
}

# A GPO definition's reference block (decision 572 item 7), or null for a managed one. A definition
# object with no Reference property reads as managed.
$script:DriftReferenceBlock = {
    [CmdletBinding()]
    param ([object]$Declaration)

    $found = $Declaration.PSObject.Properties['Reference']

    if ($null -ne $found) {
        $found.Value
    }
}

# Decision 572 item 2: the note on a changed filter's drift, naming every GPO in the domain whose
# gPCWQLFilter points at it, in three groups: managed GPOs and orphans by definition name, then
# references (a reference orphan too) by definition name, then GPOs no definition binds by display
# name; each group sorted ordinally. Null when no GPO points at the filter.
$script:DriftFilteredText = {
    [CmdletBinding()]
    param ([object[]]$Container, [guid]$Filter, [hashtable]$Binding, [object]$Gpo)

    $managed = [System.Collections.Generic.List[string]]::new()
    $referenced = [System.Collections.Generic.List[string]]::new()
    $unboundGpo = [System.Collections.Generic.List[string]]::new()

    foreach ($held in $Container) {
        $bound = $Binding[[guid]$held.Id]
        $label = if ($null -ne $bound) { [string]$bound.Definition } else { [string]$held.DisplayName }
        $filterOf = & $script:DriftFilterId -Reference $held.WmiFilter -Gpo $label

        if ($filterOf -ne $Filter) {
            continue
        }

        if ($null -eq $bound) {
            $unboundGpo.Add("'$label'")
        } elseif ($bound.Source -ceq 'ReferenceOrphan' -or ($Gpo.ContainsKey($label) -and
                $null -ne (& $script:DriftReferenceBlock -Declaration $Gpo[$label]))) {
            $referenced.Add($label)
        } else {
            $managed.Add($label)
        }
    }

    $groups = @(
        foreach ($group in @(
                @($managed, 'GPO ', ''),
                @($referenced, 'reference GPO ', ', not managed'),
                @($unboundGpo, 'unbound GPO ', ', not managed'))) {
            if ($group[0].Count -gt 0) {
                $group[0].Sort([System.StringComparer]::Ordinal)
                $group[1] + ($group[0] -join ', ') + $group[2]
            }
        }
    )

    if ($groups.Count -gt 0) {
        'also filters ' + ($groups -join '; ')
    }
}

# The GPO New-GPO makes, as the create probe measured it (docs/reference/live-probes.md, project
# decision 116 item 5): the definition's name, enabled, no WMI filter, no content, and the default
# permissions on both lists (decision 39): CREATOR OWNER's pair, Enterprise Domain Controllers Read,
# Authenticated Users Apply, SYSTEM, Domain Admins and Enterprise Admins full control. Enterprise
# Admins is the forest root's -519, also in a child domain, where New-GPO grants the root's (project
# decision 431); any other difference shows in apply's re-compare.
$script:DriftNewGpo = {
    [CmdletBinding()]
    param ([string]$DisplayName, [string]$ForestRootSid)

    $admins = "$ForestRootSid-519"
    $full = 'CCDCLCSWRPWPDTLOSDRCWDWO'
    $apply = $script:GpoPermissionForms.applyGroupPolicy
    $directory = "D:PAI(A;CIIO;$full;;;CO)(A;CI;LCRPLORC;;;ED)(A;CI;LCRPLORC;;;AU)(A;CI;$full;;;SY)" +
    "(A;CI;$full;;;DA)(A;CI;$full;;;$admins)(OA;CI;CR;$apply;;AU)"
    $sysvol = 'D:P(A;OICIIO;FA;;;CO)(A;OICI;0x1200a9;;;ED)(A;OICI;0x1200a9;;;AU)(A;OICI;FA;;;SY)' +
    "(A;OICI;FA;;;DA)(A;OICI;FA;;;$admins)"

    [pscustomobject]@{
        Container = [pscustomobject]@{
            PSTypeName            = 'GpoHammer.GroupPolicyContainer'
            Id                    = [guid]::Empty
            DisplayName           = $DisplayName
            Flags                 = 0
            WmiFilter             = $null
            AccessList            = $directory
            MachineExtensionNames = $null
            UserExtensionNames    = $null
        }
        Template  = [pscustomobject]@{
            PSTypeName               = 'GpoHammer.GroupPolicyTemplate'
            Id                       = [guid]::Empty
            DisplayName              = $DisplayName
            MachineRegistryPol       = $null
            UserRegistryPol          = $null
            SecurityTemplate         = $null
            UserDrives               = $null
            MachineRegistryXml       = $null
            UserRegistryXml          = $null
            MachineFilesXml          = $null
            UserFilesXml             = $null
            MachineFoldersXml        = $null
            UserFoldersXml           = $null
            MachineShortcutsXml      = $null
            UserShortcutsXml         = $null
            MachineScheduledTasksXml = $null
            UserScheduledTasksXml    = $null
            MachineGroupsXml         = $null
            UserGroupsXml            = $null
            AdvancedAuditPolicy      = $null
            FdeployIni               = $null
            FdeployStub              = $null
            GpoComment               = $null
            MachineScriptsIni        = $null
            MachinePsScriptsIni      = $null
            UserScriptsIni           = $null
            UserPsScriptsIni         = $null
            MachineStoredScript      = @()
            UserStoredScript         = @()
            AccessList               = $sysvol
        }
    }
}

# Every compare of one GPO, in the order its definition reads: name, status, wmiFilter, comment
# (decision 300), permissions, each side's Registry.pol and certificates (project decision 118), the
# security template, the User side's drive maps (PRD-0009), each side's registry items (PRD-0010),
# each side's managed files, folders and shortcuts (PRD-0011), each side's scheduled tasks
# (PRD-0012), each side's local groups and local users (PRD-0013), each side's preference settings
# (decision 205), each side's scripts (PRD-0014), its advanced audit policy (PRD-0020), then its
# empty content files.
$script:DriftGpo = {
    [CmdletBinding()]
    param ([string]$Name, [object]$Declaration, [object]$Container, [object]$Template, [object]$Snapshot,
        [System.Collections.IDictionary]$FilterName, [System.Collections.IDictionary]$CertificateFile,
        [System.Collections.IDictionary]$ScriptFile, [object]$WiredPolicy, [object]$WirelessPolicy,
        [object]$DeployedPrinter, [object]$ApplyGroup, [System.Collections.IDictionary]$ScriptFolder)

    & $script:ImportContentSoftwareInstallation -Container $Container
    # ADR-0010 rule 9: the apply group is in the declared permissions of every GPO, a new one included.
    $fromArgs = @{
        CentralStore    = $Snapshot.CentralStore
        Content         = $Declaration.Content
        CertificateFile = $CertificateFile
        ScriptFile      = $ScriptFile
        ApplyGroup      = $ApplyGroup
    }

    if ($null -ne $ScriptFolder) {
        $fromArgs.ScriptFolder = $ScriptFolder
    }

    $declared = ConvertFrom-GpoDefinition @fromArgs
    Compare-GpoDisplayName -Gpo $Name -Current $Container.DisplayName -Desired $declared.DisplayName
    Compare-GpoStatus -Gpo $Name -Current $Container.Flags -Desired $declared.Flags

    $filterId = & $script:DriftFilterId -Reference $Container.WmiFilter -Gpo $Name
    $heldFilter = $null

    if ($null -ne $filterId) {
        $heldFilter = & $script:DriftBraced -Id $filterId

        if ($FilterName.Contains($filterId)) {
            $heldFilter = $FilterName[$filterId]
        }
    }

    Compare-WmiFilterReference -Gpo $Name -Current $heldFilter -Desired $declared.WmiFilter
    Compare-GpoComment -Gpo $Name -Current $Template.GpoComment -Desired $declared.Comment

    $readArgs = @{
        DirectoryAccessList = $Container.AccessList
        SysvolAccessList    = $Template.AccessList
        DomainSid           = $Snapshot.DomainSid
        NtAccountName       = $Snapshot.NtAccountName
    }
    $held = @(Get-GpoPermission @readArgs)
    Compare-GpoPermission -Gpo $Name -Current $held -Desired @($declared.Permission) -DomainSid $Snapshot.DomainSid

    foreach ($side in 'Machine', 'User') {
        $polArgs = @{
            Gpo          = $Name
            CentralStore = $Snapshot.CentralStore
            Side         = $side
            Current      = $Template."${side}RegistryPol"
            Desired      = $declared
        }
        Compare-RegistryPolFile @polArgs
        $certificateArgs = @{
            Gpo           = $Name
            Side          = $side
            Current       = $Template."${side}RegistryPol"
            Desired       = $declared
            NtAccountName = $Snapshot.NtAccountName
        }
        Compare-Certificate @certificateArgs
    }

    # PRD-0017: the firewall's policy version, profiles and rules. Plan names no app package, so
    # it reads none of the run machine's (decision 254 item 9).
    $firewallArgs = @{
        RegistryPol         = $Template.MachineRegistryPol
        NtAccountName       = $Snapshot.NtAccountName
        AppContainerMapping = @{}
        DomainSid           = $Snapshot.DomainSid
    }
    $heldFirewall = & $script:FirewallHeld @firewallArgs
    $compareArgs = @{ Gpo = $Name; Held = $heldFirewall; Declared = $declared }
    & $script:FirewallCompare @compareArgs -NtAccountName $Snapshot.NtAccountName

    # PRD-0023: the AppLocker rule collections and rules.
    $appLockerArgs = @{ RegistryPol = $Template.MachineRegistryPol; NtAccountName = $Snapshot.NtAccountName }
    $heldAppLocker = & $script:RuleCollectionHeld @appLockerArgs
    $appLockerCompare = @{ Gpo = $Name; Held = $heldAppLocker; Declared = $declared }
    & $script:RuleCollectionCompare @appLockerCompare -NtAccountName $Snapshot.NtAccountName

    # PRD-0024: the wired policy, held with the GPO's container.
    Compare-WiredPolicy -Gpo $Name -Current $WiredPolicy -Desired $declared.WiredPolicy

    # PRD-0026: the wireless policy, likewise.
    Compare-WirelessPolicy -Gpo $Name -Current $WirelessPolicy -Desired $declared.WirelessPolicy

    # PRD-0025: each side's deployed printers, held with the GPO's container.
    foreach ($side in 'Machine', 'User') {
        $printerArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $(if ($null -ne $DeployedPrinter) { $DeployedPrinter.$side })
            Desired = @($declared."${side}DeployedPrinter")
        }
        Compare-DeployedPrinter @printerArgs
    }

    $settings = @()

    if ($null -ne $Template.SecurityTemplate) {
        $settingArgs = @{ SecurityTemplate = $Template.SecurityTemplate; NtAccountName = $Snapshot.NtAccountName }
        $settings = @(Get-SecurityTemplateSetting @settingArgs)
    }

    Compare-SecurityTemplateSetting -Gpo $Name -Current $settings -Desired @($declared.SecurityTemplateSetting)

    $driveMaps = @()

    if ($null -ne $Template.UserDrives) {
        $driveMaps = @(Get-PreferenceDriveMap -PreferenceFile $Template.UserDrives)
    }

    # Project decision 145: every declared target group named as the directory names it; decision
    # 295: every declared OU and site one the domain holds; each named by its item's path (486).
    foreach ($itemTarget in @($declared.PreferenceTarget)) {
        $checkArgs = @{
            Target        = @($itemTarget.Target)
            NtAccountName = $Snapshot.NtAccountName
            ScopePresence = $Snapshot.ScopePresence
            Part          = "GPO $Name $($itemTarget.Part)"
        }
        & $script:PreferenceTargetCheck @checkArgs
    }

    Compare-PreferenceDriveMap -Gpo $Name -Current $driveMaps -Desired @($declared.UserPreferenceDriveMap)

    foreach ($side in 'Machine', 'User') {
        $registryItems = @()
        $xml = $Template."${side}RegistryXml"

        if ($null -ne $xml) {
            $registryItems = @(Get-PreferenceRegistryItem -PreferenceFile $xml -Side $side)
        }

        $compareArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $registryItems
            Desired = @($declared."${side}PreferenceRegistryItem")
        }
        Compare-PreferenceRegistryItem @compareArgs

        $collections = @()

        if ($null -ne $xml) {
            $collections = @(Get-PreferenceRegistryCollection -PreferenceFile $xml -Side $side)
        }

        $collectionArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $collections
            Desired = @($declared."${side}PreferenceRegistryCollection")
        }
        Compare-PreferenceRegistryCollection @collectionArgs
    }

    foreach ($side in 'Machine', 'User') {
        $managedFiles = @()
        $xml = $Template."${side}FilesXml"

        if ($null -ne $xml) {
            $managedFiles = @(Get-PreferenceManagedFile -PreferenceFile $xml)
        }

        $compareArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $managedFiles
            Desired = @($declared."${side}PreferenceManagedFile")
        }
        Compare-PreferenceManagedFile @compareArgs
    }

    foreach ($side in 'Machine', 'User') {
        $managedFolders = @()
        $xml = $Template."${side}FoldersXml"

        if ($null -ne $xml) {
            $managedFolders = @(Get-PreferenceManagedFolder -PreferenceFile $xml)
        }

        $compareArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $managedFolders
            Desired = @($declared."${side}PreferenceManagedFolder")
        }
        Compare-PreferenceManagedFolder @compareArgs
    }

    foreach ($side in 'Machine', 'User') {
        $shortcuts = @()
        $xml = $Template."${side}ShortcutsXml"

        if ($null -ne $xml) {
            $shortcuts = @(Get-PreferenceShortcut -PreferenceFile $xml)
        }

        $compareArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $shortcuts
            Desired = @($declared."${side}PreferenceShortcut")
        }
        Compare-PreferenceShortcut @compareArgs
    }

    foreach ($side in 'Machine', 'User') {
        $scheduledTasks = @()
        $xml = $Template."${side}ScheduledTasksXml"

        if ($null -ne $xml) {
            $scheduledTasks = @(Get-PreferenceScheduledTask -PreferenceFile $xml -Side $side)
        }

        # Project decision 174: every account a declared task names resolves to an account.
        $accountArgs = @{
            ScheduledTask = @($declared."${side}PreferenceScheduledTask")
            NtAccountSid  = $Snapshot.NtAccountSid
            Part          = "GPO $Name $($script:PreferenceScheduledTaskPart[$side])"
        }
        & $script:PreferenceScheduledTaskAccountCheck @accountArgs

        $compareArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $scheduledTasks
            Desired = @($declared."${side}PreferenceScheduledTask")
        }
        Compare-PreferenceScheduledTask @compareArgs
    }

    foreach ($side in 'Machine', 'User') {
        $localGroups = @()
        $localUsers = @()
        $xml = $Template."${side}GroupsXml"

        # ADR-0009 rule 7: a held member whose SID is dead is stripped, a cleanup on its pair.
        if ($null -ne $xml) {
            $heldArgs = @{ PreferenceFile = $xml; NtAccountName = $Snapshot.NtAccountName }
            $localGroups = @(Get-PreferenceLocalGroup @heldArgs -Side $side)
            $localUsers = @(Get-PreferenceLocalUser @heldArgs)
        }

        # ADR-0009 rule 4: every declared member's SID named as the directory names it.
        $memberArgs = @{
            LocalGroup    = @($declared."${side}PreferenceLocalGroup")
            NtAccountName = $Snapshot.NtAccountName
            Part          = "GPO $Name $($script:PreferenceLocalGroupPart[$side])"
        }
        & $script:PreferenceLocalGroupCheck @memberArgs

        $compareArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = $localGroups
            Desired = @($declared."${side}PreferenceLocalGroup")
        }
        Compare-PreferenceLocalGroup @compareArgs
        $compareArgs['Current'] = $localUsers
        $compareArgs['Desired'] = @($declared."${side}PreferenceLocalUser")
        Compare-PreferenceLocalUser @compareArgs
    }

    # Project decision 205: each side's preference settings, type by type.
    foreach ($side in 'Machine', 'User') {
        $declaredSetting = $declared.PSObject.Properties["${side}PreferenceSetting"]
        $settingArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = @(& $script:PreferenceSettingHeld -Template $Template -Side $side -NtAccountName $null)
            Desired = @(if ($null -ne $declaredSetting) { $declaredSetting.Value })
        }
        & $script:PreferenceSettingDrift @settingArgs
    }

    # PRD-0014: each side's two tabs of script entries and PowerShell orders, then its stored scripts.
    foreach ($side in 'Machine', 'User') {
        foreach ($tab in @(@('scripts', 'ScriptsIni'), @('powerShellScripts', 'PsScriptsIni'))) {
            $entryArgs = @{
                Gpo     = $Name
                Side    = $side
                Tab     = $tab[0]
                Current = $Template."$side$($tab[1])"
                Desired = $declared."$side$($tab[1])"
            }
            Compare-ScriptEntry @entryArgs
        }

        $storedArgs = @{
            Gpo     = $Name
            Side    = $side
            Current = @($Template."${side}StoredScript")
            Desired = @($declared."${side}StoredScript")
        }
        # Decision 616: the empty folders the reader found; a template without the property holds none.
        $folderProperty = $Template.PSObject.Properties["${side}ScriptFolder"]

        if ($null -ne $folderProperty -and $null -ne $folderProperty.Value) {
            $storedArgs['Folder'] = @($folderProperty.Value)
        }

        Compare-StoredScript @storedArgs
    }

    $subcategories = @()
    $auditEntries = @()

    # ADR-0009 rule 7: a held entry whose SID is dead is a Remove carrying the cleanup.
    if ($null -ne $Template.AdvancedAuditPolicy) {
        $subcategories = @(Get-AuditSubcategory -AdvancedAuditPolicy $Template.AdvancedAuditPolicy)
        $auditArgs = @{
            AdvancedAuditPolicy = $Template.AdvancedAuditPolicy
            DomainSid           = $Snapshot.DomainSid
            NtAccountName       = $Snapshot.NtAccountName
        }
        $auditEntries = @(Get-GlobalAuditEntry @auditArgs)
    }

    # ADR-0009 rule 4: every declared principal with a SID named as the directory names it.
    $auditCheckArgs = @{
        GlobalAuditEntry = @($declared.GlobalAuditEntry)
        NtAccountName    = $Snapshot.NtAccountName
        Gpo              = $Name
    }
    & $script:AuditCheck @auditCheckArgs
    $auditItemArgs = @{ Gpo = $Name; Current = $subcategories; Desired = @($declared.AuditSubcategory) }
    $auditItems = @(Compare-AuditSubcategory @auditItemArgs)
    $auditItems
    $globalItemArgs = @{ Gpo = $Name; Current = $auditEntries; Desired = @($declared.GlobalAuditEntry) }
    $globalItems = @(Compare-GlobalAuditEntry @globalItemArgs)
    $globalItems

    # Decision 613: a held file in another form (auditpol /backup's) holding the declared settings is one
    # Change. When the compares above emit items, apply rewrites the whole file in GPMC's form anyway, so
    # nothing more is added.
    if ($null -ne $Template.AdvancedAuditPolicy) {
        $heldForm = -join @(& $script:AuditHeldForm -AdvancedAuditPolicy $Template.AdvancedAuditPolicy)

        if ($heldForm.Length -gt 0 -and $auditItems.Count -eq 0 -and $globalItems.Count -eq 0) {
            $renderArgs = @{
                AuditSubcategory = @($declared.AuditSubcategory)
                GlobalAuditEntry = @($declared.GlobalAuditEntry)
            }
            $formArgs = @{
                Kind       = 'gpo'
                Definition = $Name
                Part       = 'computer.advancedAuditPolicy'
                Subject    = 'audit.csv'
                Current    = $Template.AdvancedAuditPolicy
                Desired    = New-AdvancedAuditPolicy @renderArgs
                Cleanup    = $heldForm
            }
            New-DriftItem @formArgs -Action 'Change'
        }
    }

    # PRD-0016: the redirected folders, each declared group named as the directory names it.
    $redirected = @()
    $wantedFolders = @(& $script:RedirectedFolderOf -Definition $declared)

    if ($null -ne $Template.FdeployIni) {
        $heldArgs = @{ FdeployIni = $Template.FdeployIni; NtAccountName = $Snapshot.NtAccountName }
        $redirected = @(Get-RedirectedFolder @heldArgs)
    }

    $redirectCheckArgs = @{
        RedirectedFolder = $wantedFolders
        NtAccountName    = $Snapshot.NtAccountName
        Gpo              = $Name
    }
    & $script:RedirectedFolderCheck @redirectCheckArgs
    $redirectArgs = @{
        Gpo         = $Name
        Current     = $redirected
        Desired     = $wantedFolders
        FdeployStub = $Template.FdeployStub
    }
    Compare-RedirectedFolder @redirectArgs

    $empty = @(Get-EmptyContentFile -GroupPolicyTemplate @($Template))
    Compare-EmptyContentFile -Gpo $Name -Current $empty -Desired $declared
}


function Get-Drift {
    <#
        .SYNOPSIS
            Compares the declaration set with the domain, as drift items: plan's compare pass.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, in this order:
              1. each GPO definition, by definition name ordinally: a GPO apply would create (Source
                 New) is one Add, Part (gpo), Subject and Desired its display name, with a Note,
                 then the compares below against the GPO New-GPO makes (project decision 116 item
                 5: enabled, no WMI filter, no content, the default permissions); a bound one is
                 compared by
                 Compare-GpoDisplayName, Compare-GpoStatus, Compare-WmiFilterReference (the filter
                 the GPO points at named by the definition name bound to it, else by its braced
                 GUID), Compare-GpoComment (none held with no GPO.cmt), Compare-GpoPermission,
                 Compare-RegistryPolFile for Machine then User, Compare-WiredPolicy (the policy the
                 snapshot holds with the GPO's container, none for a new GPO),
                 Compare-WirelessPolicy (likewise), Compare-DeployedPrinter for Machine then User (likewise),
                 Compare-SecurityTemplateSetting (none held for a GPO with no template),
                 Compare-PreferenceDriveMap (none held for a GPO with no Drives file),
                 Compare-PreferenceRegistryItem then Compare-PreferenceRegistryCollection for Machine
                 then User (none held for a side with no Registry file), Compare-PreferenceManagedFile
                 likewise (no Files file),
                 Compare-PreferenceManagedFolder likewise (no Folders file),
                 Compare-PreferenceShortcut likewise (no Shortcuts file),
                 Compare-PreferenceScheduledTask likewise (no ScheduledTasks file),
                 Compare-PreferenceLocalGroup then Compare-PreferenceLocalUser for Machine then User
                 (no Groups file), each held member named by the snapshot,
                 Compare-AuditSubcategory then Compare-GlobalAuditEntry (none held with no
                 audit.csv), each declared SID checked by name, and Compare-EmptyContentFile, its
                 definition mapped once by ConvertFrom-GpoDefinition;
                 then each orphan GPO (Source Orphan, its definition deleted, project decision 117),
                 by definition name: one Remove, Part (gpo), Subject and Current its display name,
                 with a Note; when the domain no longer holds it, its braced GUID and a cleanup;
              2. each WMI filter definition, by Compare-WmiFilter against its bound filter, or none
                 for one apply would create; then each orphan filter as an orphan GPO, Part
                 (wmi-filter);
              3. each link order, by file name ordinally, by Compare-LinkOrder against the snapshot's
                 scope for its scope: text, with every bound GPO and every GPO's ID;
              4. each GPO in the domain no definition binds, by display name (ordinal, ignoring
                 case): an Import, Definition its braced GUID, Part (gpo), Subject and Current its
                 display name, with a Note on how to import it (decision 76 item 2).
            What each compare and mapping refuses passes through. Refused (Category Precondition):
            a link order whose scope the snapshot did not read, and a WMI filter reference that is
            not '[<domain>;{GUID};0]'.

        .PARAMETER DeclarationSet
            The declarations, from Get-DeclarationSet.

        .PARAMETER DomainSnapshot
            The domain, from Get-DomainSnapshot, with the scopes the link orders name.

        .PARAMETER Binding
            Each definition's binding, from Get-Binding.

        .PARAMETER ApplyGroup
            The apply group the settings file names (Get-SettingsFile's ApplyGroup, decision 489), or
            null for none. Each GPO definition is mapped with it, so every managed GPO, one apply
            would create included, is expected to hold it at EditDeleteModifySecurity, and a
            definition declaring it is refused (ADR-0010 rule 9).

        .EXAMPLE
            $drift = @(Get-Drift -DeclarationSet $set -DomainSnapshot $snapshot -Binding $bindings)

            Returns every difference plan reports; nothing when the domain matches.

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The declarations.
        [Parameter(Mandatory)]
        [object]$DeclarationSet,

        # The domain.
        [Parameter(Mandatory)]
        [object]$DomainSnapshot,

        # Each definition's binding.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Binding,

        # The apply group the settings file names (decision 489), or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.Principal')]
        [object]$ApplyGroup = $null
    )

    process {
        $ordinal = [System.StringComparer]::Ordinal
        $containerById = @{}
        $templateById = @{}
        $wiredById = @{}
        $wirelessById = @{}
        $printerById = @{}
        $containers = @($DomainSnapshot.GroupPolicyContainer)

        # The snapshot's wired and wireless policies and deployed printers are aligned with its
        # containers (ADR-0022 rule 10).
        for ($at = 0; $at -lt $containers.Count; $at++) {
            $containerById[[guid]$containers[$at].Id] = $containers[$at]
            $wiredById[[guid]$containers[$at].Id] = @($DomainSnapshot.WiredPolicy)[$at]
            $wirelessById[[guid]$containers[$at].Id] = @($DomainSnapshot.WirelessPolicy)[$at]
            $printerById[[guid]$containers[$at].Id] = @($DomainSnapshot.DeployedPrinter)[$at]
        }

        foreach ($template in @($DomainSnapshot.GroupPolicyTemplate)) {
            $templateById[[guid]$template.Id] = $template
        }

        $filterById = @{}

        foreach ($filter in @($DomainSnapshot.WmiFilter)) {
            $filterById[[guid]$filter.Id] = $filter
        }

        # Bound objects: each GPO's ID by definition name, and each filter's definition name by ID.
        $gpoId = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
        $filterName = @{}
        $boundGpo = [System.Collections.Generic.HashSet[guid]]::new()

        foreach ($one in $Binding) {
            if ($null -eq $one.Id) {
                continue
            }

            if ($one.Kind -eq 'gpo') {
                $gpoId[$one.Definition] = [guid]$one.Id
                $null = $boundGpo.Add([guid]$one.Id)
            } else {
                $filterName[[guid]$one.Id] = $one.Definition
            }
        }

        # Each GPO binding holding an ID, by that ID, for a changed filter's note.
        $gpoBinding = @{}

        foreach ($one in @($Binding | Where-Object -FilterScript { $_.Kind -eq 'gpo' -and $null -ne $_.Id })) {
            $gpoBinding[[guid]$one.Id] = $one
        }

        foreach ($one in @($Binding | Where-Object -FilterScript { $_.Kind -eq 'gpo' })) {
            if ($one.Source -cin 'Orphan', 'ReferenceOrphan') {
                & $script:DriftOrphanItem -Binding $one
                continue
            }

            $declaration = $DeclarationSet.Gpo[$one.Definition]

            # Decision 572 item 1: a reference GPO's content is not compared; its links are, below.
            if ($null -ne (& $script:DriftReferenceBlock -Declaration $declaration)) {
                continue
            }

            $gpoArgs = @{
                Name            = $one.Definition
                Declaration     = $declaration
                Snapshot        = $DomainSnapshot
                FilterName      = $filterName
                CertificateFile = $DeclarationSet.CertificateFile
                ScriptFile      = $DeclarationSet.ScriptFile
                ApplyGroup      = $ApplyGroup
            }

            if ($DeclarationSet.PSObject.Properties['ScriptFolder']) {
                $gpoArgs.ScriptFolder = $DeclarationSet.ScriptFolder
            }

            if ($null -eq $one.Id) {
                $display = [string]$declaration.Content['name']
                $itemArgs = @{
                    Kind       = 'gpo'
                    Definition = $one.Definition
                    Part       = '(gpo)'
                    Subject    = $display
                    Action     = 'Add'
                    Current    = $null
                    Desired    = $display
                    Note       = $script:DriftNewNote
                }
                New-DriftItem @itemArgs
                $made = & $script:DriftNewGpo -DisplayName $display -ForestRootSid $DomainSnapshot.ForestRootSid
                $gpoArgs['Container'] = $made.Container
                $gpoArgs['Template'] = $made.Template
            } else {
                $gpoArgs['Container'] = $containerById[[guid]$one.Id]
                $gpoArgs['Template'] = $templateById[[guid]$one.Id]
                $gpoArgs['WiredPolicy'] = $wiredById[[guid]$one.Id]
                $gpoArgs['WirelessPolicy'] = $wirelessById[[guid]$one.Id]
                $gpoArgs['DeployedPrinter'] = $printerById[[guid]$one.Id]
            }

            $namedArgs = @{
                Container = $gpoArgs['Container']
                Name      = $one.Definition
                Step      = $script:DriftGpo
                Argument  = $gpoArgs
            }
            & $script:ImportContentNamed @namedArgs
        }

        foreach ($one in @($Binding | Where-Object -FilterScript { $_.Kind -eq 'wmi-filter' })) {
            if ($one.Source -ceq 'Orphan') {
                & $script:DriftOrphanItem -Binding $one
                continue
            }

            $held = $null

            if ($null -ne $one.Id) {
                $held = $filterById[[guid]$one.Id]
            }

            $declared = ConvertFrom-WmiFilterDefinition -Content $DeclarationSet.WmiFilter[$one.Definition].Content
            $filterItem = @(Compare-WmiFilter -Definition $one.Definition -Current $held -Desired $declared)

            # Decision 572 item 2: a changed filter's drift names every GPO it filters, marking those
            # not managed.
            if ($filterItem.Count -gt 0 -and $null -ne $one.Id) {
                $filterArgs = @{
                    Container = $containers
                    Filter    = [guid]$one.Id
                    Binding   = $gpoBinding
                    Gpo       = $DeclarationSet.Gpo
                }
                $text = & $script:DriftFilteredText @filterArgs

                if (-not [string]::IsNullOrEmpty($text)) {
                    foreach ($item in $filterItem) {
                        $joined = $text
                        $was = $item.PSObject.Properties['Note']

                        if ($null -ne $was -and -not [string]::IsNullOrEmpty($was.Value)) {
                            $joined = "$($was.Value); $text"
                        }

                        $item | Add-Member -NotePropertyName 'Note' -NotePropertyValue $joined -Force
                    }
                }
            }

            $filterItem | ForEach-Object -Process { $_ }
        }

        $linkNames = [string[]]@($DeclarationSet.LinkOrder.Keys)
        [array]::Sort($linkNames, $ordinal)
        $domainGpo = [guid[]]@($DomainSnapshot.GroupPolicyContainer | ForEach-Object -Process { $_.Id })

        foreach ($name in $linkNames) {
            $content = $DeclarationSet.LinkOrder[$name].Content
            $named = [string]$content['scope']

            if (-not $DomainSnapshot.Scope.ContainsKey($named)) {
                $text = "Link order '$name' names the scope '$named', which the domain snapshot did not read"
                throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0003-declaration-model.md')
            }

            # Decision 441: a site is forest-wide, and only the forest root domain's repo manages it.
            if ([string]$DomainSnapshot.Scope[$named].ObjectClass -ceq 'site' -and
                $DomainSnapshot.DomainSid -cne $DomainSnapshot.ForestRootSid) {
                $text = "Link order '$name' names the site '$named'; a site is forest-wide, and only the " +
                "forest root domain's repo manages it, not $($DomainSnapshot.Domain)'s"
                throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0003-declaration-model.md')
            }

            $linkArgs = @{
                Definition = $name
                Scope      = $DomainSnapshot.Scope[$named]
                Desired    = $content
                Binding    = $gpoId
                DomainGpo  = $domainGpo
            }
            Compare-LinkOrder @linkArgs
        }

        $unbound = @($DomainSnapshot.GroupPolicyContainer | Where-Object -FilterScript {
                -not $boundGpo.Contains([guid]$_.Id)
            })
        $keys = [string[]]@($unbound | ForEach-Object -Process {
                $_.DisplayName.ToUpperInvariant() + [char]0 + (& $script:DriftBraced -Id $_.Id)
            })
        $byKey = @{}

        for ($index = 0; $index -lt $unbound.Count; $index++) {
            $byKey[$keys[$index]] = $unbound[$index]
        }

        [array]::Sort($keys, $ordinal)

        foreach ($key in $keys) {
            $gpo = $byKey[$key]
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = & $script:DriftBraced -Id $gpo.Id
                Part       = '(gpo)'
                Subject    = $gpo.DisplayName
                Action     = 'Import'
                Current    = $gpo.DisplayName
                Desired    = $null
                Note       = $script:DriftUnboundNote -f $DeclarationSet.Path, (& $script:DriftBraced -Id $gpo.Id)
            }
            New-DriftItem @itemArgs
        }
    }
}


# One note on a reference GPO row (decision 572 item 8): a code and the text, which says to import again.
$script:DriftReferenceNotice = {
    [CmdletBinding()]
    param ([string]$Code, [string]$Text)

    [pscustomobject]@{ PSTypeName = 'GpoHammer.ReferenceNotice'; Code = $Code; Text = $Text }
}

# A WMI filter as a notice names it.
$script:DriftReferenceFilterText = {
    [CmdletBinding()]
    param ([string]$Name)

    if ([string]::IsNullOrEmpty($Name)) { 'none' } else { "'$Name'" }
}

function Get-ReferenceGpo {
    <#
        .SYNOPSIS
            Lists the reference GPOs of a declaration set, each with what changed since it was referenced.

        .DESCRIPTION
            Emits one GpoHammer.ReferenceGpo per GPO definition with a reference block (decision 572),
            by definition name, ordinally: Definition, Name (the display name as found), Kind (refused
            or chosen), Note (the declared note, or null), Part (a refused one's parts: Part, At,
            Reason and Code), Computer and User (the declared version halves), Date and By (when and by
            which version a refused one was refused, else null) and Notice, each a Code and its Text:
              ChangedSinceReferenced  the GPO's version in the domain differs from the declared one;
              NewerVersionMayRead     a refused one, and the module's version is newer than By;
              WmiFilterChanged        the filter the GPO points at differs from the declared one;
              LinkedSinceImported     a chosen one noted as unlinked when imported, now linked.
            A reference is never drift: nothing here is compared as content, and nothing is written.
            A definition not bound yet, or whose GPO the domain does not hold, has no Notice.

        .PARAMETER DeclarationSet
            The declarations, from Get-DeclarationSet.

        .PARAMETER DomainSnapshot
            The domain, from Get-DomainSnapshot.

        .PARAMETER Binding
            Each definition's binding, from Get-Binding.

        .PARAMETER ModuleVersion
            The running module's version, or null when it is not known: NewerVersionMayRead is then
            never given.

        .EXAMPLE
            $reference = @(Get-ReferenceGpo -DeclarationSet $set -DomainSnapshot $snapshot -Binding $bindings)

            Returns one row per reference GPO; nothing when the set holds none.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ReferenceGpo')]
    param (
        # The declarations.
        [Parameter(Mandatory)]
        [object]$DeclarationSet,

        # The domain.
        [Parameter(Mandatory)]
        [object]$DomainSnapshot,

        # Each definition's binding.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Binding,

        # The running module's version.
        [Parameter()]
        [AllowNull()]
        [version]$ModuleVersion = $null
    )

    process {
        $ordinal = [System.StringComparer]::Ordinal
        $containerById = @{}
        $filterNameById = @{}
        $idByName = @{}
        $linked = [System.Collections.Generic.HashSet[guid]]::new()

        foreach ($container in @($DomainSnapshot.GroupPolicyContainer)) {
            $containerById[[guid]$container.Id] = $container
        }

        foreach ($one in $Binding) {
            if ($null -eq $one.Id) {
                continue
            }

            if ($one.Kind -eq 'gpo') {
                $idByName[[string]$one.Definition] = [guid]$one.Id
            } else {
                $filterNameById[[guid]$one.Id] = [string]$one.Definition
            }
        }

        foreach ($scope in @($DomainSnapshot.Scope.Values)) {
            foreach ($link in @($scope.LinkOrder.Link)) {
                $null = $linked.Add([guid]$link.GpoId)
            }
        }

        $names = [string[]]@($DeclarationSet.Gpo.Keys | Where-Object -FilterScript {
                $null -ne (& $script:DriftReferenceBlock -Declaration $DeclarationSet.Gpo[$_])
            })
        [array]::Sort($names, $ordinal)

        foreach ($name in $names) {
            $declaration = $DeclarationSet.Gpo[$name]
            $block = & $script:DriftReferenceBlock -Declaration $declaration
            $kind = [string]$block['kind']
            $declaredNote = if ($block.Contains('note')) { [string]$block['note'] } else { $null }
            $declaredFilter = if ($block.Contains('wmiFilter')) { [string]$block['wmiFilter'] } else { $null }
            $version = $block['version']
            $parts = [object[]]@()
            $date = $null
            $by = $null

            if ($kind -ceq 'refused') {
                $refused = $block['refused']
                $date = [string]$refused['on']
                $by = [string]$refused['by']
                $parts = [object[]]@(foreach ($part in @($refused['parts'])) {
                        [pscustomobject]@{
                            Part   = [string]$part['part']
                            At     = [string]$part['at']
                            Reason = [string]$part['reason']
                            Code   = [string]$part['code']
                        }
                    })
            }

            $notice = [System.Collections.Generic.List[object]]::new()
            $again = 'import it again to manage it'

            if ($idByName.ContainsKey($name) -and $containerById.ContainsKey($idByName[$name])) {
                $held = $containerById[$idByName[$name]]
                $number = [uint32]([int64]$held.VersionNumber -band 0xFFFFFFFF)
                $userNow = [int]($number -shr 16)
                $computerNow = [int]($number -band 0xFFFF)

                if ($userNow -ne [int]$version['user'] -or $computerNow -ne [int]$version['computer']) {
                    $text = "the GPO is now at version user $userNow, computer $computerNow; it was user " +
                    "$($version['user']), computer $($version['computer']) when referenced; $again"
                    $notice.Add((& $script:DriftReferenceNotice -Code 'ChangedSinceReferenced' -Text $text))
                }

                $parsed = $null

                if ($kind -ceq 'refused' -and $null -ne $ModuleVersion -and
                    [version]::TryParse($by, [ref]$parsed) -and $ModuleVersion -gt $parsed) {
                    $text = "GPOHammer $ModuleVersion is newer than $by, which refused this GPO, and may read " +
                    "it; $again"
                    $notice.Add((& $script:DriftReferenceNotice -Code 'NewerVersionMayRead' -Text $text))
                }

                $filterId = & $script:DriftFilterId -Reference $held.WmiFilter -Gpo $name
                $heldFilter = $null

                if ($null -ne $filterId) {
                    $heldFilter = & $script:DriftBraced -Id $filterId

                    if ($filterNameById.ContainsKey($filterId)) {
                        $heldFilter = $filterNameById[$filterId]
                    }
                }

                if ($heldFilter -cne $declaredFilter) {
                    $now = & $script:DriftReferenceFilterText -Name $heldFilter
                    $was = & $script:DriftReferenceFilterText -Name $declaredFilter
                    $text = "its WMI filter is now $now, was $was; $again"
                    $notice.Add((& $script:DriftReferenceNotice -Code 'WmiFilterChanged' -Text $text))
                }

                $unlinked = $kind -ceq 'chosen' -and $declaredNote -clike 'Unlinked when imported*'

                if ($unlinked -and $linked.Contains($idByName[$name])) {
                    $text = "it was unlinked when imported and is linked now; $again"
                    $notice.Add((& $script:DriftReferenceNotice -Code 'LinkedSinceImported' -Text $text))
                }
            }

            [pscustomobject]@{
                PSTypeName = 'GpoHammer.ReferenceGpo'
                Definition = $name
                Name       = [string]$declaration.Content['name']
                Kind       = $kind
                Note       = $declaredNote
                Part       = $parts
                Computer   = [int]$version['computer']
                User       = [int]$version['user']
                Date       = $date
                By         = $by
                Notice     = [object[]]$notice.ToArray()
            }
        }
    }
}
