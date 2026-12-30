# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# What apply writes for a GPO's content - ADR-0005 rules 2, 3, 11 and 12; project decisions 46, 102
# and 107. Pure: given the GPO's definition, its Group Policy template and container as read, and
# the drift items plan found for it, it renders each content file the drift names whole from the
# definition, derives the extension names of each side it touched, and bumps the version half each
# touched side owns. The run writes the result in ADR-0005 rule 2's order.
#
# A file is rewritten only when a drift item names its part, never because its bytes differ: a
# record order or a name's case alone is not drift and causes no rewrite (decision 17, ADR-0008
# rule 10). A file that would hold no settings is deleted instead of written, as plan would list it
# as an empty content file to delete (decision 102).

$script:GroupPolicyTemplateEngineAdr = 'docs/adr/0005-sysvol-write-model.md'

# The GPO comment's file at the GPT root (decision 300).
$script:GroupPolicyTemplateCommentFile = 'GPO.cmt'

# Each content file apply writes: its path in the GPT, the side whose version half it owns, and the
# drift parts that make apply rewrite it. A file part's own drift item (records out of canonical
# order, decisions 53 and 55) names it by Subject.
$script:GroupPolicyTemplateContent = @(
    [pscustomobject]@{
        File = 'Machine\Registry.pol'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.policies', 'computer.registry', 'computer.certificates', 'computer.firewall',
            'computer.firewall.profiles', 'computer.firewall.inboundRules', 'computer.firewall.outboundRules',
            'computer.firewall.ipsecSettings', 'computer.firewall.connectionSecurityRules',
            'computer.firewall.mainModeRules', 'computer.applocker',
            'computer.applocker.executable', 'computer.applocker.executable.rules',
            'computer.applocker.windowsInstaller', 'computer.applocker.windowsInstaller.rules',
            'computer.applocker.script', 'computer.applocker.script.rules', 'computer.applocker.dll',
            'computer.applocker.dll.rules', 'computer.applocker.packagedApp',
            'computer.applocker.packagedApp.rules', 'computer.applocker.managedInstaller',
            'computer.applocker.managedInstaller.rules')
    }
    [pscustomobject]@{
        File = 'User\Registry.pol'
        Side = 'User'
        Half = 'User'
        Part = @('user.policies', 'user.registry', 'user.certificates')
    }
    [pscustomobject]@{
        File = 'Machine\Microsoft\Windows NT\Audit\audit.csv'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.advancedAuditPolicy')
    }
    [pscustomobject]@{
        File = 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.securityTemplate')
    }
    [pscustomobject]@{
        File = 'User\Preferences\Drives\Drives.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.driveMaps')
        Held = 'UserDrives'
    }
    [pscustomobject]@{
        File = 'Machine\Preferences\Registry\Registry.xml'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.preferences.registry', 'computer.preferences.registryCollections')
        Held = 'MachineRegistryXml'
    }
    [pscustomobject]@{
        File = 'User\Preferences\Registry\Registry.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.registry', 'user.preferences.registryCollections')
        Held = 'UserRegistryXml'
    }
    [pscustomobject]@{
        File = 'Machine\Preferences\Files\Files.xml'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.preferences.files')
        Held = 'MachineFilesXml'
    }
    [pscustomobject]@{
        File = 'User\Preferences\Files\Files.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.files')
        Held = 'UserFilesXml'
    }
    [pscustomobject]@{
        File = 'Machine\Preferences\Folders\Folders.xml'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.preferences.folders')
        Held = 'MachineFoldersXml'
    }
    [pscustomobject]@{
        File = 'User\Preferences\Folders\Folders.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.folders')
        Held = 'UserFoldersXml'
    }
    [pscustomobject]@{
        File = 'Machine\Preferences\Shortcuts\Shortcuts.xml'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.preferences.shortcuts')
        Held = 'MachineShortcutsXml'
    }
    [pscustomobject]@{
        File = 'User\Preferences\Shortcuts\Shortcuts.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.shortcuts')
        Held = 'UserShortcutsXml'
    }
    [pscustomobject]@{
        File = 'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.preferences.scheduledTasks')
        Held = 'MachineScheduledTasksXml'
    }
    [pscustomobject]@{
        File = 'User\Preferences\ScheduledTasks\ScheduledTasks.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.scheduledTasks')
        Held = 'UserScheduledTasksXml'
    }
    [pscustomobject]@{
        File = 'Machine\Preferences\Groups\Groups.xml'
        Side = 'Machine'
        Half = 'Computer'
        Part = @('computer.preferences.localGroups', 'computer.preferences.localUsers')
        Held = 'MachineGroupsXml'
    }
    [pscustomobject]@{
        File = 'User\Preferences\Groups\Groups.xml'
        Side = 'User'
        Half = 'User'
        Part = @('user.preferences.localGroups', 'user.preferences.localUsers')
        Held = 'UserGroupsXml'
    }
    # The preference setting types' files (project decision 205), on each side GPMC has the type.
    foreach ($row in $script:PreferenceSettingData.types) {
        foreach ($side in $row.sides) {
            $block = if ($side -ceq 'Machine') { 'computer' } else { 'user' }
            [pscustomobject]@{
                File    = "$side\Preferences\$($row.type)\$($row.type).xml"
                Side    = $side
                Half    = if ($side -ceq 'Machine') { 'Computer' } else { 'User' }
                Part    = @("$block.preferences.$($row.key)")
                Held    = "$side$($row.type)Xml"
                Setting = $row.type
            }
        }
    }
    # The Scripts files (PRD-0014), each side's stored scripts before the scripts inis that name
    # them. Any script event's part names a side's file: an entry of the other side's event is drift
    # on this side's ini.
    & {
        foreach ($scriptsSide in 'Machine', 'User') {
            $scriptsBlock = if ($scriptsSide -ceq 'Machine') { 'computer' } else { 'user' }
            $half = if ($scriptsSide -ceq 'Machine') { 'Computer' } else { 'User' }
            $events = @('startup', 'shutdown', 'logon', 'logoff')
            [pscustomobject]@{
                File   = "$scriptsSide\Scripts"
                Side   = $scriptsSide
                Half   = $half
                Part   = @(foreach ($one in $events) { "$scriptsBlock.scripts.$one" })
                Stored = $true
            }
            [pscustomobject]@{
                File = "$scriptsSide\Scripts\psscripts.ini"
                Side = $scriptsSide
                Half = $half
                Part = @(foreach ($one in $events) {
                        "$scriptsBlock.scripts.$one.powerShellScripts"
                        "$scriptsBlock.scripts.$one.powerShellOrder"
                    })
                Held = "${scriptsSide}PsScriptsIni"
            }
            [pscustomobject]@{
                File = "$scriptsSide\Scripts\scripts.ini"
                Side = $scriptsSide
                Half = $half
                Part = @(foreach ($one in $events) { "$scriptsBlock.scripts.$one.scripts" })
                Held = "${scriptsSide}ScriptsIni"
            }
        }
    }
    # Folder Redirection (PRD-0016): fdeploy1.ini, and the fdeploy.ini stub beside it, whose drift
    # item is the block's own part.
    [pscustomobject]@{
        File        = 'User\Documents & Settings\fdeploy1.ini'
        Side        = 'User'
        Half        = 'User'
        Part        = @(
            $script:RedirectedFolderPart
            foreach ($key in $script:RedirectedFolderKey) { "$script:RedirectedFolderPart.$key" }
        )
        Redirection = 'User\Documents & Settings\fdeploy.ini'
    }
)

# A side's declared preference settings of one type (decision 205); none when the definition has no
# such property.
$script:GroupPolicyTemplateSetting = {
    [CmdletBinding()]
    param ([object]$Declared, [string]$Side, [string]$Type)

    $found = $Declared.PSObject.Properties["${Side}PreferenceSetting"]

    if ($null -ne $found) {
        foreach ($one in @($found.Value)) {
            if ($null -ne $one -and $one.Type -ceq $Type) {
                $one
            }
        }
    }
}

# A security template with a setting outside [Unicode] and [Version]; one without is empty.
$script:GroupPolicyTemplateHasSetting = {
    [CmdletBinding()]
    param ([object]$Template)

    $found = $false

    foreach ($section in @($Template.Section)) {
        if ($section.Name -notin 'Unicode', 'Version') {
            foreach ($line in @($section.Line)) {
                if ($line.Kind -ne 'Blank') {
                    $found = $true
                }
            }
        }
    }

    $found
}

# gpt.ini with its [General] Version line set to the value given, every other line kept as it is.
$script:GroupPolicyTemplateNextGptIni = {
    [CmdletBinding()]
    param ([object]$GptIni, [uint32]$Version)

    $section = $null
    $position = 0
    $lines = foreach ($line in $GptIni.Line) {
        $position++
        $raw = $line.Raw

        if ($line.Kind -eq 'Header') {
            $section = $line.Name
        } elseif ($section -eq 'General' -and $line.Key -eq 'Version') {
            $raw = $line.Raw.Substring(0, $line.Raw.IndexOf('=') + 1) + [string]$Version
        }

        Get-GptIniLine -Position $position -Raw $raw
    }

    $null = Get-GptIni -Line @($lines)
    [byte[]](Set-GptIni -Line @($lines))
}


function New-GroupPolicyTemplate {
    <#
        .SYNOPSIS
            Renders what apply writes for one GPO's content: its files, extension names and version.

        .DESCRIPTION
            Emits one GpoHammer.GroupPolicyTemplateWrite:
              - File: each content file a drift item names, in GPT path order: Path (as in the
                GPT), Content (the bytes to write, or null to delete the file) and Existed (whether
                the GPO has it now). GPO.cmt for the GPO's comment (Set-GpoComment's encoding of the
                declared text, empty when none is declared, as GPMC clears one; project decision
                300). Machine\Registry.pol for computer.policies or computer.registry,
                User\Registry.pol for user.policies or user.registry, GptTmpl.inf for
                computer.securityTemplate, Machine\Microsoft\Windows NT\Audit\audit.csv for
                computer.advancedAuditPolicy, User\Preferences\Drives\Drives.xml for
                user.preferences.driveMaps, each side's Preferences\Registry\Registry.xml for
                each side's preferences.registry or preferences.registryCollections, each side's
                Preferences\Files\Files.xml for computer.preferences.files or user.preferences.files,
                each side's Preferences\Folders\Folders.xml for computer.preferences.folders or
                user.preferences.folders, each side's Preferences\Shortcuts\Shortcuts.xml for
                computer.preferences.shortcuts or user.preferences.shortcuts, each side's
                Preferences\ScheduledTasks\ScheduledTasks.xml for computer.preferences.scheduledTasks
                or user.preferences.scheduledTasks, each side's Preferences\Groups\Groups.xml for
                its preferences.localGroups or preferences.localUsers, each side's stored scripts
                for its scripts.<event> (PRD-0014: a Remove deletes the held file, an Add writes the
                declared one, a Change rewrites it, deleting the held file first when its name's case
                changed), each side's Scripts\psscripts.ini for its scripts.<event>.powerShellScripts
                or scripts.<event>.powerShellOrder and Scripts\scripts.ini for its
                scripts.<event>.scripts (Set-ScriptsIni's encoding of the definition's ini, deleted
                when it holds no entry and no order), User\Documents & Settings\fdeploy1.ini for
                user.folderRedirection or any user.folderRedirection.<folder> (ConvertTo-FdeployIni's
                folders in definition order, PRD-0016), with the fdeploy.ini stub written when the GPO
                has none, both deleted when no folder is declared, and a Registry.pol whose
                entries a later entry cancels
                (Part file, Action Change). A Registry.pol is the definition's whole side (New-RegistryPolFile's
                canonical order); GptTmpl.inf is New-SecurityTemplate's merge of the definition into
                the current file; Drives.xml, Registry.xml, Files.xml, Folders.xml, Shortcuts.xml,
                ScheduledTasks.xml, Groups.xml and each preference setting type's file (each side's
                Preferences\<Type>\<Type>.xml for its preferences.<key>, project decision 205) are
                New-PreferenceFile's, a new task's Author the
                one given, the held items paired by meaning kept as they are, a held local group
                without the members whose SIDs NtAccountName finds dead (ADR-0009 rule 7). A file
                left with no settings is deleted, or left out when the GPO has none; it is never
                written empty.
              - Change: the version halves the files touch, Computer, User, Both or None. GPO.cmt
                touches neither, as a GPMC save of a comment bumps no version (decision 300). A
                computer.wiredPolicy or computer.wirelessPolicy item writes no file but touches
                Computer (ADR-0022 rule 1); a <side>.deployedPrinters item likewise touches its
                side's half (PRD-0025).
              - MachineExtensionNames and UserExtensionNames: for a side a file touched, the value
                New-ExtensionName derives from the side's declared content, the Drives, Registry and
                Files preference types among it, its script entries, its wired and wireless
                policies, its deployed printers, and the attribute as it is (ADR-0005 rule 3); null
                for a side left alone.
              - Version: the GpoHammer.GptVersion New-GptVersion bumps from the container's
                versionNumber and gpt.ini's Version, each half from the larger (rule 12); null for
                Change None.
              - GptIni: gpt.ini's bytes with [General] Version set to that value and every other line
                as it is, written as ANSI by the codec (rule 11); null for Change None.
            Drift items of other parts and other GPOs are ignored. What New-SecurityTemplate,
            New-ExtensionName and the codecs refuse passes through.

        .PARAMETER Declared
            The GPO's definition, from ConvertFrom-GpoDefinition.

        .PARAMETER Template
            The GPO's Group Policy template, from Get-GroupPolicyTemplate.

        .PARAMETER Container
            The GPO's Group Policy container, from Get-GroupPolicyContainer.

        .PARAMETER Drift
            Plan's drift items for the GPO.

        .PARAMETER NtAccountName
            SID to name for every SID in the security template, the definition and the held local
            groups' members.

        .PARAMETER Manifest
            The extension manifest. Defaults to Get-ExtensionManifest.

        .PARAMETER DomainSid
            The domain's SID, which the domain aliases GPMC writes in an IPsec tunnel list resolve
            against (PRD-0018).

        .PARAMETER Author
            The run account, which a new scheduled task's Author is stamped with (project decision
            177). Needed only when a ScheduledTasks file is written; refused, Category
            Precondition, when it is then empty.

        .EXAMPLE
            $nextArgs = @{ Declared = $declared; Template = $gpt; Container = $gpc; Drift = $items }
            $next = New-GroupPolicyTemplate @nextArgs -NtAccountName $names

            Returns the files to write and the version to bump to.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GroupPolicyTemplateWrite')]
    param (
        # The GPO's definition.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.GpoDefinition')]
        [object]$Declared,

        # The GPO's Group Policy template.
        [Parameter(Mandatory)]
        [object]$Template,

        # The GPO's Group Policy container.
        [Parameter(Mandatory)]
        [object]$Container,

        # Plan's drift items for the GPO.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Drift,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName,

        # The extension manifest.
        [Parameter()]
        [AllowNull()]
        [object]$Manifest = $null,

        # The domain's SID.
        [Parameter()]
        [string]$DomainSid = '',

        # The run account, for a new scheduled task's Author.
        [Parameter()]
        [string]$Author = ''
    )

    process {
        $files = [System.Collections.Generic.List[object]]::new()
        $touched = [System.Collections.Generic.HashSet[string]]::new()
        $nextTemplate = $Template.SecurityTemplate

        # Decision 300: GPO.cmt at the root, as GPMC saves it, emptied rather than deleted; it bumps
        # no version and touches no extension names.
        $commented = @($Drift | Where-Object -FilterScript { $_.Kind -ceq 'gpo' -and $_.Part -ceq 'comment' })

        if ($commented.Count -gt 0) {
            $commentFile = [pscustomobject]@{
                Path    = $script:GroupPolicyTemplateCommentFile
                Content = [byte[]](Set-GpoComment -Text ([string]$Declared.Comment))
                Existed = $null -ne $Template.GpoComment
            }
            $files.Add($commentFile)
        }

        foreach ($content in $script:GroupPolicyTemplateContent) {
            $named = @($Drift | Where-Object -FilterScript {
                    $_.Part -cin $content.Part -or
                    ($_.Part -ceq 'file' -and $_.Action -ceq 'Change' -and $_.Subject -eq $content.File)
                })

            if ($named.Count -eq 0) {
                continue
            }

            $bytes = $null
            $existed = $false

            if ($null -ne $content.PSObject.Properties['Stored']) {
                # PRD-0014: each stored script a drift item names, by its GPT file. A name whose case
                # changed is deleted and written again, as a write keeps an existing file's spelling.
                foreach ($one in $named) {
                    $kept = $null -ne $one.Current -and $null -ne $one.Desired -and
                    $one.Current.File -ceq $one.Desired.File

                    if ($null -ne $one.Current -and -not $kept) {
                        $files.Add([pscustomobject]@{ Path = $one.Current.File; Content = $null; Existed = $true })
                    }

                    if ($null -ne $one.Desired) {
                        $storedFile = [pscustomobject]@{
                            Path    = $one.Desired.File
                            Content = [byte[]]$one.Desired.Content
                            Existed = $kept
                        }
                        $files.Add($storedFile)
                    }
                }

                $null = $touched.Add($content.Half)
                continue
            }

            $redirection = $content.PSObject.Properties['Redirection']

            if ($null -ne $redirection) {
                # PRD-0016: fdeploy1.ini in definition order, and the stub written only when the GPO
                # has none; the last folder gone deletes both (decision 241).
                # A version zero fdeploy.ini is converted: fdeploy1.ini is new (decision 526).
                $heldIni = $Template.FdeployIni
                $zeroProperty = if ($null -ne $heldIni) { $heldIni.PSObject.Properties['VersionZero'] }
                $existed = $null -ne $heldIni -and -not ($null -ne $zeroProperty -and $zeroProperty.Value)
                $redirected = @(& $script:RedirectedFolderOf -Definition $Declared)

                if ($redirected.Count -gt 0) {
                    $rendered = ConvertTo-FdeployIni -RedirectedFolder $redirected
                    $bytes = [byte[]](Set-FdeployIni -Folder @($rendered.Folder))

                    if ($null -eq $Template.FdeployStub -or -not $Template.FdeployStub.Gpmc) {
                        # Written over a stub GPMC did not write, too (decision 524).
                        $stubFile = [pscustomobject]@{
                            Path    = $redirection.Value
                            Content = [byte[]]$script:FdeployIniStub
                            Existed = $null -ne $Template.FdeployStub
                        }
                        $files.Add($stubFile)
                        $null = $touched.Add($content.Half)
                    }
                } elseif ($null -ne $Template.FdeployStub) {
                    $files.Add([pscustomobject]@{ Path = $redirection.Value; Content = $null; Existed = $true })
                    $null = $touched.Add($content.Half)
                }
            } elseif ($content.File -like '*.ini') {
                # PRD-0014: the definition's scripts ini, deleted rather than written when it holds no
                # entry and no PowerShell order.
                $existed = $null -ne $Template.($content.Held)
                $nextIni = $Declared.($content.Held)

                if (-not (& $script:EmptyContentFileTest -File $nextIni)) {
                    $iniArgs = @{
                        ScriptEvent          = @($nextIni.ScriptEvent)
                        StartPowerShellOrder = $nextIni.StartPowerShellOrder
                        EndPowerShellOrder   = $nextIni.EndPowerShellOrder
                    }
                    $bytes = [byte[]](Set-ScriptsIni @iniArgs)
                }
            } elseif ($content.File -like '*.xml') {
                # PRD-0009, PRD-0010, PRD-0011: held items the declaration pairs keep their uid; the
                # last item gone deletes the file, as GPMC does.
                $heldFile = $Template.($content.Held)
                $existed = $null -ne $heldFile
                $setting = $content.PSObject.Properties['Setting']
                $nextFile = if ($null -ne $setting) {
                    # Decision 205: the side's preference settings of the file's type.
                    $settingArgs = @{ Declared = $Declared; Side = $content.Side; Type = $setting.Value }
                    $items = @(& $script:GroupPolicyTemplateSetting @settingArgs)
                    New-PreferenceFile -PreferenceSetting $items -PreferenceType $setting.Value -Held $heldFile
                } elseif ($content.Held -ceq 'UserDrives') {
                    New-PreferenceFile -DriveMap @($Declared.UserPreferenceDriveMap) -Held $heldFile
                } elseif ($content.Held -clike '*FilesXml') {
                    $items = @($Declared."$($content.Side)PreferenceManagedFile")
                    New-PreferenceFile -ManagedFile $items -Held $heldFile
                } elseif ($content.Held -clike '*FoldersXml') {
                    $items = @($Declared."$($content.Side)PreferenceManagedFolder")
                    New-PreferenceFile -ManagedFolder $items -Held $heldFile
                } elseif ($content.Held -clike '*ShortcutsXml') {
                    $items = @($Declared."$($content.Side)PreferenceShortcut")
                    New-PreferenceFile -Shortcut $items -Held $heldFile
                } elseif ($content.Held -clike '*ScheduledTasksXml') {
                    $items = @($Declared."$($content.Side)PreferenceScheduledTask")

                    if ($Author.Length -eq 0 -and $items.Count -gt 0) {
                        $text = "$($content.File) needs the run account, to stamp a new task's Author with"
                        throw [GpoHammerException]::new($text, 'Precondition', $script:PreferenceScheduledTaskAdr)
                    }

                    # With no task to stamp, the Author New-PreferenceFile needs is never written.
                    $stamp = if ($Author.Length -gt 0) { $Author } else { '-' }
                    New-PreferenceFile -ScheduledTask $items -Side $content.Side -Author $stamp -Held $heldFile
                } elseif ($content.Held -clike '*GroupsXml') {
                    # PRD-0013: one file holds the side's local groups, then its local users.
                    $groupArgs = @{
                        LocalGroup    = @($Declared."$($content.Side)PreferenceLocalGroup")
                        LocalUser     = @($Declared."$($content.Side)PreferenceLocalUser")
                        Side          = $content.Side
                        NtAccountName = $NtAccountName
                    }
                    New-PreferenceFile @groupArgs -Held $heldFile
                } else {
                    # Decision 529: the side's registry collections, each holding its items.
                    $items = @($Declared."$($content.Side)PreferenceRegistryItem")
                    $collections = @($Declared."$($content.Side)PreferenceRegistryCollection")
                    $fileArgs = @{ RegistryItem = $items; RegistryCollection = $collections; Side = $content.Side }
                    New-PreferenceFile @fileArgs -Held $heldFile
                }

                if ($null -ne $nextFile) {
                    $bytes = [byte[]](Set-PreferenceFile -PreferenceFile $nextFile)
                }
            } elseif ($content.File -like '*.csv') {
                # PRD-0020: the whole file from the definition; none left deletes it (decision 102).
                $existed = $null -ne $Template.AdvancedAuditPolicy
                $policyArgs = @{
                    AuditSubcategory = @($Declared.AuditSubcategory)
                    GlobalAuditEntry = @($Declared.GlobalAuditEntry)
                }
                $nextPolicy = New-AdvancedAuditPolicy @policyArgs

                if (@($nextPolicy.Row).Count -gt 0) {
                    $bytes = [byte[]](Set-AdvancedAuditPolicy -Row @($nextPolicy.Row))
                }
            } elseif ($content.File -like '*.inf') {
                $existed = $null -ne $Template.SecurityTemplate
                $templateArgs = @{
                    SecurityTemplate = $Template.SecurityTemplate
                    Setting          = @($Declared.SecurityTemplateSetting)
                    NtAccountName    = $NtAccountName
                }
                $nextTemplate = New-SecurityTemplate @templateArgs

                if (& $script:GroupPolicyTemplateHasSetting -Template $nextTemplate) {
                    $bytes = [byte[]](Set-SecurityTemplate -Section @($nextTemplate.Section))
                } else {
                    $nextTemplate = $null
                }
            } else {
                $held = $Template."$($content.Side)RegistryPol"
                $existed = $null -ne $held
                $heldRecords = @(if ($existed) { $held.Record })
                $declaredRecords = @($Declared."$($content.Side)RegistryPol".Record)

                # PRD-0017: the firewall's block replaces the GPO's; a rule kept keeps its bytes.
                if ($content.Side -ceq 'Machine') {
                    $firewallArgs = @{
                        Record                 = $declaredRecords
                        Held                   = $heldRecords
                        FirewallProfile        = @($Declared.FirewallProfile)
                        Rule                   = @($Declared.FirewallRule)
                        IpsecSettings          = $Declared.FirewallIpsecSettings
                        ConnectionSecurityRule = @($Declared.FirewallConnectionSecurityRule)
                        NtAccountName          = $NtAccountName
                        DomainSid              = $DomainSid
                        NewId                  = $script:FirewallNewId
                    }
                    # A definition made before decision 568 (a spec's) has no FirewallMainModeRule.
                    $mainModeProperty = $Declared.PSObject.Properties['FirewallMainModeRule']

                    if ($null -ne $mainModeProperty) {
                        $firewallArgs.MainModeRule = @($mainModeProperty.Value)
                    }

                    $declaredRecords = @(& $script:FirewallKept @firewallArgs)
                    # PRD-0023: AppLocker's block likewise; a rule kept keeps its bytes.
                    $appLockerArgs = @{
                        Record     = $declaredRecords
                        Held       = $heldRecords
                        Collection = @($Declared.AppLockerCollection)
                    }
                    $declaredRecords = @(& $script:RuleCollectionKept @appLockerArgs)
                }

                # Project decision 118 item 9: a certificate the GPO holds as declared keeps its bytes.
                $keptArgs = @{
                    Side        = $content.Side
                    Record      = $declaredRecords
                    Held        = $heldRecords
                    Certificate = @($Declared."$($content.Side)Certificate")
                }
                $records = @(& $script:CertificateKept @keptArgs)

                if ($records.Count -gt 0) {
                    $bytes = [byte[]](Set-RegistryPol -Record $records)
                }
            }

            if ($null -ne $bytes -or $existed) {
                $files.Add([pscustomobject]@{ Path = $content.File; Content = $bytes; Existed = $existed })
                $null = $touched.Add($content.Half)
            }
        }

        # PRD-0024, PRD-0026: the wired and wireless policies are objects under the container, not
        # files, but the run writes them as content, so each bumps the Computer half and the machine
        # extension names (ADR-0022 rule 1).
        $wired = @($Drift | Where-Object -FilterScript {
                $_.Kind -ceq 'gpo' -and $_.Part -cin @($script:WiredPolicyWhere, $script:WirelessPolicyWhere)
            })

        if ($wired.Count -gt 0) {
            $null = $touched.Add('Computer')
        }

        # PRD-0025: deployed printers are objects under the container too, each side bumping its own half.
        foreach ($printerSide in $script:DeployedPrinterBlock.Keys) {
            $printerPart = "$($script:DeployedPrinterBlock[$printerSide]).deployedPrinters"
            $printers = @($Drift | Where-Object -FilterScript {
                    $_.Kind -ceq 'gpo' -and $_.Part -ceq $printerPart
                })

            if ($printers.Count -gt 0) {
                $null = $touched.Add($(if ($printerSide -eq 'Machine') { 'Computer' } else { 'User' }))
            }
        }

        $change = 'None'

        if ($touched.Count -eq 2) {
            $change = 'Both'
        } elseif ($touched.Count -eq 1) {
            $change = @($touched)[0]
        }
        $names = @{ Machine = $null; User = $null }

        foreach ($side in 'Machine', 'User') {
            $half = if ($side -eq 'Machine') { 'Computer' } else { 'User' }

            if (-not $touched.Contains($half)) {
                continue
            }

            $policies = @($Declared."${side}AdmxPolicy")
            $admx = @(if ($policies.Count -gt 0) { Get-AdmxRecord -Side $side -Policy $policies })
            $held = [string]$Container."${side}ExtensionNames"
            $rawRecords = @($Declared."${side}RawRegistrySetting") + @($Declared."${side}CertificateRecord")

            # PRD-0017: the firewall's records are Registry.pol records too.
            if ($side -eq 'Machine') {
                $rawRecords += @($Declared.FirewallRecord)
                # PRD-0023: and AppLocker's.
                $rawRecords += @($Declared.AppLockerRecord)
            }

            $deriveArgs = @{
                Side       = $side
                AdmxRecord = $admx
                RawRecord  = $rawRecords
                Existing   = Get-ExtensionName -Value $held
                Manifest   = $Manifest
            }

            if ($side -eq 'Machine' -and $null -ne $nextTemplate) {
                $deriveArgs['SecurityTemplate'] = $nextTemplate
            }

            $audit = @($Declared.AuditSubcategory) + @($Declared.GlobalAuditEntry)

            if ($side -eq 'Machine' -and $audit.Count -gt 0) {
                $deriveArgs['AdvancedAuditPolicy'] = New-AdvancedAuditPolicy -AuditSubcategory @(
                    $Declared.AuditSubcategory) -GlobalAuditEntry @($Declared.GlobalAuditEntry)
            }

            $accounts = @($Declared."${side}PreferenceLocalGroup") + @($Declared."${side}PreferenceLocalUser")
            $types = @(
                if ($side -eq 'User' -and @($Declared.UserPreferenceDriveMap).Count -gt 0) { 'Drives' }
                if (@($Declared."${side}PreferenceRegistryItem").Count -gt 0 -or
                    @($Declared."${side}PreferenceRegistryCollection").Count -gt 0) { 'Registry' }
                if (@($Declared."${side}PreferenceManagedFile").Count -gt 0) { 'Files' }
                if (@($Declared."${side}PreferenceManagedFolder").Count -gt 0) { 'Folders' }
                if (@($Declared."${side}PreferenceShortcut").Count -gt 0) { 'Shortcuts' }
                if (@($Declared."${side}PreferenceScheduledTask").Count -gt 0) { 'ScheduledTasks' }
                if ($accounts.Count -gt 0) { 'Groups' }
                foreach ($row in $script:PreferenceSettingData.types) {
                    $settingArgs = @{ Declared = $Declared; Side = $side; Type = $row.type }
                    $settings = @(& $script:GroupPolicyTemplateSetting @settingArgs)

                    if ($settings.Count -gt 0) { $row.type }
                }
            )

            if ($types.Count -gt 0) {
                $deriveArgs['PreferenceType'] = $types
            }

            $entries = @(foreach ($ini in @($Declared."${side}ScriptsIni", $Declared."${side}PsScriptsIni")) {
                    foreach ($scriptEvent in @($ini.ScriptEvent)) { $scriptEvent.ScriptEntry }
                })

            if ($entries.Count -gt 0) {
                $deriveArgs['ScriptEntry'] = $entries
            }

            $redirected = @(& $script:RedirectedFolderOf -Definition $Declared)

            if ($side -eq 'User' -and $redirected.Count -gt 0) {
                $deriveArgs['RedirectedFolder'] = $redirected
            }

            if ($side -eq 'Machine' -and $null -ne $Declared.WiredPolicy) {
                $deriveArgs['WiredPolicy'] = $Declared.WiredPolicy
            }

            if ($side -eq 'Machine' -and $null -ne $Declared.WirelessPolicy) {
                $deriveArgs['WirelessPolicy'] = $Declared.WirelessPolicy
            }

            $declaredPrinter = @($Declared."${side}DeployedPrinter")

            if ($declaredPrinter.Count -gt 0) {
                $deriveArgs['DeployedPrinter'] = $declaredPrinter
            }

            $names[$side] = (New-ExtensionName @deriveArgs).Value
        }

        $version = $null
        $gptIni = $null

        if ($change -ne 'None') {
            $directory = [uint32]([int64]$Container.VersionNumber -band 0xFFFFFFFF)
            $version = New-GptVersion -Directory $directory -File $Template.GptIni.Version -Change $change
            $gptIni = & $script:GroupPolicyTemplateNextGptIni -GptIni $Template.GptIni -Version $version.Value
        }

        [pscustomobject]@{
            PSTypeName            = 'GpoHammer.GroupPolicyTemplateWrite'
            File                  = $files.ToArray()
            Change                = $change
            MachineExtensionNames = $names['Machine']
            UserExtensionNames    = $names['User']
            Version               = $version
            GptIni                = $gptIni
        }
    }
}
