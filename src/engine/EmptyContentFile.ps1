# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Empty content files - project decisions 50 and 53, ADR-0005.
#
# A content file of a Group Policy template that exists but holds no settings: a Registry.pol with no
# records, or a security template whose sections other than [Unicode] and [Version] hold only blank
# lines. Settings alone cannot tell such a file from no file, so the decoded GPT is read here, once,
# for import and plan alike. Import lists each as a cleanup; plan removes it unless the definition
# declares settings for it; apply deletes it. A missing file is never created to hold nothing.
# The codecs read every file that holds no setting, in any layout (no bytes, a BOM alone, blank
# space or ini section headers alone), as their empty form, so each lands here (decision 525).
#
# Measured in a test domain, 2026-10-18 (decision 53): 10 across 80 GPOs, one machine Registry.pol of
# 8 bytes and nine header-only GptTmpl.inf. A template whose only setting section has no lines is
# empty by the same rule, but no GPO has one: decision 50's survey counted probe-sec-04 so in error.

$script:EmptyContentFileAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:EmptyContentFileReason = 'The file holds no settings; apply deletes it'

# Each content file by its path in the GPT, in ordinal path order: the property of the decoded GPT
# that holds it, and the property of a GPO definition that declares its settings.
$script:EmptyContentFilePath = [ordered]@{
    'Machine\Microsoft\Windows NT\Audit\audit.csv'          = @{
        Read = 'AdvancedAuditPolicy'; Declared = 'Audit'
    }
    'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'      = @{ Read = 'SecurityTemplate'; Declared = 'Template' }
    'Machine\Preferences\Files\Files.xml'                   = @{
        Read = 'MachineFilesXml'; Declared = 'MachineFiles'
    }
    'Machine\Preferences\Folders\Folders.xml'               = @{
        Read = 'MachineFoldersXml'; Declared = 'MachineFolders'
    }
    'Machine\Preferences\Groups\Groups.xml'                 = @{
        Read = 'MachineGroupsXml'; Declared = 'MachineGroups'
    }
    'Machine\Preferences\Registry\Registry.xml'             = @{
        Read = 'MachineRegistryXml'; Declared = 'MachineXml'
    }
    'Machine\Preferences\ScheduledTasks\ScheduledTasks.xml' = @{
        Read = 'MachineScheduledTasksXml'; Declared = 'MachineScheduledTasks'
    }
    'Machine\Preferences\Shortcuts\Shortcuts.xml'           = @{
        Read = 'MachineShortcutsXml'; Declared = 'MachineShortcuts'
    }
    'Machine\Registry.pol'                                  = @{
        Read = 'MachineRegistryPol'; Declared = 'Machine'
    }
    'User\Preferences\Drives\Drives.xml'                    = @{ Read = 'UserDrives'; Declared = 'DriveMaps' }
    'User\Preferences\Files\Files.xml'                      = @{ Read = 'UserFilesXml'; Declared = 'UserFiles' }
    'User\Preferences\Folders\Folders.xml'                  = @{
        Read = 'UserFoldersXml'; Declared = 'UserFolders'
    }
    'User\Preferences\Groups\Groups.xml'                    = @{
        Read = 'UserGroupsXml'; Declared = 'UserGroups'
    }
    'User\Preferences\Registry\Registry.xml'                = @{ Read = 'UserRegistryXml'; Declared = 'UserXml' }
    'User\Preferences\ScheduledTasks\ScheduledTasks.xml'    = @{
        Read = 'UserScheduledTasksXml'; Declared = 'UserScheduledTasks'
    }
    'User\Preferences\Shortcuts\Shortcuts.xml'              = @{
        Read = 'UserShortcutsXml'; Declared = 'UserShortcuts'
    }
    'User\Registry.pol'                                     = @{ Read = 'UserRegistryPol'; Declared = 'User' }
}

# The scripts inis (PRD-0014), merged in by ordinal path. Declared is ScriptsIni:<property>, the
# definition's ini for the same file.
& {
    foreach ($side in 'Machine', 'User') {
        $script:EmptyContentFilePath["$side\Scripts\psscripts.ini"] = @{
            Read = "${side}PsScriptsIni"; Declared = "ScriptsIni:${side}PsScriptsIni"
        }
        $script:EmptyContentFilePath["$side\Scripts\scripts.ini"] = @{
            Read = "${side}ScriptsIni"; Declared = "ScriptsIni:${side}ScriptsIni"
        }
    }
}

# The preference setting types' files (project decision 205), merged in by ordinal path. Declared
# is Setting:<Side>:<Type>.
& {
    $merged = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)

    foreach ($path in $script:EmptyContentFilePath.Keys) {
        $merged[$path] = $script:EmptyContentFilePath[$path]
    }

    foreach ($row in $script:PreferenceSettingData.types) {
        foreach ($side in $row.sides) {
            $merged["$side\Preferences\$($row.type)\$($row.type).xml"] = @{
                Read = "$side$($row.type)Xml"; Declared = "Setting:${side}:$($row.type)"
            }
        }
    }

    # Folder Redirection (PRD-0016): fdeploy1.ini with no folder. Its stub is the compare's to list,
    # as it holds nothing even beside folders.
    $merged['User\Documents & Settings\fdeploy1.ini'] = @{ Read = 'FdeployIni'; Declared = 'Redirection' }

    $script:EmptyContentFilePath = [ordered]@{}

    foreach ($path in $merged.Keys) {
        $script:EmptyContentFilePath[$path] = $merged[$path]
    }
}

# Whether a decoded content file holds no settings.
$script:EmptyContentFileTest = {
    [CmdletBinding()]
    param ([object]$File)

    if ($File.PSObject.TypeNames[0] -ceq 'GpoHammer.RegistryPolFile') {
        @($File.Record).Count -eq 0
    } elseif ($File.PSObject.TypeNames[0] -ceq 'GpoHammer.AdvancedAuditPolicy') {
        # GPMC leaves the header line alone when the last setting goes (PRD-0020).
        @($File.Row).Count -eq 0
    } elseif ($File.PSObject.TypeNames[0] -ceq 'GpoHammer.PreferenceFile') {
        # GPMC deletes a preference file when its last item goes (Drive Maps probe), and keeps one
        # that holds an empty registry collection (decision 529).
        $held = $File.PSObject.Properties['Collection']
        @($File.Item).Count -eq 0 -and ($null -eq $held -or @($held.Value).Count -eq 0)
    } elseif ($File.PSObject.TypeNames[0] -ceq 'GpoHammer.FdeployIni') {
        # GPMC leaves the preamble alone, or the bare header, when no folder is redirected.
        @($File.Folder).Count -eq 0
    } elseif ($File.PSObject.TypeNames[0] -ceq 'GpoHammer.ScriptsIni') {
        # GPMC empties a scripts ini when a side's last entry goes (PRD-0014).
        $entries = @(foreach ($scriptEvent in $File.ScriptEvent) { $scriptEvent.ScriptEntry })
        $entries.Count -eq 0 -and $File.StartPowerShellOrder -ceq 'NotConfigured' -and
        $File.EndPowerShellOrder -ceq 'NotConfigured'
    } else {
        $lines = @(foreach ($section in $File.Section) {
                if ($section.Name -notin $script:SettingPreamble) {
                    $section.Line | Where-Object -FilterScript { $_.Kind -ne 'Blank' }
                }
            })
        $lines.Count -eq 0
    }
}

# Whether a GPO definition declares settings for one content file.
$script:EmptyContentFileDeclared = {
    [CmdletBinding()]
    param ([object]$Definition, [string]$Declared)

    switch -CaseSensitive -Regex ($Declared) {
        '^Setting:(?<side>[A-Za-z]+):(?<type>[A-Za-z]+)$' {
            $settingSide = $Matches['side']
            $settingType = $Matches['type']
            $found = $Definition.PSObject.Properties["${settingSide}PreferenceSetting"]
            $count = 0

            if ($null -ne $found) {
                $count = @($found.Value | Where-Object -FilterScript { $_.Type -ceq $settingType }).Count
            }

            $count -gt 0
        }
        '^ScriptsIni:(?<property>[A-Za-z]+)$' {
            -not (& $script:EmptyContentFileTest -File $Definition.($Matches['property']))
        }
        '^Template$' { @($Definition.SecurityTemplateSetting).Count -gt 0 }
        '^Redirection$' { @(& $script:RedirectedFolderOf -Definition $Definition).Count -gt 0 }
        '^Audit$' { (@($Definition.AuditSubcategory) + @($Definition.GlobalAuditEntry)).Count -gt 0 }
        '^Machine$' { @($Definition.MachineRegistryPol.Record).Count -gt 0 }
        '^User$' { @($Definition.UserRegistryPol.Record).Count -gt 0 }
        '^DriveMaps$' { @($Definition.UserPreferenceDriveMap).Count -gt 0 }
        '^(Machine|User)Xml$' {
            # Decision 529: a side's registry collections are its Registry.xml's settings too.
            $xmlSide = $Matches[1]
            $xmlItem = @($Definition."${xmlSide}PreferenceRegistryItem")
            $xmlCollection = @($Definition."${xmlSide}PreferenceRegistryCollection")
            ($xmlItem.Count + $xmlCollection.Count) -gt 0
        }
        '^MachineFiles$' { @($Definition.MachinePreferenceManagedFile).Count -gt 0 }
        '^UserFiles$' { @($Definition.UserPreferenceManagedFile).Count -gt 0 }
        '^MachineFolders$' { @($Definition.MachinePreferenceManagedFolder).Count -gt 0 }
        '^UserFolders$' { @($Definition.UserPreferenceManagedFolder).Count -gt 0 }
        '^MachineShortcuts$' { @($Definition.MachinePreferenceShortcut).Count -gt 0 }
        '^UserShortcuts$' { @($Definition.UserPreferenceShortcut).Count -gt 0 }
        '^MachineScheduledTasks$' { @($Definition.MachinePreferenceScheduledTask).Count -gt 0 }
        '^UserScheduledTasks$' { @($Definition.UserPreferenceScheduledTask).Count -gt 0 }
        '^MachineGroups$' {
            $accounts = @($Definition.MachinePreferenceLocalGroup) + @($Definition.MachinePreferenceLocalUser)
            $accounts.Count -gt 0
        }
        '^UserGroups$' {
            $accounts = @($Definition.UserPreferenceLocalGroup) + @($Definition.UserPreferenceLocalUser)
            $accounts.Count -gt 0
        }
    }
}


function Get-EmptyContentFile {
    <#
        .SYNOPSIS
            Finds the content files of each GPT that exist but hold no settings.

        .DESCRIPTION
            Emits one GpoHammer.EmptyContentFile per empty content file (project decision 53): Id
            and DisplayName, the GPO's; Path, the file's path inside the GPT; and Reason, the text
            import lists and plan's drift item carries. GPTs come in the order given, and each
            GPT's files in ordinal path order: audit.csv, then GptTmpl.inf, then Machine\Registry.pol, then
            User\Preferences\Drives\Drives.xml, then User\Registry.pol.

            Empty means a Registry.pol with no records (the 8-byte header alone), a security
            template whose sections other than [Unicode] and [Version] hold only blank lines, a
            preference file with no preference items, a scripts ini with no script entry and no
            PowerShell order (PRD-0014), or an audit.csv with its header line alone. The codecs
            read a file of no bytes, or of a byte order mark, blank space or ini section headers
            alone, as such a file (project decision 525), so it is reported too. An absent file
            is not empty: it is null in the GPT and never reported. gpt.ini is not a content file.

        .PARAMETER GroupPolicyTemplate
            The decoded GPTs, from Get-GroupPolicyTemplate.

        .EXAMPLE
            $empty = @($templates | Get-EmptyContentFile)

            Returns every empty content file, for import's cleanup list.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.EmptyContentFile')]
    param (
        # The decoded GPTs.
        [Parameter(Mandatory, ValueFromPipeline)]
        [PSTypeName('GpoHammer.GroupPolicyTemplate')]
        [object[]]$GroupPolicyTemplate
    )

    process {
        foreach ($gpt in $GroupPolicyTemplate) {
            foreach ($path in $script:EmptyContentFilePath.Keys) {
                $property = $gpt.PSObject.Properties[$script:EmptyContentFilePath[$path].Read]
                $file = if ($null -ne $property) { $property.Value } else { $null }

                if ($null -ne $file -and (& $script:EmptyContentFileTest -File $file)) {
                    [pscustomobject]@{
                        PSTypeName  = 'GpoHammer.EmptyContentFile'
                        Id          = $gpt.Id
                        DisplayName = $gpt.DisplayName
                        Path        = $path
                        Reason      = $script:EmptyContentFileReason
                    }
                }
            }
        }
    }
}


function Compare-EmptyContentFile {
    <#
        .SYNOPSIS
            Compares a GPO's empty content files with its definition, as drift items.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49) per empty content file the
            definition declares no settings for: Action Remove, Part file, Subject the file's path
            inside the GPT, Current the GpoHammer.EmptyContentFile, Desired null, and Cleanup its
            reason, the text import lists (project decision 53). Items come in the order given.

            When the definition declares settings for the file, there is no item: apply writes the
            file, and the settings' own Add items show it.

            Refused (Category Precondition): a path that is not one of the content files.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's empty content files, from Get-EmptyContentFile.

        .PARAMETER Desired
            The GPO's definition, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $compareArgs = @{
                Gpo     = 'prd_comp_example'
                Current = @($empty | Where-Object -Property Id -EQ $id)
                Desired = $desired
            }
            $drift = Compare-EmptyContentFile @compareArgs

            Returns a Remove item for each empty file the definition leaves empty.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's empty content files.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.EmptyContentFile')]
        [object[]]$Current,

        # The GPO's definition.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.GpoDefinition')]
        [object]$Desired
    )

    process {
        foreach ($held in $Current) {
            if (-not $script:EmptyContentFilePath.Contains($held.Path)) {
                $known = @($script:EmptyContentFilePath.Keys) -join ', '
                $text = "Empty content file '$($held.Path)' of GPO '$($held.DisplayName)' is not one of the " +
                "content files ($known)"
                throw [GpoHammerException]::new($text, 'Precondition', $script:EmptyContentFileAdr)
            }

            $declared = $script:EmptyContentFilePath[$held.Path].Declared

            if (-not (& $script:EmptyContentFileDeclared -Definition $Desired -Declared $declared)) {
                $itemArgs = @{
                    Kind       = 'gpo'
                    Definition = $Gpo
                    Part       = 'file'
                    Subject    = $held.Path
                    Action     = 'Remove'
                    Current    = $held
                    Desired    = $null
                    Cleanup    = $held.Reason
                }
                New-DriftItem @itemArgs
            }
        }
    }
}
