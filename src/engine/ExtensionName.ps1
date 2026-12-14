# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Extension-name derivation - ADR-0005 rule 3.
#
# gPCMachineExtensionNames / gPCUserExtensionNames tell clients which client-side extensions (CSEs)
# to run and tell GPMC which editors (tools) own the content. The value is derived from content,
# never declared. Ground truth: the 17 distinct values read from the user's domain
# (tests/fixtures/extnames/) and the editor ownership in docs/reference/gpo-data-sources.md.
#
# Rules:
#   - CSEs the tool fully owns (Registry, Security, Audit, each editor's extra CSE, and any CSE whose
#     tools are all owned) are derived from content. Stale entries for them are dropped.
#   - Any other existing entry - a preference type not managed, anything unknown - is carried forward verbatim,
#     so v1 never strips an extension for content it does not manage.
#   - Several tools may share one CSE bracket, in ascending order; brackets are in ascending CSE
#     order, case-insensitively (MS-GPOL 2.2.4: processing stops at the first CSE out of sequence).
#
# Every GUID comes from src/data/extension-manifest.json; none is a literal here (NoExtensionGuids).

$script:ExtensionNameAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:ExtensionNameGuid = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
$script:ExtensionDataPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data'
$script:ExtensionManifestPath = Join-Path -Path $script:ExtensionDataPath -ChildPath 'extension-manifest.json'
$script:ExtensionCompare = [StringComparer]::OrdinalIgnoreCase


function Get-ExtensionManifest {
    <#
        .SYNOPSIS
            Reads the extension manifest.

        .DESCRIPTION
            Returns the manifest with its derived sets: the CSEs the tool owns outright and the tools
            it owns. Keys are compared case-insensitively.

        .PARAMETER Path
            The manifest file. Defaults to src/data/extension-manifest.json.

        .EXAMPLE
            $manifest = Get-ExtensionManifest

            Returns the verified manifest.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.ExtensionManifest')]
    param (
        # The manifest file.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Path = $script:ExtensionManifestPath
    )

    process {
        $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        $ownedCse = [HashSet[string]]::new($script:ExtensionCompare)
        $ownedTool = [HashSet[string]]::new($script:ExtensionCompare)

        $null = $ownedCse.Add($data.registryCse)
        $null = $ownedCse.Add($data.security.cse)
        $null = $ownedTool.Add($data.security.tool)
        $null = $ownedCse.Add($data.audit.cse)
        $null = $ownedTool.Add($data.audit.tool)
        $null = $ownedTool.Add($data.administrativeTemplates.Machine)
        $null = $ownedTool.Add($data.administrativeTemplates.User)
        $null = $ownedCse.Add($data.scripts.cse)
        $null = $ownedTool.Add($data.scripts.tool.Machine)
        $null = $ownedTool.Add($data.scripts.tool.User)
        $null = $ownedCse.Add($data.folderRedirection.cse)
        $null = $ownedTool.Add($data.folderRedirection.tool)
        $null = $ownedCse.Add($data.wiredPolicy.cse)
        $null = $ownedTool.Add($data.wiredPolicy.tool)
        $null = $ownedCse.Add($data.wirelessPolicy.cse)
        $null = $ownedTool.Add($data.wirelessPolicy.tool)
        $null = $ownedCse.Add($data.deployedPrinters.cse)
        $null = $ownedTool.Add($data.deployedPrinters.tool)

        foreach ($editor in $data.editors) {
            $null = $ownedTool.Add($editor.tool)

            foreach ($extra in @($editor.extraCse)) {
                $null = $ownedCse.Add($extra)
            }
        }

        # A preference type's own CSE bracket holds its tool alone, so owning the tool owns it.
        foreach ($type in @($data.preferences.types)) {
            $null = $ownedTool.Add($type.tool)
        }

        [pscustomobject]@{
            PSTypeName              = 'GpoHammer.ExtensionManifest'
            RegistryCse             = $data.registryCse
            SecurityCse             = $data.security.cse
            SecurityTool            = $data.security.tool
            AuditCse                = $data.audit.cse
            AuditTool               = $data.audit.tool
            AdministrativeTemplates = $data.administrativeTemplates
            ScriptsCse              = $data.scripts.cse
            ScriptsTool             = $data.scripts.tool
            FolderRedirectionCse    = $data.folderRedirection.cse
            FolderRedirectionTool   = $data.folderRedirection.tool
            WiredPolicyCse          = $data.wiredPolicy.cse
            WiredPolicyTool         = $data.wiredPolicy.tool
            WirelessPolicyCse       = $data.wirelessPolicy.cse
            WirelessPolicyTool      = $data.wirelessPolicy.tool
            DeployedPrinterCse      = $data.deployedPrinters.cse
            DeployedPrinterTool     = $data.deployedPrinters.tool
            SoftwareInstallationCse = $data.softwareInstallation.cse
            Editor                  = @($data.editors)
            PreferenceNullCse       = $data.preferences.nullCse
            PreferenceType          = @($data.preferences.types)
            OwnedCse                = $ownedCse
            OwnedTool               = $ownedTool
        }
    }
}


function Get-ExtensionName {
    <#
        .SYNOPSIS
            Parses a gPC*ExtensionNames value into its brackets.

        .DESCRIPTION
            Returns one GpoHammer.ExtensionNameList: the value, its entries in written order (each a
            CSE and its tools), and whether the entries are in the required ascending CSE order. An
            empty value, or one of white space alone (GPMC writes a single space when the last
            extension goes), is a list with no entries. Anything else that is not a sequence of
            '[{CSE}{TOOL}...]' brackets of GUIDs is a typed failure.

        .PARAMETER Value
            The attribute value as read from the directory.

        .EXAMPLE
            $list = Get-ExtensionName -Value $gpo.gPCMachineExtensionNames

            $list.Entry | Format-Table Cse, Tool

            Lists each CSE and the tools paired with it.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.ExtensionNameList')]
    param (
        # The attribute value.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Value
    )

    process {
        $guid = $script:ExtensionNameGuid
        $bracket = "\[(?<cse>$guid)(?<tools>(?:$guid)+)\]"

        # GPMC leaves a single space when the last extension goes (apply probes, 2026-10-20).
        if ($Value.Trim().Length -gt 0 -and $Value -notmatch "^(?:$bracket)*$") {
            $text = 'gPC*ExtensionNames is not a sequence of [{CSE}{TOOL}...] brackets of GUIDs'
            throw [GpoHammerException]::new($text, 'Codec', $script:ExtensionNameAdr, 'gpt.extension-names', $null)
        }

        $entries = foreach ($match in [regex]::Matches($Value, $bracket)) {
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.ExtensionNameEntry'
                Cse        = $match.Groups['cse'].Value
                Tool       = @([regex]::Matches($match.Groups['tools'].Value, $guid).Value)
                Text       = $match.Value
            }
        }

        $entries = @($entries)
        $sorted = $true

        for ($index = 1; $index -lt $entries.Count; $index++) {
            if ($script:ExtensionCompare.Compare($entries[$index - 1].Cse, $entries[$index].Cse) -gt 0) {
                $sorted = $false
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.ExtensionNameList'
            Value      = $Value
            Entry      = $entries
            Sorted     = $sorted
        }
    }
}


function New-ExtensionName {
    <#
        .SYNOPSIS
            Derives a GPO side's gPC*ExtensionNames value from its content.

        .DESCRIPTION
            Content set: pairs come from the content the tool manages.
              - Each ADMX record adds the Registry CSE with the side's Administrative Templates tool,
                and its ADMX clientExtension CSE (if any) with the same tool.
              - Each raw registry record adds the Registry CSE with the tool of the editor that owns
                its key (longest matching key prefix in the manifest), plus that editor's extra CSEs.
                A raw key no editor owns (Extra Registry Settings) takes the side's Administrative
                Templates tool, as Set-GPRegistryValue records it (decision 495). An editor
                marked extraCseNeedsValue (the public key editor) adds its extra CSEs only for a
                record with a value name: GPMC drops EFS for key-only records alone. A raw record
                with a ClientExtension (a CSE GUID kept from the template that wrote it) also adds
                that CSE with the side's Administrative Templates tool.
              - A security template with any setting outside [Unicode] and [Version] adds the
                Security CSE and tool. An empty template adds nothing, as GPMC does.
              - An advanced audit policy file with any row adds the Audit CSE and tool, alone in
                their bracket, as GPMC lists them (PRD-0020). A header-only file adds nothing.
              - Each preference type the side holds items of adds its CSE with its tool, and the
                null CSE with its tool, as GPMC lists them (PRD-0009).
              - Any script entry, on either tab, adds the Scripts CSE with the side's Scripts tool;
                none adds nothing, as GPMC clears the pair with the side's last entry (PRD-0014).
              - Any redirected folder on the user side adds the Folder Redirection CSE and tool,
                alone in their bracket, as GPMC lists them (PRD-0016); none adds nothing.
              - A wired policy on the computer side adds the wired CSE and tool, alone in their
                bracket, as GPMC lists them (PRD-0024); none adds nothing.
              - A wireless policy on the computer side adds the wireless CSE and tool, alone in
                their bracket, as GPMC lists them (PRD-0026); none adds nothing.
              - Any deployed printer on a side adds the deployed printer CSE and tool, alone in their
                bracket, as GPMC lists them (PRD-0025); none adds nothing, dropping the pair GPMC
                leaves (decision 313).
              - Existing entries are carried forward verbatim unless the tool owns them: an entry is
                owned when its CSE is in the manifest or every one of its tools is. The null CSE's
                entry, which every preference tool shares, is merged tool by tool: its tools the
                manifest does not own are kept, the others derived.

            Pair set: builds the canonical value from explicit CSE/tool pairs.

            Output is canonical: one bracket per CSE, tools deduplicated and ascending, brackets
            ascending by CSE, ordinal and case-insensitive. Derived GUIDs are written in upper case,
            as every value in the user's domain is.

        .PARAMETER Side
            Machine or User: selects the Administrative Templates tool.

        .PARAMETER AdmxRecord
            The side's ADMX records, from Get-AdmxRecord: each carries ClientExtension (a CSE GUID,
            or empty), taken from the element that wrote the record or else from its policy.

        .PARAMETER RawRecord
            The side's raw registry settings (ADR-0008), as Registry.pol records. On import they come
            from Get-RawRegistrySetting. Each carries Key.

        .PARAMETER SecurityTemplate
            The side's decoded security template, or nothing.

        .PARAMETER AdvancedAuditPolicy
            The side's decoded audit.csv, or nothing.

        .PARAMETER PreferenceType
            The preference types the side holds items of, by type (Drives, Registry, Files, Folders, Shortcuts,
            ScheduledTasks, Groups).

        .PARAMETER ScriptEntry
            The side's script entries, both tabs and every script event.

        .PARAMETER RedirectedFolder
            The user side's redirected folders; none on the computer side.

        .PARAMETER WiredPolicy
            The computer side's wired policy, or nothing; none on the user side.

        .PARAMETER WirelessPolicy
            The computer side's wireless policy, or nothing; none on the user side.

        .PARAMETER DeployedPrinter
            The side's deployed printers.

        .PARAMETER Existing
            The value currently in the directory, parsed by Get-ExtensionName.

        .PARAMETER Pair
            Objects with Cse and Tool, for the Pair set.

        .PARAMETER Manifest
            The extension manifest. Defaults to Get-ExtensionManifest.

        .EXAMPLE
            $admx = @(Get-AdmxRecord -Side Machine -Policy $policies)
            $next = New-ExtensionName -Side Machine -AdmxRecord $admx -RawRecord $raw -Existing $now

            Returns the value to write after the content changes.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Content')]
    [OutputType('GpoHammer.ExtensionNameList')]
    param (
        # Machine or User.
        [Parameter(Mandatory, ParameterSetName = 'Content')]
        [ValidateSet('Machine', 'User')]
        [string]$Side,

        # The side's ADMX records.
        [Parameter(ParameterSetName = 'Content')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AdmxRecord')]
        [object[]]$AdmxRecord = @(),

        # The side's raw registry settings.
        [Parameter(ParameterSetName = 'Content')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RegistryPolRecord')]
        [object[]]$RawRecord = @(),

        # The side's decoded security template.
        [Parameter(ParameterSetName = 'Content')]
        [AllowNull()]
        [object]$SecurityTemplate = $null,

        # The side's decoded audit.csv.
        [Parameter(ParameterSetName = 'Content')]
        [AllowNull()]
        [object]$AdvancedAuditPolicy = $null,

        # The preference types the side holds items of.
        [Parameter(ParameterSetName = 'Content')]
        [AllowEmptyCollection()]
        [string[]]$PreferenceType = @(),

        # The side's script entries.
        [Parameter(ParameterSetName = 'Content')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.ScriptEntry')]
        [object[]]$ScriptEntry = @(),

        # The user side's redirected folders.
        [Parameter(ParameterSetName = 'Content')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RedirectedFolder')]
        [object[]]$RedirectedFolder = @(),

        # The computer side's wired policy.
        [Parameter(ParameterSetName = 'Content')]
        [AllowNull()]
        [object]$WiredPolicy = $null,

        # The computer side's wireless policy.
        [Parameter(ParameterSetName = 'Content')]
        [AllowNull()]
        [object]$WirelessPolicy = $null,

        # The side's deployed printers.
        [Parameter(ParameterSetName = 'Content')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.DeployedPrinter')]
        [object[]]$DeployedPrinter = @(),

        # The value currently in the directory.
        [Parameter(ParameterSetName = 'Content')]
        [AllowNull()]
        [object]$Existing = $null,

        # Explicit CSE/tool pairs.
        [Parameter(Mandatory, ParameterSetName = 'Pair')]
        [AllowEmptyCollection()]
        [object[]]$Pair,

        # The extension manifest.
        [Parameter()]
        [AllowNull()]
        [object]$Manifest = $null
    )

    process {
        $extensions = if ($null -eq $Manifest) { Get-ExtensionManifest } else { $Manifest }

        $pairs = [System.Collections.Generic.List[object]]::new()
        $carried = [System.Collections.Generic.List[object]]::new()

        if ($PSCmdlet.ParameterSetName -eq 'Pair') {
            foreach ($item in $Pair) {
                $pairs.Add([pscustomobject]@{ Cse = $item.Cse; Tool = $item.Tool })
            }
        } else {
            $templatesTool = $extensions.AdministrativeTemplates.$Side

            foreach ($record in $AdmxRecord) {
                $pairs.Add([pscustomobject]@{ Cse = $extensions.RegistryCse; Tool = $templatesTool })

                if (-not [string]::IsNullOrEmpty($record.ClientExtension)) {
                    $pairs.Add([pscustomobject]@{ Cse = $record.ClientExtension; Tool = $templatesTool })
                }
            }

            foreach ($record in $RawRecord) {
                $editor = Get-ExtensionEditor -Key $record.Key -Manifest $extensions

                # GPMC writes the XP-era firewall template's keys with the Administrative Templates
                # tool, not the firewall's (probe-fw-15, decision 557 item 2).
                if ($null -ne $editor -and $editor.name -ceq 'Firewall' -and
                    (& $script:FirewallXpKey -Key $record.Key)) {
                    $editor = $null
                }

                # A setting kept from a template names the client extension it needs (decision 543 item 7).
                $needs = ''

                if ($null -ne $record.PSObject.Properties['ClientExtension']) {
                    $needs = [string]$record.ClientExtension
                }

                if ($needs.Length -gt 0) {
                    $pairs.Add([pscustomobject]@{ Cse = $needs; Tool = $templatesTool })
                }

                # A key no editor owns is Extra Registry Settings: Set-GPRegistryValue records it with
                # the side's Administrative Templates tool (decision 495).
                if ($null -eq $editor) {
                    $pairs.Add([pscustomobject]@{ Cse = $extensions.RegistryCse; Tool = $templatesTool })
                    continue
                }

                $pairs.Add([pscustomobject]@{ Cse = $extensions.RegistryCse; Tool = $editor.tool })

                # GPMC drops the public key editor's EFS CSE for key-only records (decision 95 item 6).
                if ($editor.extraCseNeedsValue -and [string]::IsNullOrEmpty($record.Value)) {
                    continue
                }

                foreach ($extra in @($editor.extraCse)) {
                    $pairs.Add([pscustomobject]@{ Cse = $extra; Tool = $editor.tool })
                }
            }

            if ($null -ne $SecurityTemplate) {
                $settings = @($SecurityTemplate.Section |
                        Where-Object -FilterScript { $_.Name -notin 'Unicode', 'Version' } |
                        ForEach-Object -Process { $_.Line } |
                        Where-Object -FilterScript { $_.Kind -ne 'Blank' })

                if ($settings.Count -gt 0) {
                    $pairs.Add([pscustomobject]@{ Cse = $extensions.SecurityCse; Tool = $extensions.SecurityTool })
                }
            }

            if ($null -ne $AdvancedAuditPolicy -and @($AdvancedAuditPolicy.Row).Count -gt 0) {
                $pairs.Add([pscustomobject]@{ Cse = $extensions.AuditCse; Tool = $extensions.AuditTool })
            }

            foreach ($name in $PreferenceType) {
                $type = @($extensions.PreferenceType | Where-Object -FilterScript { $_.type -ceq $name })

                if ($type.Count -eq 0) {
                    $text = "Preference type '$name' is not in the extension manifest; its extension GUIDs" +
                    ' are unknown'
                    throw [GpoHammerException]::new($text, 'Precondition', $script:ExtensionNameAdr,
                        'gpt.guard-extension-type', $null)
                }

                $pairs.Add([pscustomobject]@{ Cse = $type[0].cse; Tool = $type[0].tool })
                $pairs.Add([pscustomobject]@{ Cse = $extensions.PreferenceNullCse; Tool = $type[0].tool })
            }

            if ($ScriptEntry.Count -gt 0) {
                $pairs.Add([pscustomobject]@{ Cse = $extensions.ScriptsCse; Tool = $extensions.ScriptsTool.$Side })
            }

            if ($RedirectedFolder.Count -gt 0) {
                $redirection = @{
                    Cse  = $extensions.FolderRedirectionCse
                    Tool = $extensions.FolderRedirectionTool
                }
                $pairs.Add([pscustomobject]$redirection)
            }

            if ($null -ne $WiredPolicy) {
                $wired = @{
                    Cse  = $extensions.WiredPolicyCse
                    Tool = $extensions.WiredPolicyTool
                }
                $pairs.Add([pscustomobject]$wired)
            }

            if ($null -ne $WirelessPolicy) {
                $wireless = @{
                    Cse  = $extensions.WirelessPolicyCse
                    Tool = $extensions.WirelessPolicyTool
                }
                $pairs.Add([pscustomobject]$wireless)
            }

            if ($DeployedPrinter.Count -gt 0) {
                $printer = @{
                    Cse  = $extensions.DeployedPrinterCse
                    Tool = $extensions.DeployedPrinterTool
                }
                $pairs.Add([pscustomobject]$printer)
            }

            if ($null -ne $Existing) {
                foreach ($entry in $Existing.Entry) {
                    $foreign = @($entry.Tool | Where-Object -FilterScript {
                            -not $extensions.OwnedTool.Contains($_)
                        })

                    if ($script:ExtensionCompare.Equals($entry.Cse, $extensions.PreferenceNullCse)) {
                        foreach ($tool in $foreign) {
                            $pairs.Add([pscustomobject]@{ Cse = $entry.Cse; Tool = $tool })
                        }
                    } elseif (-not ($extensions.OwnedCse.Contains($entry.Cse) -or $foreign.Count -eq 0)) {
                        $carried.Add($entry)
                    }
                }
            }
        }

        $byCse = [SortedDictionary[string, object]]::new($script:ExtensionCompare)

        foreach ($item in $pairs) {
            $cse = $item.Cse.ToUpperInvariant()

            if (-not $byCse.ContainsKey($cse)) {
                $byCse[$cse] = [SortedSet[string]]::new($script:ExtensionCompare)
            }

            $null = $byCse[$cse].Add($item.Tool.ToUpperInvariant())
        }

        $texts = [SortedDictionary[string, string]]::new($script:ExtensionCompare)

        foreach ($cse in $byCse.Keys) {
            $texts[$cse] = '[' + $cse + (@($byCse[$cse]) -join '') + ']'
        }

        foreach ($entry in $carried) {
            if ($texts.ContainsKey($entry.Cse)) {
                $text = "Extension entry $($entry.Cse) is both derived and carried forward"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ExtensionNameAdr,
                    'gpt.guard-extension-twice', $null)
            }

            $texts[$entry.Cse] = $entry.Text
        }

        Get-ExtensionName -Value (@($texts.Values) -join '')
    }
}


function Get-ExtensionEditor {
    <#
        .SYNOPSIS
            Finds the manifest editor that owns a raw registry key.

        .DESCRIPTION
            The longest key prefix wins, so EFS recovery keys go to the EFS editor rather than to
            the wider certificate editor. A prefix matches the key itself or any key below it,
            ignoring case. A key no editor owns emits nothing: New-ExtensionName gives it the
            Administrative Templates tool (decision 495).

        .PARAMETER Key
            The Registry.pol key path.

        .PARAMETER Manifest
            The extension manifest.

        .EXAMPLE
            $editor = Get-ExtensionEditor -Key 'SOFTWARE\Policies\Microsoft\WindowsFirewall' -Manifest $m

            Returns the Firewall editor.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        # The Registry.pol key path.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Key,

        # The extension manifest.
        [Parameter(Mandatory)]
        [object]$Manifest
    )

    process {
        $best = $null
        $bestLength = -1

        foreach ($editor in $Manifest.Editor) {
            foreach ($prefix in $editor.keyPrefixes) {
                $owns = $Key.Equals($prefix, [StringComparison]::OrdinalIgnoreCase) -or
                $Key.StartsWith($prefix + '\', [StringComparison]::OrdinalIgnoreCase)

                if ($owns -and $prefix.Length -gt $bestLength) {
                    $best = $editor
                    $bestLength = $prefix.Length
                }
            }
        }

        if ($null -ne $best) {
            $best
        }
    }
}
