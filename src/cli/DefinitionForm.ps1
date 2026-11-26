# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The definition form command - project decision 210. It rewrites policy/'s GPO definitions with
# every preference default written out, or every one left out. Plan reads every form the same, so a
# rewrite is never drift. It is not a run: it reads no domain and is not a mode of GPOHammer.ps1.

$script:DefinitionFormAdr = 'docs/adr/0004-gpo-identity.md'

# Each form's converter.
$script:DefinitionFormConverter = @{
    Expanded = 'ConvertTo-ExpandedDefinition'
    Compact  = 'ConvertTo-CompactDefinition'
}


function Set-DefinitionForm {
    <#
        .SYNOPSIS
            Rewrites policy/'s GPO definitions in the expanded or the compact form.

        .DESCRIPTION
            Reads policy/ with Get-DeclarationSet and converts each GPO definition, or each one
            -Name names, with ConvertTo-ExpandedDefinition or ConvertTo-CompactDefinition. Only a definition
            whose YAML changes is written, through
            Set-DeclarationSet -Existing: staged, read back, and only then copied in, so a refusal
            leaves policy/ as it was. The bindings file is written again as it was read.

            Emits one GpoHammer.ImportFile (Path, Kind gpo, Action Edited) per definition written,
            by name ordinally; nothing when every definition is already in the form.

            A rewrite drops the file's comments. It changes no policy: plan reads every form the
            same, so it is never drift.

            Refused with a GpoHammerException, Category Precondition, before anything is written:
            a name no GPO definition has. What Get-DeclarationSet and Set-DeclarationSet refuse
            passes through.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location.

        .PARAMETER Form
            Expanded: every preference default written out. Compact: every one left out.

        .PARAMETER Name
            The GPO definitions to rewrite, by definition name. Left out, every one.

        .EXAMPLE
            $written = Set-DefinitionForm -Path 'C:\repos\gpo\policy' -Form Compact

            Leaves every preference default out of every GPO definition; $written lists the files
            changed.

        .EXAMPLE
            $written = Set-DefinitionForm -Path './policy' -Form Expanded -Name 'probe-random'

            Writes out every preference default of one definition.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.ImportFile')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Expanded or Compact.
        [Parameter(Mandatory)]
        [ValidateSet('Expanded', 'Compact')]
        [string]$Form,

        # The definitions to rewrite.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $existing = Get-DeclarationSet -Path $full
        $ordinal = [System.StringComparer]::Ordinal
        $chosen = [string[]]@($existing.Gpo.Keys)

        if ($PSBoundParameters.ContainsKey('Name')) {
            $unknown = @($Name | Where-Object -FilterScript { -not $existing.Gpo.ContainsKey($_) })

            if ($unknown.Count -gt 0) {
                $text = "policy/ holds no GPO definition named '$($unknown -join "', '")'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:DefinitionFormAdr)
            }

            $chosen = [string[]]@($Name | Select-Object -Unique)
        }

        [array]::Sort($chosen, $ordinal)
        $converter = $script:DefinitionFormConverter[$Form]
        $changed = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)

        foreach ($one in $chosen) {
            $held = $existing.Gpo[$one].Content
            $converted = & $converter -Content $held

            if ((ConvertTo-Yaml -Data $converted) -cne (ConvertTo-Yaml -Data $held)) {
                $changed[$one] = $converted
            }
        }

        $action = "Write $($changed.Count) GPO definition(s) in the $Form form"

        if ($changed.Count -gt 0 -and $PSCmdlet.ShouldProcess($full, $action)) {
            $content = [pscustomobject]@{
                PSTypeName       = 'GpoHammer.DeclarationSetContent'
                Gpo              = $changed
                WmiFilter        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                LinkOrder        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                GpoBinding       = $existing.Bindings.Gpo
                WmiFilterBinding = $existing.Bindings.WmiFilter
                CertificateFile  = [ordered]@{}
                ScriptFile       = [ordered]@{}
            }
            # Confirmed by this command's own ShouldProcess.
            $set = Set-DeclarationSet -Path $full -Content $content -Existing -Confirm:$false

            foreach ($one in $changed.Keys) {
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.ImportFile'
                    Path       = $set.Gpo[$one].Path
                    Kind       = 'gpo'
                    Action     = 'Edited'
                }
            }
        }
    }
}
