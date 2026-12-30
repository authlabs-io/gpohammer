# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The central store command - decision 591 item 3. Set-CentralStore makes the domain's central store, or
# adds to it the Extra ADMX files it lacks, before a seed. It resolves the domain and the domain controller
# and turns a refusal into its result; the SYSVOL work is src/adapters/CentralStore.ps1's. Names here start
# CentralStoreRun.

$script:CentralStoreRunAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:CentralStoreRunExitCode = @{ Unchanged = 0; Created = 0; Extended = 0; Refused = 4 }

# -WhatIf belongs to the adapter (ADR-0001 rule 8): Set-CentralStore declares it, and it reaches
# CentralStoreSetWrite, which asks ShouldProcess for each file, so the command still gives the planned
# outcome. PSShouldProcess cannot see a call through a scriptblock, so it is suppressed on the function.


function Set-CentralStore {
    <#
        .SYNOPSIS
            Makes the domain's central store, or adds to it the extra ADMX files it lacks.

        .DESCRIPTION
            Finds the PDC emulator (Get-PdcEmulator), or the domain controller named in its place,
            and works on its central store, \\<dc>\SYSVOL\<domain>\Policies\PolicyDefinitions. With
            no store there, makes it from this machine's C:\Windows\PolicyDefinitions: every .admx
            file and every en-US .adml file. Then adds each file of the -ExtraAdmx folder (.admx files
            at its top, .adml files in en-US) that the store lacks, making the en-US folder when
            missing. Files are matched by name, ignoring case. A file the store holds is never
            replaced, even when the bytes differ, and is not listed. The .admx files are written
            before the .adml files.

            Emits one GpoHammer.CentralStoreResult: Outcome, Created (there was no store), Extended
            (files were added), Unchanged (nothing to add; a second run gives this) or Refused;
            ExitCode, 0, or 4 when refused; Path, the store; Server, the domain controller; File, one
            GpoHammer.ImportFile per file written (Path, in the store; Kind, admx or adml; Action,
            Written), .admx files first, each group by file name; Refusal, null or the refusal record.
            Under -WhatIf nothing is written: the Outcome is the one planned, and File is empty.

            Refused, Category Precondition, before anything is written: a -Path that is not a folder;
            no domain named and this computer in no domain; an -ExtraAdmx folder that does not exist;
            a template in it with no en-US language file beside it; no store and no PolicyDefinitions
            folder on this machine; a template (.admx file) that is not readable; a template to add
            whose target namespace another file in the store, or another file to add, defines (the
            store would no longer load), every clash named. What Get-PdcEmulator refuses is refused
            too. A refusal is the Refused result, with Path and Server when they are known and File
            empty, and writes no error record. Any other exception is a bug and passes through.

        .PARAMETER ExtraAdmx
            The extra ADMX folder: .admx files at its top and en-US .adml files below, as
            Export-GpoBlueprint writes them into extra-admx beside the blueprints. Left out, only a
            missing store is made, from this machine's files.

        .PARAMETER Path
            The policy folder, whose settings file (gpohammer.yaml) names the domain and the domain
            controller to use. Left out, no settings file is read.

        .PARAMETER Domain
            The domain's DNS name. Left out, the settings file's domain, else the signed-in user's
            domain, else the domain this computer is in; a computer in no domain is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: write the central store on this domain controller of the
            domain instead, by DNS host name or short name. Left out, the one the settings file names,
            else the PDC emulator.

        .EXAMPLE
            $result = Set-CentralStore -ExtraAdmx 'C:\repos\gpo\blueprints\extra-admx' -Domain 'lab.example'

            Makes lab.example's central store from this machine's templates when it has none, then
            adds the blueprints' extra ADMX files it lacks. $result.File lists each file written.

        .EXAMPLE
            $result = Set-CentralStore -Path 'C:\repos\gpo\policy'

            Makes the central store, when missing, for the domain the policy folder's settings file
            names, on the domain controller it names.
    #>
    # PSShouldProcess is suppressed below: see the note above the function.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSShouldProcess', '',
        Justification = 'The adapter scriptblock it calls asks ShouldProcess for each file'
    )]
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.CentralStoreResult')]
    param (
        # The extra ADMX folder.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$ExtraAdmx,

        # The policy folder, for its settings file.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        $outcome = 'Unchanged'
        $storePath = ''
        $server = ''
        $files = [object[]]@()
        $refusal = $null

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the result.
        # Every other exception passes through untouched.
        try {
            $settingsPath = ''

            if ($PSBoundParameters.ContainsKey('Path')) {
                $policyFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

                if (-not (Test-Path -LiteralPath $policyFolder -PathType Container)) {
                    $text = "Policy folder '$policyFolder' does not exist"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreRunAdr)
                }

                $settingsPath = [System.IO.Path]::Combine($policyFolder, $script:SettingsFileLeaf)
            }

            # The domain setting: a settings file that names a domain, names this run's.
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileRunDomain -Path $settingsPath -Domain $givenDomain
            $dcName = & $script:SettingsFileController -Path $settingsPath -Override $OverridePdcEmulator
            $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
            $server = $pdc.Name
            $storePath = & $script:CentralStoreCopySysvol -Server $pdc.Name -DnsRoot $pdc.Domain
            $extraFolder = ''

            if ($PSBoundParameters.ContainsKey('ExtraAdmx')) {
                $extraFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExtraAdmx)
            }

            $written = & $script:CentralStoreSetWrite -StorePath $storePath -ExtraFolder $extraFolder
            $outcome = $written.Outcome
            $files = $written.File
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
            $outcome = 'Refused'
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.CentralStoreResult'
            Outcome    = $outcome
            ExitCode   = $script:CentralStoreRunExitCode[$outcome]
            Path       = $storePath
            Server     = $server
            File       = $files
            Refusal    = $refusal
        }
    }
}
