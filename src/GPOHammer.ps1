# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

<#
    .SYNOPSIS
        Runs GPOHammer and exits with the result's exit code: the tool's only exit-code boundary.

    .DESCRIPTION
        Calls Import-DeclarationSet for -Mode Import, Invoke-GpoHammer for -Mode Plan, Apply or
        Validate, Invoke-Watcher for -Mode Watch, Invoke-Mirror for -Mode Mirror, Get-Requirement for
        -Mode Requirements, Invoke-Seed for -Mode Seed, or Set-CentralStore for -Mode
        SetCentralStore, writes the
        result as a table or as JSON, and exits with the result's ExitCode
        (ADR-0006 rule 7: 0 no drift, imported, mirrored, applied, valid, seeded or every requirement
        met, 2 drift or only creatable requirements missing, 4 refused, invalid or a requirement that
        cannot be created missing, 5 partial apply). A refusal is
        also written as one error record carrying the refusal's message (ADR-0007 rule 3). Any
        other failure is a bug: it is written as an error and the script exits 1.

        The module is loaded by name from PSModulePath, never from this script's folder, so a copy
        of this script runs from anywhere (project decision 92). Run it with pwsh -File and its full
        path: pwsh -Command reduces the exit code to 0 or 1.

    .PARAMETER Mode
        Import: read the domain into a new policy/ folder. Plan: compare policy/ with the domain.
        Apply: make the domain match the committed policy/ folder, run as a Domain Admin (project
        decision 108). Validate: check policy/, or a draft with it, with no domain; exit 4 lists
        every error (PRD-0029); given a .yaml file, check it by its kind: a GPO blueprint alone,
        a definition as the draft of its policy/ folder (decisions 420, 424).
        Watch: one tick of the watcher for a workingMode: folder policy/
        (decisions 409 to 411), run by a scheduled task: apply when policy/ changed, failed last
        time, or is older than its reapplyInterval, and write policy/last-apply.json. A quiet tick,
        or one skipped while another apply holds the apply lock, writes nothing and exits 0; its
        one line goes to the information stream (-InformationAction Continue shows it).
        Mirror: copy the whole domain over the policy/ folder of a mirror (role: mirror in its
        settings file); a folder set up to manage the domain is refused. Writes last-mirror.json
        in the .gpohammer folder beside policy/ (PRD-0038).
        Requirements: list what policy/, and with -SeedFile a seed file, need the domain to hold (OUs,
        sites, groups, accounts) and whether each is there; writes nothing. Exit 0 all present, 2 only
        what can be created is missing, 4 something that cannot be created is missing, or refused.
        Seed: seed an empty policy/ folder once from -SeedFile, all or nothing; a folder already seeded
        for this domain exits 0 and is left as it is.
        SetCentralStore: make the domain's central store on the PDC emulator from this PC's templates when
        it has none, and add the -ExtraAdmx files it lacks; never replaces a file. Exit 0 or 4 refused.

    .PARAMETER ExtraAdmx
        With -Mode SetCentralStore: the folder of extra ADMX files to add, as Export-GpoBlueprint writes
        them. Left out, blueprints/extra-admx beside the policy/ folder when it exists; else none.

    .PARAMETER SeedFile
        With -Mode Requirements or Seed: the seed file, its GPO blueprint imports and link orders.
        -Mode Seed needs it.

    .PARAMETER Path
        The policy/ folder. A relative path is taken from the current location. With -Mode Validate,
        a file (a path ending .yaml) instead: a GPO blueprint, or a definition in a policy/ folder.

    .PARAMETER Output
        Table (the default): the result table. Json: the result JSON, one versioned document
        described by schema/result.schema.json in the module's folder (ADR-0012). Markdown, with
        -Mode Plan or Apply: the result Markdown, one comment for a pull request (PRD-0031).

    .PARAMETER Gpo
        With -Mode Import: import only this GPO, by its GUID, into the existing policy/ folder.

    .PARAMETER Name
        With -Mode Import: import only the GPO with this display name into the existing policy/.

    .PARAMETER Domain
        The domain's DNS name. Left out, the signed-in user's domain, or the settings file's.

    .PARAMETER OverridePdcEmulator
        An override of the PDC emulator (project decision 344): read from, and with -Mode Apply
        write to, this domain controller of the domain instead, by DNS host name or short name, as
        GPMC's Change Domain Controller does. The PDC emulator is not contacted.

    .PARAMETER Expanded
        With -Mode Import: write each preference item in full, every field at its default included.
        Left out, those fields are left out (project decision 210).

    .PARAMETER AllowUnboundGpo
        With -Mode Plan or Apply: go ahead when the domain holds GPOs no definition binds, which apply
        never touches. They are listed but do not count, so plan exits 0 when nothing else differs
        (project decisions 104, 370).

    .PARAMETER AllowDelete
        With -Mode Apply or Watch: delete each GPO and WMI filter whose definition file was deleted (an
        orphan, project decision 117). Without it, an apply that would delete one is refused.

    .PARAMETER BackupPath
        With -Mode Apply or Watch: back each GPO up into this existing folder with Backup-GPO before deleting
        it.

    .PARAMETER Draft
        With -Mode Validate and -DraftText: the draft's place in policy/, such as gpos/web.yaml. The
        draft stands in for that file, or joins the folder when there is none.

    .PARAMETER DraftText
        With -Mode Validate and -Draft: the draft's YAML text. With a file -Path, alone: the
        file's unsaved text, read in place of the file's own.

    .PARAMETER CentralStore
        With -Mode Validate: the central store copy Export-CentralStore wrote. Left out,
        PolicyDefinitions beside policy/ when it exists; else ADMX policies are left to plan.

    .EXAMPLE
        $script = 'C:\Program Files\PowerShell\Modules\GPOHammer\0.1.0\GPOHammer.ps1'
        pwsh -NoProfile -File $script -Mode Plan -Path 'C:\repos\gpo\policy'

        Prints the plan's table and exits 2 when there is drift.

    .EXAMPLE
        pwsh -NoProfile -File $script -Mode Validate -Path 'C:\repos\gpo\policy' -Output Json

        Writes every error as JSON with no domain, and exits 4 when there is any.

    .LINK
        docs/adr/0006-output-and-errors.md
#>
[CmdletBinding()]
param (
    # Import, Plan, Apply, Validate, Watch, Mirror, Requirements, Seed or SetCentralStore.
    [Parameter(Mandatory)]
    [ValidateSet('Import', 'Plan', 'Apply', 'Validate', 'Watch', 'Mirror', 'Requirements', 'Seed',
        'SetCentralStore')]
    [string]$Mode,

    # The policy/ folder.
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Path,

    # Table, Json or Markdown.
    [Parameter()]
    [ValidateSet('Table', 'Json', 'Markdown')]
    [string]$Output = 'Table',

    # One GPO to import, by its GUID.
    [Parameter()]
    [guid]$Gpo,

    # One GPO to import, by its display name.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Name,

    # The domain's DNS name.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Domain,

    # A DC to use in place of the PDC emulator.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OverridePdcEmulator,

    # Import every preference field in full.
    [Parameter()]
    [switch]$Expanded,

    # Apply around GPOs no definition binds.
    [Parameter()]
    [switch]$AllowUnboundGpo,

    # Delete orphans.
    [Parameter()]
    [switch]$AllowDelete,

    # Back each GPO up here before deleting it.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath,

    # The draft's place in policy/.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Draft,

    # The draft's YAML text.
    [Parameter()]
    [AllowEmptyString()]
    [string]$DraftText,

    # The central store copy.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$CentralStore,

    # The seed file.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$SeedFile,

    # The extra ADMX folder.
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$ExtraAdmx
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$one = @('Gpo', 'Name' | Where-Object -FilterScript { $PSBoundParameters.ContainsKey($_) })
$validateOnly = @('Draft', 'DraftText', 'CentralStore' | Where-Object -FilterScript {
        $PSBoundParameters.ContainsKey($_)
    })
$domainOnly = @('Domain', 'OverridePdcEmulator' | Where-Object -FilterScript {
        $PSBoundParameters.ContainsKey($_)
    })
$usage = $null

if ($validateOnly.Count -gt 0 -and $Mode -ne 'Validate') {
    $usage = [System.ArgumentException]::new("-$($validateOnly[0]) is for -Mode Validate only")
} elseif ($PSBoundParameters.ContainsKey('SeedFile') -and $Mode -notin 'Requirements', 'Seed') {
    $usage = [System.ArgumentException]::new('-SeedFile is for -Mode Requirements and Seed only')
} elseif ($PSBoundParameters.ContainsKey('ExtraAdmx') -and $Mode -ne 'SetCentralStore') {
    $usage = [System.ArgumentException]::new('-ExtraAdmx is for -Mode SetCentralStore only')
} elseif ($Mode -eq 'Seed' -and -not $PSBoundParameters.ContainsKey('SeedFile')) {
    $usage = [System.ArgumentException]::new('-Mode Seed needs -SeedFile, the seed file to seed from')
} elseif ($domainOnly.Count -gt 0 -and $Mode -eq 'Validate') {
    $usage = [System.ArgumentException]::new("-$($domainOnly[0]) reads a domain; -Mode Validate reads none")
} elseif ($PSBoundParameters.ContainsKey('Draft') -ne $PSBoundParameters.ContainsKey('DraftText') -and
    -not ($Path -match '\.yaml$' -and -not $PSBoundParameters.ContainsKey('Draft'))) {
    $usage = [System.ArgumentException]::new('-Draft and -DraftText go together: the place and the text')
} elseif ($one.Count -gt 0 -and $Mode -ne 'Import') {
    $usage = [System.ArgumentException]::new('-Gpo and -Name import one GPO; use them with -Mode Import')
} elseif ($PSBoundParameters.ContainsKey('Expanded') -and $Mode -ne 'Import') {
    $usage = [System.ArgumentException]::new('-Expanded is for -Mode Import only')
} elseif ($Mode -in 'Import', 'Validate', 'Mirror', 'Requirements', 'Seed', 'SetCentralStore' -and
    $PSBoundParameters.ContainsKey('AllowUnboundGpo')) {
    $usage = [System.ArgumentException]::new('-AllowUnboundGpo is for -Mode Plan and Apply only')
} elseif ($Mode -in 'Import', 'Validate', 'Mirror', 'Requirements', 'Seed', 'SetCentralStore' -and
    $Output -eq 'Markdown') {
    $usage = [System.ArgumentException]::new('-Output Markdown is for -Mode Plan and Apply only')
} elseif ($Mode -notin 'Apply', 'Watch') {
    $applyOnly = @('AllowDelete', 'BackupPath' | Where-Object -FilterScript {
            $PSBoundParameters.ContainsKey($_)
        })

    if ($applyOnly.Count -gt 0) {
        $usage = [System.ArgumentException]::new("-$($applyOnly[0]) is for -Mode Apply and Watch only")
    }
}

# A usage error, like a parameter that does not bind: one error record and exit 1, before anything is
# called. Continue for the record, as for a refusal's below.
if ($null -ne $usage) {
    $record = [System.Management.Automation.ErrorRecord]::new(
        $usage, 'GpoHammer.Usage', [System.Management.Automation.ErrorCategory]::InvalidArgument, $Mode)
    $ErrorActionPreference = 'Continue'
    $PSCmdlet.WriteError($record)
    exit 1
}

# The newest installed copy by its path, not the first PSModulePath folder holding one: an older copy in a
# profile's Modules folder comes first on the path (decision 499 item 5). With none listed, by name, so the
# error is PowerShell's own.
$newestModule = @(Get-Module -ListAvailable -Name 'GPOHammer') |
    Sort-Object -Property { [version]$_.Version } | Select-Object -Last 1
Import-Module -Name $(if ($null -eq $newestModule) { 'GPOHammer' } else { $newestModule.Path })
$commandArgs = @{ Path = $Path }

foreach ($bound in @($one) + @('Domain', 'OverridePdcEmulator')) {
    if ($PSBoundParameters.ContainsKey($bound)) {
        $commandArgs[$bound] = $PSBoundParameters[$bound]
    }
}

$result = if ($Mode -eq 'Import') {
    if ($Expanded.IsPresent) {
        $commandArgs['Expanded'] = $true
    }

    Import-DeclarationSet @commandArgs
} elseif ($Mode -eq 'Mirror') {
    Invoke-Mirror @commandArgs
} elseif ($Mode -eq 'SetCentralStore') {
    # Decision 591 item 3: with no -ExtraAdmx, the folder Export-GpoBlueprint fills beside policy/, if any.
    $extraFolder = if ($PSBoundParameters.ContainsKey('ExtraAdmx')) {
        $ExtraAdmx
    } else {
        $policyFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $beside = [System.IO.Path]::Combine(
            [System.IO.Path]::GetDirectoryName($policyFolder.TrimEnd('\', '/')), 'blueprints', 'extra-admx')

        if (Test-Path -LiteralPath $beside -PathType Container) { $beside } else { '' }
    }

    if ($extraFolder.Length -gt 0) {
        $commandArgs['ExtraAdmx'] = $extraFolder
    }

    Set-CentralStore @commandArgs
} elseif ($Mode -in 'Requirements', 'Seed') {
    if ($PSBoundParameters.ContainsKey('SeedFile')) {
        $commandArgs['SeedFile'] = $SeedFile
    }

    if ($Mode -eq 'Seed') {
        Invoke-Seed @commandArgs
    } else {
        Get-Requirement @commandArgs
    }
} elseif ($Mode -eq 'Validate') {
    foreach ($bound in $validateOnly) {
        $commandArgs[$bound] = $PSBoundParameters[$bound]
    }

    Invoke-GpoHammer -Mode 'Validate' @commandArgs
} else {
    foreach ($allow in 'AllowUnboundGpo', 'AllowDelete') {
        if ($PSBoundParameters.ContainsKey($allow) -and $PSBoundParameters[$allow].IsPresent) {
            $commandArgs[$allow] = $true
        }
    }

    if ($PSBoundParameters.ContainsKey('BackupPath')) {
        $commandArgs['BackupPath'] = $BackupPath
    }

    if ($Mode -eq 'Watch') {
        Invoke-Watcher @commandArgs
    } else {
        Invoke-GpoHammer -Mode $Mode @commandArgs
    }
}

# A quiet watcher tick, or one skipped while another apply holds the lock, emits nothing (decision 411
# item 14).
if ($null -eq $result) {
    exit 0
}

# Only exports: a copy of this script loads whichever GPOHammer is newest (project decision 96).
$kind = switch ($Mode) {
    'Import' { 'ImportResult' }
    'Mirror' { 'MirrorResult' }
    'Requirements' { 'RequirementResult' }
    'Seed' { 'SeedResult' }
    'SetCentralStore' { 'CentralStoreResult' }
    'Validate' { 'ValidationResult' }
    default { 'RunResult' }
}
$renderArgs = @{ $kind = $result }

if ($Output -eq 'Json') {
    # The result JSON, a versioned contract (ADR-0012, project decision 161).
    ConvertTo-ResultJson @renderArgs
} elseif ($Output -eq 'Markdown') {
    # The result Markdown, a comment for a pull request (PRD-0031, project decision 398).
    ConvertTo-ResultMarkdown @renderArgs
} else {
    ConvertTo-ResultTable @renderArgs
}

if ($null -ne $result.Refusal) {
    $errorId = "GpoHammer.Refusal.$($result.Refusal.Category)"
    $record = [System.Management.Automation.ErrorRecord]::new(
        $result.Refusal.Exception, $errorId, [System.Management.Automation.ErrorCategory]::InvalidOperation, $Path)

    # Written as this script's error, so it reads 'GPOHammer.ps1: <message>'. Continue for this one
    # record: under Stop, writing it would end the script before its exit code (measured, pwsh 7.6.7).
    $ErrorActionPreference = 'Continue'
    $PSCmdlet.WriteError($record)
}

exit $result.ExitCode
