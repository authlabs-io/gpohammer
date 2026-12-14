# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The seed - PRD-0043, project decisions 582, 583 and 584 items 1, 2 and 6.
#
# A seed writes the first policy of a domain a pipeline builds, once, into a policy folder that holds no GPO
# definition: every GPO blueprint import request and every link order of a seed file, all or nothing. It
# works in a staging folder holding a copy of policy/: each request is imported there (Import-GpoBlueprint),
# every refusal and every placeholder filled from a blueprint's header collected, then the link orders and
# the seed record written there and the whole copy read back (Get-DeclarationSet). Only when nothing failed
# are the new files copied into policy/, none replacing a file there. The staging folder is removed in every
# case. A folder seeded for this domain is a no-op; one seeded for another domain, or holding definitions
# and no seed record, is refused: GPOHammer never clears a folder.

$script:SeedRunAdr = 'docs/adr/0003-declaration-model.md'
$script:SeedRunRecordLeaf = 'blueprint-seed.yaml'

# One failure a refused seed lists: Entry, where in the seed file ('gpos[1]', 'linkOrders[2]', or '' for
# the run as a whole), and Reason.
$script:SeedRunFailure = {
    [CmdletBinding()]
    param ([string]$Entry, [string]$Reason)

    [pscustomobject]@{ PSTypeName = 'GpoHammer.SeedFailure'; Entry = $Entry; Reason = $Reason }
}

# What a file under policy/ is, by where it sits.
$script:SeedRunFileKind = {
    [CmdletBinding()]
    param ([string]$Relative)

    $level = @($Relative -split '[\\/]')
    $kind = 'file'

    if ($level.Count -gt 1) {
        $byFolder = @{
            'gpos'         = 'gpo'
            'wmi-filters'  = 'wmi-filter'
            'links'        = 'link-order'
            'certificates' = 'certificate'
            'scripts'      = 'script'
        }

        if ($byFolder.ContainsKey($level[0])) {
            $kind = $byFolder[$level[0]]
        }
    } elseif ($Relative -ceq 'bindings.yaml') {
        $kind = 'bindings'
    } elseif ($Relative -ceq $script:SeedRunRecordLeaf) {
        $kind = 'seed-record'
    }

    $kind
}

# A linkOrders entry as the link order file it becomes, keys in the declaration's order.
$script:SeedRunLinkContent = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry)

    $links = [System.Collections.Generic.List[object]]::new()

    foreach ($link in @($Entry['links'])) {
        $links.Add([ordered]@{
                gpo        = [string]$link['gpo']
                enabled    = [bool]$link['enabled']
                noOverride = [bool]$link['noOverride']
            })
    }

    [ordered]@{
        kind             = 'link-order'
        scope            = [string]$Entry['scope']
        blockInheritance = [bool]$Entry['blockInheritance']
        links            = $links
    }
}

# Each file of the staged policy/ that policy/ lacks, relative to the folder. A staged file that policy/
# holds with other bytes is refused: a seed writes only new files.
$script:SeedRunNewFile = {
    [CmdletBinding()]
    param ([string]$Stage, [string]$Target)

    foreach ($file in @(Get-ChildItem -LiteralPath $Stage -Recurse -File -Force)) {
        $relative = [System.IO.Path]::GetRelativePath($Stage, $file.FullName)
        $there = Join-Path -Path $Target -ChildPath $relative

        if (-not (Test-Path -LiteralPath $there -PathType Leaf)) {
            $relative
        } else {
            $staged = [System.IO.File]::ReadAllBytes($file.FullName)
            $held = [System.IO.File]::ReadAllBytes($there)

            if (-not [System.Linq.Enumerable]::SequenceEqual($staged, $held)) {
                $text = "'$there' would be replaced; a seed writes only new files and never changes one in policy/"
                throw [GpoHammerException]::new($text, 'Precondition', $script:SeedRunAdr)
            }
        }
    }
}


function Invoke-Seed {
    <#
        .SYNOPSIS
            Seeds an empty policy folder from a seed file, once, all or nothing.

        .DESCRIPTION
            Emits one GpoHammer.SeedResult: Outcome, Seeded, AlreadySeeded or Refused, and ExitCode,
            0, 0 or 4; Path, the policy/ folder, and SeedFile, the seed file, as full paths; Gpo, each
            blueprint seeded and the definition name it became (Blueprint, Definition), as the seed
            record holds them; Files, one GpoHammer.ImportFile (Path, Kind, Action Written) per file
            written into policy/; Failures, one GpoHammer.SeedFailure (Entry, Reason) per failure;
            Refusal, null or the refusal record, its message listing every failure.

            Finds the PDC emulator (Get-PdcEmulator) and reads the folder's seed record
            (Test-SeedRecord). A seed record of this domain: AlreadySeeded, the record's GPOs listed,
            nothing written and no seed file or blueprint read. Refused, Precondition: a path that is
            not a folder; a seed record of another domain's SID (the folder outlived its domain); no
            seed record and a GPO definition in gpos/ (Import-GpoBlueprint adds one blueprint to such
            a folder). GPOHammer never clears a folder.

            Then reads the seed file (Get-SeedFile) and copies policy/ into a staging folder
            (New-StagingFolder). Imports each gpos entry into the copy (Import-GpoBlueprint), its
            blueprint taken from the folder holding policy/, with its name, placeholders,
            noPermission and noWmiFilter. Each refused import, and each placeholder whose value came
            from the blueprint's header rather than the seed file, is a failure. Then each link of
            each linkOrders entry must name a GPO this seed makes; any other is a failure. Any
            failure refuses the seed, Precondition, every one listed, and writes nothing.

            Then writes each link order into the copy's links/ (Set-Declaration), named as import
            names one (New-LinkOrderFileName), and the seed record (Set-SeedRecord: the domain's
            SID, the module version, each blueprint and its definition name), reads the whole copy
            (Get-DeclarationSet), and copies every file it holds that policy/ lacks into policy/:
            Seeded. A file the copy holds with other bytes than policy/'s is refused, Precondition,
            before anything is copied.

            The staging folder is removed in every case (Remove-StagingFolder). A GpoHammerException
            from any step is a Refused result, its message naming policy/ rather than the staging
            folder, and writes no error record. Any other exception is a bug and passes through.

        .PARAMETER Path
            The policy/ folder to seed. A relative path is taken from the current location.

        .PARAMETER SeedFile
            The seed file: kind seed, gpos and linkOrders.

        .PARAMETER Domain
            The domain's DNS name, whose PDC emulator is read. The folder's settings file names it
            when it names a domain, and another is refused. Left out, the signed-in user's domain
            (USERDNSDOMAIN); a seed with neither is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from this domain controller of the domain
            instead, by DNS host name or short name.

        .EXAMPLE
            $result = Invoke-Seed -Path '.\policy' -SeedFile '.\seed.yaml'

            Writes every GPO definition and link order the seed file names, and the seed record, or
            lists every failure and writes nothing. A second run returns AlreadySeeded.
    #>

    # No SupportsShouldProcess: -WhatIf belongs to the adapters (ADR-0001 rule 8), and the writers it
    # calls declare it.
    [CmdletBinding()]
    [OutputType('GpoHammer.SeedResult')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The seed file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SeedFile,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain = $env:UserDnsDomain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $seedPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SeedFile)
        $outcome = 'Seeded'
        $held = [object[]]@()
        $files = [System.Collections.Generic.List[object]]::new()
        $failures = [System.Collections.Generic.List[object]]::new()
        $refusal = $null
        $stage = $null
        $staged = $null

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the result.
        # Every other exception passes through untouched; the finally removes the staging folder.
        try {
            if (-not (Test-Path -LiteralPath $full -PathType Container)) {
                $text = "'$full' is not a folder; a seed writes into an existing policy folder"
                throw [GpoHammerException]::new($text, 'Precondition', $script:SeedRunAdr)
            }

            $settingsPath = [System.IO.Path]::Combine($full, $script:SettingsFileLeaf)
            # The domain setting (decision 521): a folder's settings file that names a domain, names this run's.
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileDomain -Path $settingsPath -Domain $givenDomain

            if ([string]::IsNullOrEmpty($domainName)) {
                $domainName = $Domain
            }

            if ([string]::IsNullOrEmpty($domainName)) {
                $text = 'No domain is named and the signed-in user has none; pass -Domain with the domain''s DNS' +
                ' name'
                throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md')
            }

            $dcName = & $script:SettingsFileController -Path $settingsPath -Override $OverridePdcEmulator
            $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
            $seeded = Test-SeedRecord -Path $full -Server $pdc.Name

            if ($seeded.State -ceq 'ThisDomain') {
                # Decision 582 item 3: a later run reads no blueprint and writes nothing.
                $outcome = 'AlreadySeeded'
                $held = [object[]]@($seeded.Record.Gpo)
            } else {
                if ($seeded.State -ceq 'OtherDomain') {
                    $text = "'$full' was seeded for the domain $($seeded.Record.DomainSid), not $($pdc.Domain)" +
                    " ($($seeded.DomainSid)): the folder outlived its domain. GPOHammer never clears a folder;" +
                    ' empty it, then seed again'
                    throw [GpoHammerException]::new($text, 'Precondition', $script:SeedRunAdr)
                }

                $gposFolder = Join-Path -Path $full -ChildPath 'gpos'
                $definitions = @(if (Test-Path -LiteralPath $gposFolder -PathType Container) {
                        Get-ChildItem -LiteralPath $gposFolder -Filter '*.yaml' -File -Force
                    })

                if ($definitions.Count -gt 0) {
                    $text = "'$full' holds $($definitions.Count) GPO definition(s) and no seed record; a seed" +
                    ' writes only into a folder without GPO definitions. To add one GPO blueprint to this' +
                    ' folder, use Import-GpoBlueprint'
                    throw [GpoHammerException]::new($text, 'Precondition', $script:SeedRunAdr)
                }

                $seedGiven = Get-SeedFile -Path $seedPath
                $fillArgs = @{ Seed = $seedGiven; NetBiosName = $pdc.NetBiosName; DnsName = $pdc.Domain }
                $fillArgs.DistinguishedName = $pdc.DistinguishedName
                $seedRead = & $script:SeedFileFill @fillArgs
                $stage = New-StagingFolder -Confirm:$false
                $staged = Join-Path -Path $stage.FullName -ChildPath 'policy'
                & $script:DeclarationSetCopy -From $full -To $staged -Recurse $true

                # Decision 583 item 2: each request's blueprint is relative to the folder holding policy/.
                $repoFolder = Split-Path -Path $full -Parent
                $made = [System.Collections.Generic.List[object]]::new()
                $number = 0

                foreach ($request in $seedRead.Gpo) {
                    $number++
                    $entry = "gpos[$number]"
                    $blueprintName = [string]$request['blueprint']
                    $blueprintPath = [System.IO.Path]::Combine($repoFolder, $blueprintName)
                    $importArgs = @{
                        Path         = $staged
                        GpoBlueprint = [System.IO.Path]::GetFullPath($blueprintPath)
                        Domain       = $domainName
                        Placeholder  = @{}
                    }

                    if ($PSBoundParameters.ContainsKey('OverridePdcEmulator')) {
                        $importArgs.OverridePdcEmulator = $OverridePdcEmulator
                    }

                    if ($request.Contains('name')) {
                        $importArgs.Name = [string]$request['name']
                    }

                    if ($request.Contains('placeholders')) {
                        foreach ($pair in $request['placeholders'].GetEnumerator()) {
                            $importArgs.Placeholder[[string]$pair.Key] = $pair.Value
                        }
                    }

                    if ($request.Contains('noPermission') -and $request['noPermission'] -eq $true) {
                        $importArgs.NoPermission = $true
                    }

                    if ($request.Contains('noWmiFilter') -and $request['noWmiFilter'] -eq $true) {
                        $importArgs.NoWmiFilter = $true
                    }

                    $imported = Import-GpoBlueprint @importArgs

                    if ($null -ne $imported.Refusal) {
                        $said = $imported.Refusal.Message.Replace($staged, $full)
                        $reason = "'$blueprintName' does not import: $said"
                        $failures.Add((& $script:SeedRunFailure -Entry $entry -Reason $reason))
                        continue
                    }

                    # Decision 583 item 5: no fallback to the header, which holds the source domain's names.
                    foreach ($placeholder in @($imported.Placeholders)) {
                        if ($placeholder.Source -ceq 'Header') {
                            $reason = "'$blueprintName' uses placeholder '$($placeholder.Name)', which the" +
                            " seed file gives no value; the blueprint's header holds '$($placeholder.Value)'," +
                            ' which a seed never uses'
                            $failures.Add((& $script:SeedRunFailure -Entry $entry -Reason $reason))
                        }
                    }

                    foreach ($file in @($imported.Files)) {
                        if ($file.Kind -ceq 'gpo') {
                            $made.Add([pscustomobject]@{
                                    Blueprint  = $blueprintName
                                    Definition = [System.IO.Path]::GetFileNameWithoutExtension([string]$file.Path)
                                })
                        }
                    }
                }

                # Decision 583 item 3: a link names only a GPO this seed makes. Checked once every import has
                # passed, as a refused import's definition name is not known.
                if ($failures.Count -eq 0) {
                    $ours = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

                    foreach ($one in $made) {
                        $null = $ours.Add($one.Definition)
                    }

                    $number = 0

                    foreach ($linkOrder in $seedRead.LinkOrder) {
                        $number++

                        foreach ($link in @($linkOrder['links'])) {
                            $named = if ($link.Contains('gpo')) { [string]$link['gpo'] } else { '' }

                            if (-not $ours.Contains($named)) {
                                $shown = $named

                                if ($named.Length -eq 0) {
                                    $shown = "$($link['gpoId']) of $($link['domain'])"
                                }

                                $reason = "'$($linkOrder['scope'])' links '$shown', which is not a GPO this seed" +
                                ' makes; a seed links only the GPOs its gpos entries make'
                                $failure = & $script:SeedRunFailure -Entry "linkOrders[$number]" -Reason $reason
                                $failures.Add($failure)
                            }
                        }
                    }
                }

                if ($failures.Count -gt 0) {
                    $noun = if ($failures.Count -eq 1) { 'failure' } else { 'failures' }
                    $text = "Seed file '$seedPath' does not seed '$full' ($($failures.Count) $noun);" +
                    ' nothing is written:'

                    foreach ($one in $failures) {
                        $text += "`n  $($one.Entry): $($one.Reason)"
                    }

                    throw [GpoHammerException]::new($text, 'Precondition', $script:SeedRunAdr)
                }

                $linksFolder = Join-Path -Path $staged -ChildPath 'links'

                foreach ($linkOrder in $seedRead.LinkOrder) {
                    $fileName = New-LinkOrderFileName -DistinguishedName ([string]$linkOrder['scope'])
                    $linkPath = Join-Path -Path $linksFolder -ChildPath "$fileName.yaml"
                    $linkContent = & $script:SeedRunLinkContent -Entry $linkOrder
                    $null = Set-Declaration -Path $linkPath -Content $linkContent -Confirm:$false
                }

                $running = $ExecutionContext.SessionState.Module
                $version = if ($null -ne $running) { $running.Version.ToString() } else { '0.0.0' }
                $recordArgs = @{
                    Path      = Join-Path -Path $staged -ChildPath $script:SeedRunRecordLeaf
                    DomainSid = $seeded.DomainSid
                    Version   = $version
                    Gpo       = $made.ToArray()
                }
                $record = Set-SeedRecord @recordArgs -Confirm:$false

                # Read whole, so what the declaration reader refuses (a GPO linked twice in one link order,
                # two link orders on one scope) refuses the seed with nothing written.
                $null = Get-DeclarationSet -Path $staged
                $newFiles = @(& $script:SeedRunNewFile -Stage $staged -Target $full)

                foreach ($relative in $newFiles) {
                    $target = Join-Path -Path $full -ChildPath $relative
                    $copyArgs = @{
                        From    = Join-Path -Path $staged -ChildPath $relative
                        To      = $target
                        Recurse = $false
                    }
                    & $script:DeclarationSetCopy @copyArgs
                    $kind = & $script:SeedRunFileKind -Relative $relative
                    $files.Add([pscustomobject]@{
                            PSTypeName = 'GpoHammer.ImportFile'
                            Path       = $target
                            Kind       = $kind
                            Action     = 'Written'
                        })
                }

                $held = [object[]]@($record.Gpo)
            }
        } catch [GpoHammerException] {
            $refused = $_.Exception

            # A refusal names policy/, not its staged copy, as those are the files the user has.
            if ($null -ne $staged -and $refused.Message.Contains($staged)) {
                $message = $refused.Message.Replace($staged, $full)
                $refused = [GpoHammerException]::new($message, $refused.Category, $refused.Adr, $refused)
            }

            $refusal = New-RefusalRecord -Exception $refused
            $outcome = 'Refused'
            $held = [object[]]@()

            if ($failures.Count -eq 0) {
                $failures.Add((& $script:SeedRunFailure -Entry '' -Reason $refused.Message))
            }
        } finally {
            if ($null -ne $stage) {
                Remove-StagingFolder -Path $stage.FullName -Confirm:$false
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SeedResult'
            Outcome    = $outcome
            ExitCode   = $script:GpoHammerExitCode[$outcome]
            Path       = $full
            SeedFile   = $seedPath
            Gpo        = $held
            Files      = $files.ToArray()
            Failures   = $failures.ToArray()
            Refusal    = $refusal
        }
    }
}
