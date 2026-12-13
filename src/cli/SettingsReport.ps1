# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The settings report command - PRD-0027; decision 359. It reads one GPO definition and emits its rows
# from the catalog the module ships, and the repo's ADMX catalog where one was built (decision 366);
# ConvertTo-SettingsReportMarkdown renders them. It is not a run: it reads no domain and is not a mode
# of GPOHammer.ps1.

# A definition file's place and hash, carried on each row (decision 378): Path relative to the folder
# holding policy/, with forward slashes, and the SHA-256 of Byte in lower-case hex.
$script:SettingsReportSource = {
    [CmdletBinding()]
    param ([string]$PolicyPath, [string]$File, [byte[]]$Byte)

    $repo = Split-Path -Path $PolicyPath -Parent
    $hash = [System.Security.Cryptography.SHA256]::HashData($Byte)
    [pscustomobject]@{
        PSTypeName = 'GpoHammer.SettingsReportSource'
        Path       = [System.IO.Path]::GetRelativePath($repo, $File).Replace('\', '/')
        Sha256     = [System.Convert]::ToHexString($hash).ToLowerInvariant()
    }
}

# One GPO definition's rows, as Get-SettingsReport describes: the repo's ADMX catalog labels, its
# certificate files' details, and Source on each row. Validate calls it for a draft (decision 378).
$script:SettingsReportRead = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [string]$Definition, [string]$PolicyPath, [object]$Source)

    $catalog = Get-Content -LiteralPath $script:SettingsCatalogFile -Raw | ConvertFrom-Json -AsHashtable
    $rowArgs = @{ Content = $Content; Definition = $Definition; Catalog = $catalog; Source = $Source }

    # The repo's ADMX catalog, where one was built, labels admin template options (decision 366), and
    # its header's hash names it on each row (decision 428).
    if (Test-Path -LiteralPath (& $script:AdmxCatalogFile -PolicyPath $PolicyPath) -PathType Leaf) {
        $admx = Get-AdmxCatalog -Path $PolicyPath
        $rowArgs.AdmxCatalog = $admx.Entry
        $rowArgs.AdmxCatalogHash = $admx.Header['hash']
    }

    # Each certificate the definition names, from policy/certificates/, shows its details (decision 368).
    $certificate = @{}
    $folder = Join-Path -Path $PolicyPath -ChildPath $script:DeclarationSetCertificates

    foreach ($side in 'computer', 'user') {
        $held = if ($Content.Contains($side)) { $Content[$side] }

        if ($held -is [System.Collections.IDictionary] -and $held.Contains('certificates')) {
            foreach ($item in @($held['certificates'])) {
                $file = if ($item -is [System.Collections.IDictionary]) { $item['file'] }
                $certificatePath = if ($file -is [string]) { Join-Path -Path $folder -ChildPath $file }

                if ($null -ne $certificatePath -and (Test-Path -LiteralPath $certificatePath -PathType Leaf)) {
                    $bytes = [System.IO.File]::ReadAllBytes($certificatePath)
                    $der = & $script:DeclarationSetCertificateDer -Byte $bytes

                    if ($null -ne $der) {
                        $certificate[$file] = $der
                    }
                }
            }
        }
    }

    $rowArgs.Certificate = $certificate
    ConvertTo-SettingsReportRow @rowArgs
}

# A blueprint row's Pointer as the blueprint file holds it (decision 419): a name or file the report
# shaped from a { placeholder }, { domainRid } or { sid } points at that key instead.
$script:SettingsReportBlueprintPointer = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [string]$Pointer)

    $at = $Pointer.LastIndexOf('/')
    $leaf = $Pointer.Substring($at + 1)
    $above = $Pointer.Substring(0, [System.Math]::Max($at, 0))
    $held = $null

    if ($leaf -cin 'name', 'file') {
        $segment = @(& $script:DeclarationSegment -Pointer $above)
        $held = & $script:DeclarationValueAt -Content $Content -Segment $segment
    }

    $moved = $Pointer

    if ($held -is [System.Collections.IDictionary] -and -not $held.Contains($leaf)) {
        foreach ($key in 'sid', 'domainRid', 'placeholder') {
            if ($held.Contains($key)) {
                $moved = "$above/$key"
            }
        }
    }

    $moved
}

# A GPO blueprint's rows (decision 419): its body in a GPO definition's shape, each placeholder by its
# name, each row's Pointer where the blueprint holds the value. The folder holding the blueprint's
# folder is the repo, so Source.Path reads 'blueprints/<name>.yaml'. Content is the blueprint's, as
# Get-GpoBlueprint reads it, and Byte its file's bytes, hashed for Source.
$script:SettingsReportBlueprint = {
    [CmdletBinding()]
    param ([string]$File, [System.Collections.IDictionary]$Content, [byte[]]$Byte)

    $catalog = Get-Content -LiteralPath $script:SettingsCatalogFile -Raw | ConvertFrom-Json -AsHashtable
    $account = if ($catalog['report'].Contains('accounts')) { $catalog['report']['accounts'] } else { @{} }
    $repo = Split-Path -Path (Split-Path -Path $File -Parent) -Parent
    $policyPath = Join-Path -Path $repo -ChildPath 'policy'
    $sourceArgs = @{ PolicyPath = $policyPath; File = $File; Byte = $Byte }
    $readArgs = @{
        Content    = & $script:BlueprintReportContent -Content $Content -Account $account
        Definition = [System.IO.Path]::GetFileNameWithoutExtension($File)
        PolicyPath = $policyPath
        Source     = & $script:SettingsReportSource @sourceArgs
    }

    foreach ($row in @(& $script:SettingsReportRead @readArgs)) {
        $row.Pointer = & $script:SettingsReportBlueprintPointer -Content $Content -Pointer $row.Pointer
        $row
    }
}

# A GPO definition's rows, as Get-SettingsReport describes; Path as given, File its full path.
$script:SettingsReportDefinition = {
    [CmdletBinding()]
    param ([string]$Path, [string]$File)

    $declaration = @(Get-Declaration -Path $Path)[0]

    if ($declaration.Kind -cne 'gpo') {
        $text = "'$Path' is a $($declaration.Kind) declaration; the settings report reads a GPO definition"
        throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsReportAdr)
    }

    # A reference GPO holds no settings (decision 572 item 1): nothing to report.
    if ($null -eq $declaration.Reference) {
        $policyPath = Split-Path -Path (Split-Path -Path $File -Parent) -Parent
        $sourceArgs = @{ PolicyPath = $policyPath; File = $File; Byte = [System.IO.File]::ReadAllBytes($File) }
        $readArgs = @{
            Content    = $declaration.Content
            Definition = $declaration.Name
            PolicyPath = $policyPath
            Source     = & $script:SettingsReportSource @sourceArgs
        }
        & $script:SettingsReportRead @readArgs
    }
}

function Get-SettingsReport {
    <#
        .SYNOPSIS
            Shows what a GPO definition or blueprint sets, as GPMC's Settings tab would: one row per value.

        .DESCRIPTION
            Reads the definition with Get-Declaration and emits its GpoHammer.SettingsReportRow
            rows from the settings catalog the module ships, through ConvertTo-SettingsReportRow
: each value in GPMC's report words, under its GPMC path and item headings,
            with the JSON Pointer it is at and its catalog entry ID. A field left out of a declared
            list item shows its default words. Where the repo has an ADMX catalog
            (<repo>/.gpohammer/admx-catalog.json, from Export-AdmxCatalog), an admin template
            policy's options are labelled as GPMC labels them; without one they keep their element
            IDs. Each certificate the definition names is read from the repo's
            policy/certificates/ folder for its details; one not there shows its file name alone
. Pipe the rows to ConvertTo-SettingsReportMarkdown for a page to read.

            A GPO blueprint (kind: gpo-blueprint) is read with Get-GpoBlueprint and gives the same
            rows, its header left out. Each placeholder shows as its name where its
            account or value would be: a group01 principal as group01, a certificate as cert01,
            text with its ${value01} as written. A { domainRid } shows as the group's name in a new
            domain (Domain Admins), a well-known { sid } with its name, an embedded WMI filter by its
            name. Each row's Pointer is where the blueprint holds the value, and Definition is the
            file's name without .yaml. The folder holding the blueprint's folder is the repo:
            Source.Path reads blueprints/<name>.yaml, and its ADMX catalog labels options.

            A reference GPO (a definition with a reference: block) holds no settings and
            gives no rows.

            Refused with a GpoHammerException, Category Precondition: a declaration that is not a
            GPO definition. What Get-Declaration or Get-GpoBlueprint refuses passes on as it is.

        .PARAMETER Path
            The GPO definition file, a .yaml file under policy/gpos/, or a GPO blueprint file, under
            blueprints/.

        .EXAMPLE
            Get-SettingsReport -Path './policy/gpos/prd_user_drivemap.yaml' | ConvertTo-SettingsReportMarkdown

            Renders the drive map GPO's settings as a page, headed as GPMC heads them.

        .EXAMPLE
            Get-SettingsReport -Path './blueprints/tier-0-servers.yaml' | ConvertTo-Json -Depth 5

            Gives a blueprint's rows, each placeholder shown by its name, as JSON to save beside the
            GPO definitions' reports (reports/blueprints/tier-0-servers.json).
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SettingsReportRow')]
    param (
        # The GPO definition or GPO blueprint file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

        # The file's kind picks its reader; a file that does not parse goes to Get-Declaration, which
        # refuses it as it would any definition.
        $parse = & $script:DeclarationParse -File 0 -Path $full -Reader $script:DeclarationReader -Collect $true
        $kind = if ($null -ne $parse.Read -and $parse.Read.Content -is [System.Collections.IDictionary]) {
            $parse.Read.Content['kind']
        }

        if ($kind -ceq 'gpo-blueprint') {
            $blueprint = Get-GpoBlueprint -Path $full
            $blueprintArgs = @{
                File    = $full
                Content = $blueprint.Content
                Byte    = [System.IO.File]::ReadAllBytes($full)
            }
            & $script:SettingsReportBlueprint @blueprintArgs
        } else {
            & $script:SettingsReportDefinition -Path $Path -File $full
        }
    }
}

# Why a saved settings report must be written again, or '' when it is current: it is missing or is not a
# JSON array of rows (Missing); its first row names another source hash (SourceChanged); or another
# catalog version or ADMX catalog hash (CatalogChanged). Source is checked first. Fresh is the rows of
# a new report of the file.
$script:SettingsReportStale = {
    [CmdletBinding()]
    param ([string]$Report, [object[]]$Fresh)

    $reason = 'Missing'

    if (Test-Path -LiteralPath $Report -PathType Leaf) {
        $text = [System.IO.File]::ReadAllText($Report)
        $held = if (Test-Json -Json $text -ErrorAction Ignore) {
            ConvertFrom-Json -InputObject $text -AsHashtable -NoEnumerate
        }

        if ($held -is [object[]]) {
            $old = if ($held.Count -gt 0 -and $held[0] -is [System.Collections.IDictionary]) { $held[0] }
            $new = if ($Fresh.Count -gt 0) { $Fresh[0] }
            $reason = ''

            if ($null -eq $old -and $null -eq $new) {
                $reason = ''
            } elseif ($null -eq $old) {
                $reason = 'Missing'
            } elseif ($null -eq $new -or [string]$old['Source']['Sha256'] -cne [string]$new.Source.Sha256) {
                $reason = 'SourceChanged'
            } elseif ([string]$old['CatalogVersion'] -cne [string]$new.CatalogVersion -or
                [string]$old['AdmxCatalogHash'] -cne [string]$new.AdmxCatalogHash) {
                $reason = 'CatalogChanged'
            }
        }
    }

    $reason
}

function Export-SettingsReport {
    <#
        .SYNOPSIS
            Writes the saved settings reports of a policy repo, the ones that are missing or stale.

        .DESCRIPTION
            For each GPO definition policy/gpos/<name>.yaml, writes reports/gpos/<name>.json, and for
            each GPO blueprint blueprints/<name>.yaml (when that folder exists) writes
            reports/blueprints/<name>.json, both beside policy/, in the folder holding it. Each file is
            the rows Get-SettingsReport gives for the definition, as a JSON array: UTF-8 without a
            byte order mark, LF line endings and a final newline. It reads no domain.

            A report is written only when it is needed, so a run that finds nothing to do touches no
            file (its bytes and time stay): the report is missing or is not a JSON array; the SHA-256
            of the definition's bytes in its first row differs from the definition's now
            (SourceChanged); or the catalog version or the ADMX catalog hash in its first row differs
            from what a new report carries (CatalogChanged). A report that is both is SourceChanged.

            Emits one GpoHammer.SettingsReportFile per file written, and none for a file left as it
            was: Kind (Gpo or Blueprint), Name (the definition's or blueprint's file name without
            .yaml), Path (the report), Reason (Missing, SourceChanged or CatalogChanged). Nothing is
            written under -WhatIf, and nothing emitted.

            A report with no definition or blueprint any more is left alone, not removed.

            Refused with a GpoHammerException, Category Precondition: a policy folder that does not
            exist. A definition or blueprint that Get-SettingsReport refuses stops the run with its
            refusal; the reports written for the files before it stay.

        .PARAMETER Path
            The policy folder, the one holding gpos/. The repo is the folder that holds it. A
            relative path is taken from the current location.

        .EXAMPLE
            Export-SettingsReport -Path 'C:\repos\gpo\policy'

            Writes C:\repos\gpo\reports\gpos\<name>.json for each definition whose report is missing or
            out of date, and the same for each blueprint, and lists the files written.

        .EXAMPLE
            Export-SettingsReport -Path './policy' -WhatIf

            Shows which reports would be written, and writes none.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.SettingsReportFile')]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

        if (-not (Test-Path -LiteralPath $full -PathType Container)) {
            $text = "Policy folder '$full' does not exist"
            throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsReportAdr)
        }

        $repo = Split-Path -Path $full -Parent
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $source = @(
            @{ Kind = 'Gpo'; Folder = (Join-Path -Path $full -ChildPath 'gpos'); Out = 'reports/gpos' }
            @{
                Kind   = 'Blueprint'
                Folder = (Join-Path -Path $repo -ChildPath 'blueprints')
                Out    = 'reports/blueprints'
            }
        )

        foreach ($set in $source) {
            if (-not (Test-Path -LiteralPath $set.Folder -PathType Container)) {
                continue
            }

            $files = Get-ChildItem -LiteralPath $set.Folder -Filter '*.yaml' -File | Sort-Object -Property Name

            foreach ($file in $files) {
                $outFolder = Join-Path -Path $repo -ChildPath $set.Out
                $report = Join-Path -Path $outFolder -ChildPath "$($file.BaseName).json"
                $fresh = @(Get-SettingsReport -Path $file.FullName)
                $reason = & $script:SettingsReportStale -Report $report -Fresh $fresh

                if ($reason -ne '' -and $PSCmdlet.ShouldProcess($report, 'Write the settings report')) {
                    $json = ($fresh | ConvertTo-Json -AsArray -Depth 10) -replace "`r`n", "`n"
                    $null = New-Item -Path (Split-Path -Path $report -Parent) -ItemType Directory -Force
                    [System.IO.File]::WriteAllText($report, "$json`n", $utf8)

                    [pscustomobject]@{
                        PSTypeName = 'GpoHammer.SettingsReportFile'
                        Kind       = $set.Kind
                        Name       = $file.BaseName
                        Path       = $report
                        Reason     = $reason
                    }
                }
            }
        }
    }
}
