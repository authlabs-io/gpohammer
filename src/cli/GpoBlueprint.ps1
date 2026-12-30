# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The blueprint export command - project decision 119 items 7, 12, 14, 18 and 26, PRD-0008.
#
# Export reads one GPO definition from the repo, the domain's names and each held principal's class
# from the PDC emulator, makes the blueprint (ConvertTo-GpoBlueprint), notes each placeholder's uses
# in each header entry's usedAt (decision 417), and writes it with its certificate files. Like import
# it never calls exit and returns a refusal on its result rather than writing an error record
# (ADR-0006 rules 3 and 3b).

# ADR-0006 rule 7: each outcome's exit code. Changing one is an ADR-level change.
$script:BlueprintExportExitCode = @{
    Exported = 0
    Refused  = 4
}

$script:BlueprintExportIdentityAdr = 'docs/adr/0004-gpo-identity.md'

# -Update's refusals (decision 418): the blueprint is ADR-0003 rule 13's own file kind.
$script:BlueprintExportUpdateAdr = 'docs/adr/0003-declaration-model.md'

# What -Redact writes in place of each real value (decision 119 items 12 and 26.8).
$script:BlueprintExportHint = @{
    group    = '<group>'
    user     = '<user>'
    computer = '<computer>'
    value    = '<value>'
    cert     = '<file>'
}

# One file the export result lists, as the import result lists one.
$script:BlueprintExportFile = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Kind, [string]$Action = 'Written')

    [pscustomobject]@{ PSTypeName = 'GpoHammer.ImportFile'; Path = $Path; Kind = $Kind; Action = $Action }
}

# Every principal a definition holds, { sid, name } or a bare { name }, in the order written.
$script:BlueprintExportPrincipal = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys | Where-Object -FilterScript { $_ -cnotin 'sid', 'name' })

        if ($Value.Contains('name') -and $keys.Count -eq 0) {
            , $Value
        } else {
            foreach ($pair in $Value.GetEnumerator()) {
                & $script:BlueprintExportPrincipal -Value $pair.Value
            }
        }
    } elseif ($Value -is [System.Collections.IList]) {
        foreach ($item in $Value) {
            & $script:BlueprintExportPrincipal -Value $item
        }
    }
}

# Each placeholder's uses in the body, by name, as the admin reads a location; a principal or
# certificate slot is named without its placeholder: field. A script file's uses follow, each
# '<file> line N' (decision 350).
$script:BlueprintExportUse = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [System.Collections.IDictionary]$ScriptFile,
        [System.Collections.IDictionary]$ScriptFolder = @{})

    $uses = [ordered]@{}

    foreach ($use in @(& $script:GpoBlueprintUse -Content $Content)) {
        $segment = [string[]]$use.Segment

        if ($segment[-1] -ceq 'placeholder') {
            $segment = [string[]]$segment[0..($segment.Count - 2)]
        }

        if (-not $uses.Contains($use.Name)) {
            $uses[$use.Name] = [System.Collections.Generic.List[string]]::new()
        }

        $uses[$use.Name].Add((& $script:DeclarationLocation -Content $Content -Segment $segment))
    }

    foreach ($pair in $ScriptFile.GetEnumerator()) {
        foreach ($use in @(& $script:GpoBlueprintScriptUse -Byte $pair.Value)) {
            if (-not $uses.Contains($use.Name)) {
                $uses[$use.Name] = [System.Collections.Generic.List[string]]::new()
            }

            $uses[$use.Name].Add("$($pair.Key) line $($use.Line)")
        }
    }

    # Decision 628: a text file in a script folder, '<folder>/<path> line N'; a binary holds none.
    foreach ($folderPair in $ScriptFolder.GetEnumerator()) {
        foreach ($pair in $folderPair.Value.GetEnumerator()) {
            if (& $script:BlueprintScriptBinary -Byte ([byte[]]$pair.Value)) {
                continue
            }

            $shown = "$($folderPair.Key)/$(([string]$pair.Key).Replace('\', '/'))"

            foreach ($use in @(& $script:GpoBlueprintScriptUse -Byte $pair.Value)) {
                if (-not $uses.Contains($use.Name)) {
                    $uses[$use.Name] = [System.Collections.Generic.List[string]]::new()
                }

                $uses[$use.Name].Add("$shown line $($use.Line)")
            }
        }
    }

    $uses
}


# The distinct ADMX file base names a definition's policies name, both sides, ignoring case, in order
# of first use (decision 591 item 3). Any entry with a policy key names a file, raw-fallback ones too.
$script:BlueprintExportAdmxName = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $seenName = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($side in 'computer', 'user') {
        if ($Content.Contains($side) -and $Content[$side] -is [System.Collections.IDictionary]) {
            $sideContent = $Content[$side]

            if ($sideContent.Contains('policies')) {
                foreach ($entry in @($sideContent['policies'])) {
                    if ($entry -is [System.Collections.IDictionary] -and $entry.Contains('policy')) {
                        $base = ([string]$entry['policy']).Split(':')[0]

                        if ($base.Length -gt 0 -and $seenName.Add($base)) {
                            $base
                        }
                    }
                }
            }
        }
    }
}


function Export-GpoBlueprint {
    <#
        .SYNOPSIS
            Exports one GPO definition, or one GPO straight from the domain, as a GPO blueprint,
            which names no domain.

        .DESCRIPTION
            Emits one GpoHammer.BlueprintExportResult: Outcome, Exported or Refused, and ExitCode,
            0 or 4; Path, the destination folder as a full path; Definition, the
            definition name exported (null when a direct read was refused before it had one);
            Files, one GpoHammer.ImportFile (Path, Kind, Action Written) for the blueprint (Kind
            gpo-blueprint), then each certificate file written beside it (Kind certificate) in
            header order, then each script file the definition names (Kind script), its domain names
            replaced by placeholders, then each file of each script folder an entry names (Kind
            script), written in a folder of that name beside the blueprint, then with -Update each
            file such a folder held before and no longer holds (Kind script, Action Removed), then
            each file written into extra-admx (Kind admx or adml);
            Placeholders, one GpoHammer.BlueprintPlaceholder
            (Name, Value, Location) per header entry in its order, Location each use as the admin
            reads it ('<file> line N' in a script); Added and Removed, with -Update, the
            placeholders the earlier blueprint did not hold and those it held that are gone (their
            earlier values, no Location), else none; Redacted; Refusal, null or the refusal
            record.

            Finds the PDC emulator and the domain's names (Get-PdcEmulator), checks and loads the
            prerequisites on it as import does (Test-Prerequisite), reads policy/ whole
            (Get-DeclarationSet), looks up the class of each domain SID and bare name the
            definition holds (Get-PrincipalClass), then makes the blueprint
            (ConvertTo-GpoBlueprint). Each header
            entry is { value, usedAt }, every use listed. Writes
            <Destination>/<definition>.yaml (or <FileName>.yaml), each certificate file the
            header names and each script file the definition names (Set-GpoBlueprint), into a
            folder it creates if needed, never over a file (item 26). On the repo form,
            -Destination left out is blueprints/ beside policy/, where a repo keeps its
            blueprints.

            With -Update, the blueprint must exist and is read first (Get-GpoBlueprint): a
            placeholder whose value it holds (an account name or thumbprint ignoring case, value
            text exactly) keeps its name and description; a new one is numbered above the highest
            of its prefix; the blueprint and the certificate and script files it names are written
            over. A file it does not name is still never written over, and one it named that is no
            longer written is left.

            With -DirectDomainRead, no repo is read: the GPO named by -Name
            or -Gpo is imported alone (Import-DeclarationSet) into a staging folder
            (New-StagingFolder), exported from there as above, and the folder removed
            (Remove-StagingFolder) whatever the outcome. The domain is only read. The definition
            name, and so the default file name, is the one import gives the GPO's display name.
            Import's refusal is the export's.

            When the definition holds ADMX policies, the ADMX files they name that a clean Windows
            install lacks, with their en-US ADML files and the files those use (Set-ExtraAdmx), are
            copied from the domain's central store on the PDC emulator into <Destination>/extra-admx,
            beside the blueprint, so a lab without the store can import it. A file already there with
            the same bytes is left and not listed. A refusal of that copy is the export's refusal.

            -NoWmiFilter and -NoPermission leave the definition's WMI filter or its whole permissions
            block out of the blueprint, on either form.

            With -Request, a GPO blueprint export request (kind: gpo-blueprint-export, checked
            against src/schema/gpo-blueprint-export.schema.json) stands for -Definition, -Redact,
            -Update, -NoWmiFilter and -NoPermission, and the blueprint goes to blueprints/ beside
            policy/. A request that fails its schema is a Refused result, Schema,
            every error listed, before the domain is read.

            With -Redact, the header holds hints (<group>, <user>, <computer>, <value>, and
            { file: <file> } for a certificate), the GPO's name is <name> and the WMI filter's
            <wmi filter>; no certificate file is written (script files are, rewritten as ever, and a
            binary file in a script folder is copied unchanged), and
            a value placeholder used only in
            those names goes with them. The real values go to the information stream, one record
            each, and the result holds the hints (items 12, 26.8 and 26.9).

            A GpoHammerException from any step is a refusal: the export stops there and returns a
            Refused result with no files and no placeholders, and writes no error record. Refused,
            Precondition: no domain named; a definition policy/ does not hold; -Update with -Redact,
            or with no blueprint to update. Any other exception is a bug and passes through.

        .PARAMETER Path
            The policy/ folder to read. A relative path is taken from the current location.

        .PARAMETER Definition
            The GPO definition to export, by its definition name.

        .PARAMETER DirectDomainRead
            Read the GPO straight from the domain, with no repo.

        .PARAMETER Request
            A GPO blueprint export request file, in place of the parameters it names.

        .PARAMETER Name
            With -DirectDomainRead, the GPO by its display name.

        .PARAMETER Gpo
            With -DirectDomainRead, the GPO by its GUID.

        .PARAMETER NoWmiFilter
            Leave the WMI filter out of the blueprint.

        .PARAMETER NoPermission
            Leave the permissions out of the blueprint; import then keeps an existing GPO's and
            gives a new one New-GPO's.

        .PARAMETER Destination
            The folder to write the blueprint into. On the repo form it may be left out: the
            blueprints/ folder beside -Path's policy/.

        .PARAMETER Update
            Rewrite the blueprint an earlier export wrote, keeping each placeholder's name and
            description where the same account, value or certificate is still used. Each script
            folder the definition names is replaced whole: a file it no longer holds is removed.

        .PARAMETER Redact
            Write hints instead of real values.

        .PARAMETER FileName
            The blueprint file's name, without .yaml: a letter or digit, then letters, digits,
            dots, hyphens and underscores. Left out, the definition name, which a redacted export
            may want to hide.

        .PARAMETER Domain
            The domain's DNS name. Left out, the settings file's domain, else the signed-in user's domain,
            else the domain this computer is in; a computer in no domain is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from this domain
            controller of the domain instead, by DNS host name or short name. The PDC emulator is
            not contacted.

        .EXAMPLE
            $exportArgs = @{ Path = '.\policy'; Definition = 'tier0-restricted'; Destination = '.\share' }
            $result = Export-GpoBlueprint @exportArgs -Redact

            Writes .\share\tier0-restricted.yaml with hints; the real values are on the
            information stream.

        .EXAMPLE
            $result = Export-GpoBlueprint -DirectDomainRead -Name 'Shutdown at 1AM' -Destination '.\share'

            Writes .\share\shutdown-at-1am.yaml from the GPO itself, with no repo.

        .EXAMPLE
            $result = Export-GpoBlueprint -Path '.\policy' -Definition 'tier0-restricted' -Update

            Rewrites .\blueprints\tier0-restricted.yaml from the definition as it is now;
            $result.Added and $result.Removed list the placeholders that changed.

        .EXAMPLE
            $result = Export-GpoBlueprint -Path '.\policy' -Request '.\requests\export-pdc.yaml'

            Carries out the request: the export it asks for, into .\blueprints\.
    #>

    # No SupportsShouldProcess: -WhatIf belongs to the adapters (ADR-0001 rule 8), and the writer it
    # calls, Set-GpoBlueprint, declares it.
    [CmdletBinding(DefaultParameterSetName = 'Repo')]
    [OutputType('GpoHammer.BlueprintExportResult')]
    param (
        # The policy/ folder to read.
        [Parameter(Mandatory, ParameterSetName = 'Repo')]
        [Parameter(Mandatory, ParameterSetName = 'Request')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # A GPO blueprint export request, in place of the parameters it names.
        [Parameter(Mandatory, ParameterSetName = 'Request')]
        [ValidateNotNullOrEmpty()]
        [string]$Request,

        # The GPO definition, by definition name.
        [Parameter(Mandatory, ParameterSetName = 'Repo')]
        [ValidateNotNullOrEmpty()]
        [string]$Definition,

        # Read the GPO from the domain, with no repo.
        [Parameter(Mandatory, ParameterSetName = 'DirectName')]
        [Parameter(Mandatory, ParameterSetName = 'DirectGpo')]
        [switch]$DirectDomainRead,

        # The GPO, by its display name.
        [Parameter(Mandatory, ParameterSetName = 'DirectName')]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The GPO, by its GUID.
        [Parameter(Mandatory, ParameterSetName = 'DirectGpo')]
        [guid]$Gpo,

        # Leave the WMI filter out.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$NoWmiFilter,

        # Leave the permissions out.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$NoPermission,

        # The folder to write into; on the repo form, blueprints/ beside policy/ when left out.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(Mandatory, ParameterSetName = 'DirectName')]
        [Parameter(Mandatory, ParameterSetName = 'DirectGpo')]
        [ValidateNotNullOrEmpty()]
        [string]$Destination,

        # Rewrite the blueprint export wrote before, keeping its names and descriptions.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$Update,

        # Write hints instead of real values.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$Redact,

        # The blueprint file's name, without .yaml.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
        [string]$FileName,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        # The switches as this run takes them: a request (decision 421) may set them.
        $redacting = $Redact.IsPresent
        $updating = $Update.IsPresent
        $skipWmiFilter = $NoWmiFilter.IsPresent
        $skipPermission = $NoPermission.IsPresent
        $direct = $PSCmdlet.ParameterSetName -clike 'Direct*'
        $full = $null
        $definitionName = $null
        $requestFile = $null

        if (-not $direct) {
            $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
            $definitionName = $Definition
        }

        if ($PSCmdlet.ParameterSetName -ceq 'Request') {
            $requestFile = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Request)
        }

        # Decision 418: a repo keeps its blueprints in blueprints/, beside policy/.
        if ($PSBoundParameters.ContainsKey('Destination')) {
            $target = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
        } else {
            $target = Join-Path -Path (Split-Path -Path $full -Parent) -ChildPath 'blueprints'
        }

        $files = [object[]]@()
        $placeholders = [object[]]@()
        $added = [object[]]@()
        $removed = [object[]]@()
        $refusal = $null
        $stage = $null

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the
        # result. Every other exception passes through untouched; the finally removes the staging
        # folder either way (decision 342 item 12).
        try {
            # Decision 421: a request file stands for the parameters it names.
            if ($null -ne $requestFile) {
                $asked = & $script:GpoBlueprintRequestRead -Path $requestFile -Kind 'gpo-blueprint-export'
                $definitionName = [string]$asked['definition']
                $redacting = [bool]($asked['redact'] -eq $true)
                $updating = [bool]($asked['update'] -eq $true)
                $skipWmiFilter = [bool]($asked['noWmiFilter'] -eq $true)
                $skipPermission = [bool]($asked['noPermission'] -eq $true)
            }

            # Decision 418: a redacted header holds hints, which match nothing, so every name and
            # description would be lost.
            if ($updating -and $redacting) {
                $text = '-Update keeps each placeholder''s name and description, which -Redact replaces; use' +
                ' one or the other'
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintExportUpdateAdr)
            }

            # As import: the prerequisites load powershell-yaml, which the repo read needs.
            $dcFile = if ($direct) { '' } else { [System.IO.Path]::Combine($full, $script:SettingsFileLeaf) }
            # The domain setting (decision 521): a repo's settings file that names a domain, names this run's.
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileRunDomain -Path $dcFile -Domain $givenDomain

            $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
            $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
            $null = Test-Prerequisite -Server $pdc.Name

            # Decision 342 item 3: the GPO imported alone into a staging folder, then exported from it.
            if ($direct) {
                $stage = New-StagingFolder -Confirm:$false
                $full = $stage.FullName
                $importArgs = @{ Path = $full; Domain = $domainName }

                if ($PSBoundParameters.ContainsKey('OverridePdcEmulator')) {
                    $importArgs.OverridePdcEmulator = $OverridePdcEmulator
                }

                if ($PSCmdlet.ParameterSetName -ceq 'DirectName') {
                    $importArgs.Name = $Name
                } else {
                    $importArgs.Gpo = $Gpo
                }

                $imported = Import-DeclarationSet @importArgs

                if ($null -ne $imported.Refusal) {
                    throw $imported.Refusal.Exception
                }

                $staged = @($imported.File | Where-Object -Property Kind -CEQ -Value 'gpo')
                $definitionName = [System.IO.Path]::GetFileNameWithoutExtension($staged[0].Path)
            }

            $set = Get-DeclarationSet -Path $full

            if (-not $set.Gpo.ContainsKey($definitionName)) {
                $text = "'$full' holds no GPO definition named '$definitionName'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintExportIdentityAdr)
            }

            # Decision 342 item 11, 353: either part left out of the file.
            $content = [ordered]@{}

            foreach ($pair in $set.Gpo[$definitionName].Content.GetEnumerator()) {
                $left = ($skipWmiFilter -and $pair.Key -ceq 'wmiFilter') -or
                ($skipPermission -and $pair.Key -ceq 'permissions')

                if (-not $left) {
                    $content[$pair.Key] = $pair.Value
                }
            }

            $convertArgs = @{ Content = $content; ScriptFile = $set.ScriptFile }
            $convertArgs.ScriptFolder = $set.ScriptFolder

            if ($content.Contains('wmiFilter')) {
                $convertArgs.WmiFilter = $set.WmiFilter[[string]$content['wmiFilter']].Content
            }

            $convertArgs.Domain = [pscustomobject]@{
                DnsName           = $pdc.Domain
                NetBiosName       = $pdc.NetBiosName
                DistinguishedName = $pdc.DistinguishedName
                Sid               = $pdc.Sid
            }

            # Every domain SID and bare name held, each once; the engine decides which it needs.
            $sids = [System.Collections.Generic.List[string]]::new()
            $names = [System.Collections.Generic.List[string]]::new()
            $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
            $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

            foreach ($principal in @(& $script:BlueprintExportPrincipal -Value $content)) {
                if ($principal.Contains('sid')) {
                    $sid = [string]$principal['sid']
                    $domainSid = $sid.StartsWith('S-1-5-21-', [System.StringComparison]::OrdinalIgnoreCase)

                    if ($domainSid -and $seen.Add($sid)) {
                        $sids.Add($sid)
                    }
                } elseif ($seen.Add([string]$principal['name'])) {
                    $names.Add([string]$principal['name'])
                }
            }

            # Decision 437: a fixed RID of the forest root that the domain does not hold itself (in a
            # child, Enterprise Admins) is { domainRid }, as import resolves one: the domain's, else
            # the root's.
            $rootRid = [System.Collections.Generic.List[string]]::new()
            $rootPrefix = "$($pdc.ForestRootSid)-"

            if ($pdc.ForestRootSid -ne $pdc.Sid) {
                $ownAsked = [string[]]@(
                    foreach ($held in $sids) {
                        if ($held.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $rid = $held.Substring($rootPrefix.Length)

                            if ($rid -cin $script:BlueprintFixedRidText) {
                                "$($pdc.Sid)-$rid"
                            }
                        }
                    }
                )

                if ($ownAsked.Count -gt 0) {
                    foreach ($found in @(Get-NtAccountName -Server $pdc.Name -Sid $ownAsked)) {
                        if ($null -eq $found.Name) {
                            $rootRid.Add($found.Sid.Substring($pdc.Sid.Length + 1))
                        }
                    }
                }
            }

            $rootMembers = @{ ForestRootSid = $pdc.ForestRootSid; RootRid = $rootRid.ToArray() }
            $convertArgs.Domain | Add-Member -NotePropertyMembers $rootMembers
            $class = @{}

            $classArgs = @{ Server = $pdc.Name; Sid = $sids.ToArray(); Name = $names.ToArray() }

            foreach ($found in @(Get-PrincipalClass @classArgs)) {
                if ($null -ne $found.Class) {
                    $class[$found.Key] = $found.Class
                }
            }

            $convertArgs.PrincipalClass = $class
            $leaf = $definitionName

            if ($PSBoundParameters.ContainsKey('FileName')) {
                $leaf = $FileName
            }

            $file = Join-Path -Path $target -ChildPath "$leaf.yaml"
            $earlier = $null
            $replace = [string[]]@()

            # Decision 418: the earlier blueprint's names are kept for the same values, and the files
            # it names may be written over.
            if ($updating) {
                if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
                    $text = "'$file' does not exist; -Update rewrites a blueprint export wrote before"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintExportUpdateAdr)
                }

                $earlier = Get-GpoBlueprint -Path $file
                $convertArgs.Kept = $earlier.Placeholders
                $replace = [string[]]@(
                    "$leaf.yaml"
                    foreach ($pair in $earlier.Placeholders.GetEnumerator()) {
                        if ($pair.Value -is [System.Collections.IDictionary]) {
                            [string]$pair.Value['file']
                        }
                    }
                    $earlier.ScriptFile.Keys
                    $earlier.ScriptFolder.Keys
                )
            }

            $blueprint = ConvertTo-GpoBlueprint @convertArgs
            $body = $blueprint.Content

            if ($redacting) {
                Write-Information -MessageData "name: $($content['name'])"
                $body['name'] = '<name>'

                if ($body.Contains('wmiFilter')) {
                    Write-Information -MessageData "wmiFilter.name: $($convertArgs.WmiFilter['name'])"
                    $body['wmiFilter']['name'] = '<wmi filter>'
                }
            }

            $useArgs = @{
                Content      = $body
                ScriptFile   = $blueprint.ScriptFile
                ScriptFolder = $blueprint.ScriptFolder
            }
            $uses = & $script:BlueprintExportUse @useArgs
            $header = [ordered]@{}
            $certificates = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoreCase)

            $placeholders = [object[]]@(
                foreach ($pair in $blueprint.Placeholders.GetEnumerator()) {
                    $placeholderName = [string]$pair.Key

                    # Only a redacted name can leave a placeholder unused.
                    if ($uses.Contains($placeholderName)) {
                        $location = [string[]]$uses[$placeholderName].ToArray()
                        $prefix = $placeholderName -creplace '[0-9]+$', ''
                        $value = $pair.Value

                        if ($prefix -ceq 'cert') {
                            $certificateFile = [string]$value['file']

                            if ($redacting) {
                                $real = "${placeholderName}: $certificateFile, thumbprint $($value['thumbprint'])"
                                Write-Information -MessageData $real
                                $value = [ordered]@{ file = $script:BlueprintExportHint[$prefix] }
                            } else {
                                $certificates[$certificateFile] = $set.CertificateFile[$certificateFile]
                            }

                            $written = [ordered]@{}

                            foreach ($field in $value.GetEnumerator()) {
                                $written[$field.Key] = $field.Value
                            }
                        } else {
                            if ($redacting) {
                                Write-Information -MessageData "${placeholderName}: $value"
                                $value = $script:BlueprintExportHint[$prefix]
                            }

                            $written = [ordered]@{ value = $value }
                        }

                        # Decision 418: a kept name keeps the description written for it.
                        if ($null -ne $earlier -and $earlier.PlaceholderNote.Contains($placeholderName)) {
                            $description = $earlier.PlaceholderNote[$placeholderName].Description

                            if ($null -ne $description) {
                                $written['description'] = $description
                            }
                        }

                        $written['usedAt'] = $location
                        $header[$placeholderName] = $written

                        [pscustomobject]@{
                            PSTypeName = 'GpoHammer.BlueprintPlaceholder'
                            Name       = $placeholderName
                            Value      = $value
                            Location   = $location
                        }
                    }
                }
            )

            $body['placeholders'] = $header

            if ($null -ne $earlier) {
                $added = [object[]]@($placeholders | Where-Object -FilterScript {
                        -not $earlier.Placeholders.Contains($_.Name)
                    })
                $removed = [object[]]@(
                    foreach ($pair in $earlier.Placeholders.GetEnumerator()) {
                        if (-not $header.Contains($pair.Key)) {
                            [pscustomobject]@{
                                PSTypeName = 'GpoHammer.BlueprintPlaceholder'
                                Name       = [string]$pair.Key
                                Value      = $pair.Value
                                Location   = [string[]]@()
                            }
                        }
                    }
                )
            }

            # Confirmed here: an export never prompts (ADR-0006 rule 9).
            $setArgs = @{
                Path            = $file
                Content         = $body
                CertificateFile = $certificates
                ScriptFile      = $blueprint.ScriptFile
                ScriptFolder    = $blueprint.ScriptFolder
                Replace         = $replace
            }

            # Decision 591 item 3: the ADMX files the definition needs, copied before anything is written,
            # so a refusal leaves no blueprint.
            $admxName = [string[]]@(& $script:BlueprintExportAdmxName -Content $content)
            $extraFiles = [object[]]@()

            if ($admxName.Count -gt 0) {
                $extraArgs = @{
                    Path   = [System.IO.Path]::Combine($target, 'extra-admx')
                    Source = & $script:CentralStoreCopySysvol -Server $pdc.Name -DnsRoot $pdc.Domain
                    Name   = $admxName
                }
                $extraFiles = [object[]]@(Set-ExtraAdmx @extraArgs -Confirm:$false)
            }

            $null = Set-GpoBlueprint @setArgs -Confirm:$false

            $certificateNames = [string[]]@($certificates.Keys)
            $files = [object[]]@(
                & $script:BlueprintExportFile -Path $file -Kind 'gpo-blueprint'

                foreach ($certificateName in $certificateNames) {
                    $certificatePath = Join-Path -Path $target -ChildPath $certificateName
                    & $script:BlueprintExportFile -Path $certificatePath -Kind 'certificate'
                }

                foreach ($scriptName in @($blueprint.ScriptFile.Keys)) {
                    $scriptPath = Join-Path -Path $target -ChildPath $scriptName
                    & $script:BlueprintExportFile -Path $scriptPath -Kind 'script'
                }

                # Decision 628: one row per file of each script folder, as written beside the blueprint.
                foreach ($folderName in @($blueprint.ScriptFolder.Keys)) {
                    $treePath = Join-Path -Path $target -ChildPath $folderName

                    foreach ($inner in @($blueprint.ScriptFolder[$folderName].Keys)) {
                        $innerPath = Join-Path -Path $treePath -ChildPath $inner
                        & $script:BlueprintExportFile -Path $innerPath -Kind 'script'
                    }
                }

                # Decision 629: with -Update, each file the earlier folder held and the new one does not.
                if ($null -ne $earlier) {
                    foreach ($pair in $earlier.ScriptFolder.GetEnumerator()) {
                        $newTree = $null

                        foreach ($folderName in @($blueprint.ScriptFolder.Keys)) {
                            if ([string]::Equals($folderName, $pair.Key, 'OrdinalIgnoreCase')) {
                                $newTree = $blueprint.ScriptFolder[$folderName]
                            }
                        }

                        if ($null -ne $newTree) {
                            $kept = [System.Collections.Generic.HashSet[string]]::new([string[]]@($newTree.Keys),
                                [System.StringComparer]::OrdinalIgnoreCase)
                            $treePath = Join-Path -Path $target -ChildPath $pair.Key

                            foreach ($inner in @($pair.Value.Keys | Where-Object -FilterScript {
                                        -not $kept.Contains($_) })) {
                                $innerPath = Join-Path -Path $treePath -ChildPath $inner
                                & $script:BlueprintExportFile -Path $innerPath -Kind 'script' -Action 'Removed'
                            }
                        }
                    }
                }

                $extraFiles
            )
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
            $placeholders = [object[]]@()
            $added = [object[]]@()
            $removed = [object[]]@()
        } finally {
            if ($null -ne $stage) {
                Remove-StagingFolder -Path $stage.FullName -Confirm:$false
            }
        }

        $outcome = if ($null -ne $refusal) { 'Refused' } else { 'Exported' }

        [pscustomobject]@{
            PSTypeName   = 'GpoHammer.BlueprintExportResult'
            Outcome      = $outcome
            ExitCode     = $script:BlueprintExportExitCode[$outcome]
            Path         = $target
            Definition   = $definitionName
            Files        = $files
            Placeholders = $placeholders
            Added        = $added
            Removed      = $removed
            Redacted     = $redacting
            Refusal      = $refusal
        }
    }
}


# The blueprint import command - project decision 119 items 16 to 18, 21 and 27, PRD-0008.
#
# Import reads a GPO blueprint and the repo, resolves every placeholder and built-in principal in the
# target domain, checks what plan and apply would refuse of the GPO it makes (its name against every
# GPO, its ADMX policies against the central store), and writes the GPO definition, any WMI filter
# definition and certificate files into the repo. Every failure is listed; nothing is written then.

$script:BlueprintImportExitCode = @{
    Imported = 0
    Refused  = 4
}

$script:BlueprintImportAdr = 'docs/adr/0003-declaration-model.md'

# One failure the import result lists (decision 119 item 18).
$script:BlueprintImportFailure = {
    [CmdletBinding()]
    param ([string]$Placeholder, [object]$Value, [string]$Reason, [string[]]$Location)

    [pscustomobject]@{
        PSTypeName  = 'GpoHammer.BlueprintImportFailure'
        Placeholder = $Placeholder
        Value       = $Value
        Reason      = $Reason
        Location    = $Location
    }
}

# One file the import result lists, as Import-DeclarationSet lists one.
$script:BlueprintImportFile = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Kind, [string]$Action)

    [pscustomobject]@{ PSTypeName = 'GpoHammer.ImportFile'; Path = $Path; Kind = $Kind; Action = $Action }
}

# Each { domainRid } and { sid } principal the body holds, by RID or SID, to its locations.
$script:BlueprintImportBuiltin = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $found = [ordered]@{ DomainRid = [ordered]@{}; Sid = [ordered]@{} }

    foreach ($segment in @(& $script:GpoBlueprintPrincipalSlot -Content $Content)) {
        $principal = & $script:DeclarationValueAt -Content $Content -Segment $segment
        $kind = $null

        if ($principal.Contains('domainRid')) {
            $kind = 'DomainRid'
            $key = [string]$principal['domainRid']
        } elseif ($principal.Contains('sid')) {
            $kind = 'Sid'
            $key = [string]$principal['sid']
        }

        if ($null -ne $kind) {
            if (-not $found[$kind].Contains($key)) {
                $found[$kind][$key] = [System.Collections.Generic.List[string]]::new()
            }

            $found[$kind][$key].Add((& $script:DeclarationLocation -Content $Content -Segment $segment))
        }
    }

    $found
}

# A certificate placeholder's file read beside the blueprint (item 27.10): Der and Thumbprint, or
# Reason why not.
$script:BlueprintImportCertificate = {
    [CmdletBinding()]
    param ([string]$Folder, [System.Collections.IDictionary]$Value)

    $file = [string]$Value['file']
    $path = Join-Path -Path $Folder -ChildPath $file
    $result = [pscustomobject]@{ Der = $null; Thumbprint = $null; Reason = $null }

    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $result.Reason = "'$path' does not exist; a certificate file goes beside the blueprint"
    } else {
        $der = & $script:DeclarationSetCertificateDer -Byte ([System.IO.File]::ReadAllBytes($path))
        $unreadable = "'$path' is not one X.509 certificate, in PEM or DER"

        if ($null -eq $der) {
            $result.Reason = $unreadable
        } else {
            try {
                $x509Args = @{ Der = $der; Refusal = $unreadable; Category = 'Precondition' }
                $x509Args.Code = 'cert.not-x509'
                $x509 = & $script:CertificateX509 @x509Args
                $result.Der = $der
                $result.Thumbprint = $x509.Thumbprint.ToUpperInvariant()
            } catch [GpoHammerException] {
                $result.Reason = $unreadable
            }
        }

        $given = [string]$Value['thumbprint']

        if ($null -ne $result.Thumbprint -and $given.Length -gt 0 -and $given -ne $result.Thumbprint) {
            $result.Reason = "'$path' holds the certificate $($result.Thumbprint); the header names $given"
            $result.Der = $null
        }
    }

    $result
}

# Decision 416: the header with -Placeholder's values in place of its own, for one run: Header, a copy;
# FromParameter, the names given; Failure, each name the header does not hold or value that does not fit
# its prefix, in name order. A name is matched exactly, as the reader matches header names.
$script:BlueprintImportGiven = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Header, [hashtable]$Given)

    $copy = [ordered]@{}
    $taken = [System.Collections.Generic.List[string]]::new()
    $wrong = [System.Collections.Generic.List[object]]::new()

    foreach ($pair in $Header.GetEnumerator()) {
        $copy[[string]$pair.Key] = $pair.Value
    }

    foreach ($key in @($Given.Keys | ForEach-Object -Process { [string]$_ } | Sort-Object)) {
        $value = $Given[$key]
        $prefix = $key -creplace '[0-9]+$', ''
        $reason = $null
        $text = $value -is [string] -and $value.Length -gt 0

        if ($key -cin $script:GpoBlueprintReservedName) {
            $reason = 'is filled from the target domain'
        } elseif (@($Header.Keys) -cnotcontains $key) {
            $reason = 'is not a placeholder of the blueprint'
        } elseif ($prefix -ceq 'cert') {
            $file = if ($value -is [System.Collections.IDictionary]) { $value['file'] } else { $value }
            $extra = @(if ($value -is [System.Collections.IDictionary]) {
                    $value.Keys | Where-Object -FilterScript { $_ -cnotin 'file', 'thumbprint' }
                })
            $thumbprint = if ($value -is [System.Collections.IDictionary]) { $value['thumbprint'] } else { '' }

            # The header's file-name rule (the schema's), so a name cannot leave the blueprint's folder.
            if ($file -is [string] -and $file -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]*\.[Cc][Ee][Rr]$' -and
                $extra.Count -eq 0 -and
                ($null -eq $thumbprint -or $thumbprint -is [string])) {
                $value = [ordered]@{ file = $file }

                if ([string]$thumbprint -ne '') {
                    $value['thumbprint'] = $thumbprint
                }
            } else {
                $reason = 'takes a certificate file''s name beside the blueprint, or { file, thumbprint }'
            }
        } elseif (-not $text) {
            $reason = if ($prefix -ceq 'value') { 'takes text' } else { 'takes text, an account name' }
        }

        if ($null -eq $reason) {
            $copy[$key] = $value
            $taken.Add($key)
        } else {
            $failArgs = @{ Placeholder = $key; Value = $value; Reason = $reason; Location = [string[]]@() }
            $wrong.Add((& $script:BlueprintImportFailure @failArgs))
        }
    }

    [pscustomobject]@{ Header = $copy; FromParameter = $taken.ToArray(); Failure = $wrong.ToArray() }
}

# Decision 342: the GPO a direct import writes, by GUID or by name, as Id and DisplayName; nothing when
# no GPO has the name. Two of the name, a GUID the domain does not hold, or a GPO linked anywhere is
# refused, every link listed, a disabled one too.
$script:BlueprintDirectTarget = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Domain, [object]$ByName, [object]$ById)

    $braced = { param ([guid]$Of) '{' + $Of.ToString().ToUpperInvariant() + '}' }
    $identityAdr = $script:BlueprintExportIdentityAdr
    $containers = @(Get-GroupPolicyContainer -Server $Server)
    $found = $null

    if ($null -ne $ById) {
        $found = @($containers | Where-Object -FilterScript { [guid]$_.Id -eq [guid]$ById })

        if ($found.Count -eq 0) {
            $text = "The domain $Domain holds no GPO $(& $braced -Of $ById)"
            throw [GpoHammerException]::new($text, 'Precondition', $identityAdr)
        }
    } else {
        $found = @($containers | Where-Object -Property DisplayName -EQ -Value $ByName)

        if ($found.Count -gt 1) {
            $ids = @($found | ForEach-Object -Process { & $braced -Of $_.Id }) -join ', '
            $text = "$($found.Count) GPOs in $Domain are named '$ByName' ($ids); name one by -Gpo"
            throw [GpoHammerException]::new($text, 'Precondition', $identityAdr)
        }
    }

    if ($found.Count -eq 1) {
        $targetGuid = [guid]$found[0].Id
        $scopes = @(Get-Scope -Server $Server) + @(Get-Scope -Server $Server -Site)
        $links = [System.Collections.Generic.List[string]]::new()

        foreach ($scope in $scopes) {
            foreach ($link in @($scope.LinkOrder.Link)) {
                if ([guid]$link.GpoId -eq $targetGuid) {
                    $links.Add('  ' + $scope.DistinguishedName + $(if (-not $link.Enabled) { ' (disabled)' }))
                }
            }
        }

        if ($links.Count -gt 0) {
            $text = "GPO $(& $braced -Of $targetGuid) '$($found[0].DisplayName)' is linked, so writing it would"
            $text += ' change what computers and users receive; unlink it, or import into another GPO:'
            $text += "`n" + ($links -join "`n") + "`n"
            throw [GpoHammerException]::new($text, 'Precondition', 'docs/prd/0008-gpo-blueprints.md')
        }

        [pscustomobject]@{ Id = $targetGuid; DisplayName = [string]$found[0].DisplayName }
    }
}

# Whether two WMI filters' queries, each a list of { namespace, query }, are the same: the same
# count, and each one's namespace and query the same, in order (decision 474).
$script:BlueprintSameQuery = {
    [CmdletBinding()]
    param ([object[]]$HeldQuery, [object[]]$FilledQuery)

    $same = $HeldQuery.Count -eq $FilledQuery.Count

    for ($index = 0; $same -and $index -lt $HeldQuery.Count; $index++) {
        $same = $HeldQuery[$index]['namespace'] -ceq $FilledQuery[$index]['namespace'] -and
        $HeldQuery[$index]['query'] -ceq $FilledQuery[$index]['query']
    }

    $same
}

# Decision 355: the domain's WMI filter a direct import's filter would bind by name, ignoring case as
# plan does (Get-Binding): its Name and Description when its queries are the blueprint's, else a
# Reason to refuse. All three null when the domain has no filter of the name.
$script:BlueprintDirectFilter = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Domain, [System.Collections.IDictionary]$Filled)

    $ignoringCase = [System.StringComparison]::OrdinalIgnoreCase
    $sameName = @(Get-WmiFilter -Server $Server | Where-Object -FilterScript {
            [string]::Equals([string]$_.Name, [string]$Filled['name'], $ignoringCase)
        })
    $shared = [pscustomobject]@{ Name = $null; Description = $null; Reason = $null }

    foreach ($domainFilter in $sameName) {
        $held = (ConvertTo-WmiFilterDefinition -WmiFilter $domainFilter).Content
        $filterId = '{' + ([guid]$domainFilter.Id).ToString().ToUpperInvariant() + '}'

        if (& $script:BlueprintSameQuery -HeldQuery $held['queries'] -FilledQuery $Filled['queries']) {
            $shared.Name = $held['name']
            $shared.Description = $held['description']
        } else {
            $shared.Reason = "WMI filter $filterId '$($held['name'])' in $Domain has this name and other" +
            ' queries, and other GPOs may use it; rename the filter in the blueprint, or leave it' +
            ' out with -NoWmiFilter'
        }
    }

    $shared
}

# A blueprint's content for a direct import: the parts -NoWmiFilter and -NoPermission skip left out,
# and the target GPO's name in place of the blueprint's.
$script:BlueprintDirectContent = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [string]$GpoName, [string[]]$Skip = @())

    $trimmed = [ordered]@{}

    foreach ($pair in $Content.GetEnumerator()) {
        if ($Skip -cnotcontains $pair.Key) {
            $trimmed[$pair.Key] = $pair.Value
        }
    }

    $trimmed['name'] = $GpoName
    $trimmed
}

# An existing target's definition as the import makes it, in the schema's key order: its own WMI
# filter and permissions where the import keeps them (decision 353), the blueprint's otherwise.
$script:BlueprintDirectKeep = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Made, [System.Collections.IDictionary]$Current, [bool]$KeepWmiFilter,
        [bool]$KeepPermission)

    $kept = [ordered]@{}

    foreach ($key in 'kind', 'name', 'status', 'wmiFilter', 'comment', 'permissions', 'computer', 'user') {
        $from = $Made

        if (($key -ceq 'wmiFilter' -and $KeepWmiFilter) -or ($key -ceq 'permissions' -and $KeepPermission)) {
            $from = $Current
        }

        if (@($from.Keys) -ccontains $key) {
            $kept[$key] = $from[$key]
        }
    }

    $kept
}

# Decision 354: the run's result for the target alone. Path is the blueprint file, the staging folder
# being gone; only the target GPO's and its WMI filter's items are kept, never the Import items for the
# domain's other GPOs. A refusal of the import's own, or plan's, makes the outcome Refused; apply's
# outcome is the run's, PartialApply also when the target's own items remain.
$script:BlueprintDirectResult = {
    [CmdletBinding()]
    param ([object]$Run, [object]$Refusal, [string]$Source, [object]$Server, [string[]]$Definition = @())

    $ownNames = $Definition
    $ours = {
        param ([object[]]$Item)

        @($Item | Where-Object -FilterScript {
                $_.Kind -cin 'gpo', 'wmi-filter' -and $ownNames -ccontains [string]$_.Definition
            })
    }
    $runRefusal = $Refusal
    $drift = @()
    $emptyContent = @()
    $bindings = @()
    $runServer = $Server
    $runMode = 'Plan'
    $writes = @()
    $left = @()

    if ($null -ne $Run) {
        $runMode = $Run.Mode
        $applied = $runMode -ceq 'Apply'
        $ownRefusal = $null -ne $runRefusal

        if ($null -eq $runRefusal) {
            $runRefusal = $Run.Refusal
        }

        if ($null -eq $runRefusal -or ($applied -and -not $ownRefusal)) {
            $drift = @(& $ours -Item @($Run.Drift))
            $emptyContent = @(& $ours -Item @($Run.EmptyContentFile))
            $bindings = @(& $ours -Item @($Run.Binding))
        }

        if ($applied) {
            $writes = @($Run.Write)
            $left = @(& $ours -Item @($Run.Remaining))
        }

        if ($null -ne $Run.Server) {
            $runServer = $Run.Server
        }
    }

    $outcome = 'NoDrift'

    if ($runMode -ceq 'Apply') {
        if ($null -ne $runRefusal -and $writes.Count -eq 0) {
            $outcome = 'Refused'
        } elseif ($null -ne $runRefusal -or $left.Count -gt 0) {
            $outcome = 'PartialApply'
        } else {
            $outcome = 'Applied'
        }
    } elseif ($null -ne $runRefusal) {
        $outcome = 'Refused'
    } elseif ($drift.Count -gt 0) {
        $outcome = 'Drift'
    }

    [pscustomobject]@{
        PSTypeName       = 'GpoHammer.RunResult'
        Mode             = $runMode
        Outcome          = $outcome
        ExitCode         = $script:GpoHammerExitCode[$outcome]
        Path             = $Source
        Server           = $runServer
        Drift            = $drift
        EmptyContentFile = $emptyContent
        Binding          = $bindings
        Write            = $writes
        Remaining        = $left
        # The staging folder has no central store copy beside it, so no note (decision 393).
        Note             = [string[]]@()
        Refusal          = $runRefusal
    }
}


function Import-GpoBlueprint {
    <#
        .SYNOPSIS
            Imports a GPO blueprint into the repo as a GPO definition of this domain.

        .DESCRIPTION
            Emits one GpoHammer.BlueprintImportResult:
            Outcome, Imported or Refused, and ExitCode, 0 or 4; Path, the policy/
            folder as a full path; GpoBlueprint, the blueprint file as a full path; Files, one
            GpoHammer.ImportFile (Path, Kind, Action) for the GPO definition (Written), the WMI
            filter definition (Written, or Reused when the repo holds the same filter), each
            certificate file (Written or Reused), and the bindings file when it is new; Placeholders,
            one GpoHammer.BlueprintImportPlaceholder (Name, Value, Resolved, Source) per header
            entry the body uses;
            Failures, one GpoHammer.BlueprintImportFailure (Placeholder, Value, Reason, Location)
            per failure; Refusal, null or the refusal record.

            Finds the PDC emulator (Get-PdcEmulator), checks and loads the prerequisites on it
            (Test-Prerequisite), reads the blueprint (Get-GpoBlueprint) and policy/ whole
            (Get-DeclarationSet). A blueprint without permissions, as export's -NoPermission writes
            one, takes those New-GPO gives a GPO. Then it resolves in the target domain:
              - each principal placeholder by account name (Get-PrincipalClass), its class matching
                its prefix; the domain's own NetBIOS name is taken off, another domain's prefix
                has the account looked up in that domain, across a trust too;
              - each { domainRid } as the domain SID with the RID, else the forest root's
                (Get-NtAccountName), and each well-known { sid } by name;
              - each certificate file beside the blueprint, its thumbprint checked when given; one
                of the same name already in policy/certificates/ is reused if it is the same;
              - the WMI filter: one of its definition name in the repo is reused when its
                queries match, each one's namespace and query, in order.
            Export's hints left unedited are failures. Then it checks the GPO's name against every
            definition in the repo and every GPO in the domain (Get-GroupPolicyContainer), as apply
            does. Any failure refuses, Precondition, every one listed in
            Failures and the message, and nothing is written.

            Then makes the definition (ConvertFrom-GpoBlueprint), the domain's own names filled
            from the PDC emulator's, and each script file beside the blueprint
            filled the same way and stored as Import-DeclarationSet stores one, a file of the same
            bytes in policy/scripts/ reused, else the first free <name>-<n> taken and the entries
            renamed. Each script folder beside the blueprint has its text files filled and its
            binary files copied unchanged, and is stored as a folder of policy/scripts/: one holding
            the same files is reused, else the first free <name>-<n> is taken and the entries
            renamed. It maps it against the domain's
            central store as plan does (ConvertFrom-GpoDefinition), and writes it with
            Set-DeclarationSet -Existing, which stages the write and reads the repo back.

            -NoWmiFilter and -NoPermission leave the blueprint's part out of the definition, its
            placeholders unresolved: it then has no WMI filter, or the permissions New-GPO gives
.

            With -Request, a GPO blueprint import request (kind: gpo-blueprint-import, checked
            against src/schema/gpo-blueprint-import.schema.json) stands for -GpoBlueprint (relative
            to the folder holding policy/), -Name, -Placeholder, -NoWmiFilter and -NoPermission
. A request that fails its schema is a Refused result, Schema, every error
            listed, GpoBlueprint null, before the domain is read.

            A GpoHammerException from any step is a refusal: the import stops there and returns a
            Refused result with no files and no placeholders, and writes no error record. Any
            other exception is a bug and passes through.

            With -DirectDomainWrite there is no repo: it emits one GpoHammer.RunResult
 instead. It finds the target GPO by -Name or -Gpo
            (Get-GroupPolicyContainer): no GPO of the name, it is created; one that nothing links,
            it is overwritten; refused when it is linked on the domain, an OU or a site (Get-Scope),
            a disabled link included, each link listed, when two GPOs have the name, or when -Gpo
            names none. Then it stages policy/ in a staging folder (New-StagingFolder): an existing
            target imported alone (Import-DeclarationSet -Gpo), its definition replaced by the
            blueprint's, under the target's name; resolves and checks the blueprint as above, the
            target exempt from the name check, and a WMI filter against the domain's filter of its
            name (Get-WmiFilter): other queries are a failure, since other
            GPOs may use it, and the same takes the domain's name and description, so it is left as
            it is; and runs apply on the folder, as Invoke-GpoHammer -AllowUnboundGpo does but with
            no clean-tree gate, or plan under -PlanOnly. The result holds only the
            target's and its WMI filter's drift items, empty content files, bindings and remaining
            items, and every write: Applied (0), PartialApply (5) when a refusal stops it after a
            write or the target's items remain, or NoDrift (0) and Drift (2) under -PlanOnly; Path
            the blueprint file. -NoWmiFilter and
            -NoPermission leave the blueprint's part out, its placeholders unresolved; an existing
            target keeps its own, as it does its permissions when the blueprint has none
. The staging folder is removed in every case (Remove-StagingFolder). A
            refusal, the staging import's and plan's included, is a Refused result (4).

        .PARAMETER Path
            The policy/ folder to import into. A relative path is taken from the current location.

        .PARAMETER Request
            A GPO blueprint import request file, in place of the parameters it names.

        .PARAMETER GpoBlueprint
            The GPO blueprint file, its certificate files beside it.

        .PARAMETER DirectDomainWrite
            Write the blueprint straight into one GPO of the domain, with no repo.

        .PARAMETER Name
            The target GPO's display name: created when no GPO has it. On the repo form, the GPO's
            name in place of the blueprint's name:; a value placeholder only that
            name used is then not resolved.

        .PARAMETER Gpo
            The target GPO's GUID, in place of -Name; the GPO keeps its name.

        .PARAMETER Placeholder
            Placeholder values for this run, by exact name, such as
            @{ group01 = 'RG_T1_Servers_locadm'; value01 = 'files.example.org' }, in place of the
            header's; the blueprint file is not written, and a name left out keeps the header's
            value. A cert placeholder takes a certificate file's name beside the
            blueprint, or @{ file = ...; thumbprint = ... }. A name the header does not hold, a
            reserved one, or a value that does not fit its prefix is a failure, listed with every
            other. Each of the result's Placeholders says its Source, Header or Parameter.

        .PARAMETER PlanOnly
            Report what the write would change, and write nothing.

        .PARAMETER NoWmiFilter
            Skip the blueprint's WMI filter: an existing GPO keeps its own, a new one or a GPO
            definition gets none.

        .PARAMETER NoPermission
            Skip the blueprint's permissions: an existing GPO keeps its own, a new one or a GPO
            definition gets those New-GPO gives a GPO.

        .PARAMETER Domain
            The domain's DNS name. Left out, the settings file's domain, else the signed-in user's domain,
            else the domain this computer is in; a computer in no domain is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from this domain
            controller of the domain instead, by DNS host name or short name. The PDC emulator is
            not contacted.

        .EXAMPLE
            $result = Import-GpoBlueprint -Path '.\policy' -GpoBlueprint '.\share\tier0-restricted.yaml'

            Writes policy\gpos\<name>.yaml, or lists every placeholder that does not resolve.

        .EXAMPLE
            $planArgs = @{ GpoBlueprint = '.\share\tier0-restricted.yaml'; Name = 'Tier 0 Restricted' }
            $result = Import-GpoBlueprint -DirectDomainWrite @planArgs -PlanOnly

            Plans the GPO 'Tier 0 Restricted' as the blueprint makes it; $result.Drift lists each
            change. Without -PlanOnly it writes them, and $result.Write lists each write.

        .EXAMPLE
            $result = Import-GpoBlueprint -Path '.\policy' -Request '.\requests\import-drivemap.yaml'

            Carries out the request: the import it asks for, into .\policy\.
    #>

    # No SupportsShouldProcess: -WhatIf belongs to the adapters (ADR-0001 rule 8), and the writer it
    # calls, Set-DeclarationSet, declares it.
    [CmdletBinding(DefaultParameterSetName = 'Repo')]
    [OutputType('GpoHammer.BlueprintImportResult', ParameterSetName = ('Repo', 'Request'))]
    [OutputType('GpoHammer.RunResult', ParameterSetName = ('DirectName', 'DirectGpo'))]
    param (
        # The policy/ folder.
        [Parameter(Mandatory, ParameterSetName = 'Repo')]
        [Parameter(Mandatory, ParameterSetName = 'Request')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # A GPO blueprint import request, in place of the parameters it names.
        [Parameter(Mandatory, ParameterSetName = 'Request')]
        [ValidateNotNullOrEmpty()]
        [string]$Request,

        # The GPO blueprint file.
        [Parameter(Mandatory, ParameterSetName = 'Repo')]
        [Parameter(Mandatory, ParameterSetName = 'DirectName')]
        [Parameter(Mandatory, ParameterSetName = 'DirectGpo')]
        [ValidateNotNullOrEmpty()]
        [string]$GpoBlueprint,

        # Write into the domain, with no repo.
        [Parameter(Mandatory, ParameterSetName = 'DirectName')]
        [Parameter(Mandatory, ParameterSetName = 'DirectGpo')]
        [switch]$DirectDomainWrite,

        # The target GPO, by its display name; on the repo form, the GPO's name.
        [Parameter(Mandatory, ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'Repo')]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The target GPO, by its GUID.
        [Parameter(Mandatory, ParameterSetName = 'DirectGpo')]
        [guid]$Gpo,

        # Placeholder values for this run, in place of the header's.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [hashtable]$Placeholder = @{},

        # Plan only: write nothing.
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$PlanOnly,

        # Skip the blueprint's WMI filter.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$NoWmiFilter,

        # Skip the blueprint's permissions.
        [Parameter(ParameterSetName = 'Repo')]
        [Parameter(ParameterSetName = 'DirectName')]
        [Parameter(ParameterSetName = 'DirectGpo')]
        [switch]$NoPermission,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        # The parameters as this run takes them: a request (decision 421) may set them.
        $skipWmiFilter = $NoWmiFilter.IsPresent
        $skipPermission = $NoPermission.IsPresent
        $givenValue = $Placeholder
        $targetName = $Name
        $direct = $PSCmdlet.ParameterSetName -clike 'Direct*'
        $full = $null
        $source = $null
        $requestFile = $null
        $nameGiven = $PSBoundParameters.ContainsKey('Name')

        if (-not $direct) {
            $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        }

        if ($PSCmdlet.ParameterSetName -ceq 'Request') {
            $requestFile = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Request)
        } else {
            $source = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($GpoBlueprint)
        }
        $files = [object[]]@()
        $placeholders = [object[]]@()
        $failures = [System.Collections.Generic.List[object]]::new()
        $refusal = $null
        $server = $null
        $stage = $null
        $existing = $null
        $existingDefinition = $null
        $ownDefinition = [System.Collections.Generic.List[string]]::new()
        $run = $null
        $written = $null

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the
        # result. Every other exception passes through untouched; the finally removes the staging
        # folder (decision 342 item 12).
        try {
            # Decision 421: a request file stands for the parameters it names; its blueprint path is
            # relative to the folder holding policy/.
            if ($null -ne $requestFile) {
                $asked = & $script:GpoBlueprintRequestRead -Path $requestFile -Kind 'gpo-blueprint-import'
                $repoFolder = Split-Path -Path $full -Parent
                $requestBlueprint = [System.IO.Path]::Combine($repoFolder, $asked['blueprint'])
                $source = [System.IO.Path]::GetFullPath($requestBlueprint)
                $skipWmiFilter = [bool]($asked['noWmiFilter'] -eq $true)
                $skipPermission = [bool]($asked['noPermission'] -eq $true)
                $givenValue = @{}

                if ($asked.Contains('name')) {
                    $targetName = [string]$asked['name']
                    $nameGiven = $true
                }

                if ($asked.Contains('placeholders')) {
                    foreach ($pair in $asked['placeholders'].GetEnumerator()) {
                        $givenValue[[string]$pair.Key] = $pair.Value
                    }
                }
            }

            $dcFile = if ($direct) { '' } else { [System.IO.Path]::Combine($full, $script:SettingsFileLeaf) }
            # The domain setting (decision 521): a repo's settings file that names a domain, names this run's.
            $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
            $domainName = & $script:SettingsFileRunDomain -Path $dcFile -Domain $givenDomain

            $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
            $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
            $server = $pdc.Name
            $null = Test-Prerequisite -Server $pdc.Name
            $blueprint = Get-GpoBlueprint -Path $source
            $given = $blueprint.Content
            # Decision 416: -Placeholder's values in place of the header's, for this run.
            $givenRead = & $script:BlueprintImportGiven -Header $blueprint.Placeholders -Given $givenValue
            $filledHeader = $givenRead.Header
            $failures.AddRange([object[]]$givenRead.Failure)

            if (-not $direct -and $nameGiven) {
                $given = & $script:BlueprintDirectContent -Content $given -GpoName $targetName
            }

            # Decision 421: on the repo form, the skipped parts are left out of the definition; it
            # then has no WMI filter, and New-GPO's permissions (decision 353).
            if (-not $direct -and ($skipWmiFilter -or $skipPermission)) {
                $skipArgs = @{ Content = $given; GpoName = [string]$given['name'] }
                $given = & $script:BlueprintDirectContent @skipArgs -Skip @(
                    if ($skipWmiFilter) { 'wmiFilter' }
                    if ($skipPermission) { 'permissions' }
                )
            }

            if ($direct) {
                $targetArgs = @{ Server = $pdc.Name; Domain = $pdc.Domain; ByName = $targetName }

                if ($PSCmdlet.ParameterSetName -ceq 'DirectGpo') {
                    $targetArgs.ByName = $null
                    $targetArgs.ById = $Gpo
                }

                $existing = & $script:BlueprintDirectTarget @targetArgs
                $stage = New-StagingFolder -Confirm:$false
                $full = $stage.FullName

                if ($null -ne $existing) {
                    $importArgs = @{ Path = $full; Gpo = $existing.Id; Domain = $domainName }

                    if ($PSBoundParameters.ContainsKey('OverridePdcEmulator')) {
                        $importArgs.OverridePdcEmulator = $OverridePdcEmulator
                    }

                    $imported = Import-DeclarationSet @importArgs

                    if ($null -ne $imported.Refusal) {
                        throw $imported.Refusal.Exception
                    }

                    $staged = @($imported.File | Where-Object -Property Kind -CEQ -Value 'gpo')
                    $existingDefinition = [System.IO.Path]::GetFileNameWithoutExtension($staged[0].Path)
                }

                $gpoName = if ($null -ne $existing) { $existing.DisplayName } else { $targetName }
                $directArgs = @{ Content = $given; GpoName = $gpoName }
                $given = & $script:BlueprintDirectContent @directArgs -Skip @(
                    if ($skipWmiFilter) { 'wmiFilter' }
                    if ($skipPermission) { 'permissions' }
                )
            }

            $set = Get-DeclarationSet -Path $full
            # Decision 353: a blueprint without permissions gives the definition New-GPO's.
            $body = & $script:BlueprintWithNewGpoPermission -Content $given
            $useArgs = @{
                Content      = $body
                ScriptFile   = $blueprint.ScriptFile
                ScriptFolder = $blueprint.ScriptFolder
            }
            $uses = & $script:BlueprintExportUse @useArgs
            $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
            $own = $pdc.NetBiosName + '\'
            $hints = [string[]]@($script:BlueprintExportHint.Values)
            $resolved = @{}
            $shown = [ordered]@{}
            $lookup = [ordered]@{}
            $certificates = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoreCase)
            $reused = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)

            # Item 27.9: the GPO's and the WMI filter's names as -Redact writes them.
            if ([string]$body['name'] -ceq '<name>') {
                $reason = "is export's hint; set the GPO's name"
                $failArgs = @{ Placeholder = 'name'; Value = '<name>'; Reason = $reason }
                $failures.Add((& $script:BlueprintImportFailure @failArgs))
            }

            if ($body.Contains('wmiFilter') -and [string]$body['wmiFilter']['name'] -ceq '<wmi filter>') {
                $failArgs = @{
                    Placeholder = 'wmiFilter.name'
                    Value       = '<wmi filter>'
                    Reason      = "is export's hint; set the WMI filter's name"
                }
                $failures.Add((& $script:BlueprintImportFailure @failArgs))
            }

            foreach ($pair in $filledHeader.GetEnumerator()) {
                $placeholderName = [string]$pair.Key

                # Used only in a part -NoWmiFilter or -NoPermission skipped: nothing to resolve.
                if (-not $uses.Contains($placeholderName)) {
                    continue
                }

                $prefix = $placeholderName -creplace '[0-9]+$', ''
                $value = $pair.Value
                $location = [string[]]$uses[$placeholderName].ToArray()
                $fail = @{ Placeholder = $placeholderName; Value = $value; Location = $location }

                if ($prefix -ceq 'cert') {
                    $fail.Value = [string]$value['file']

                    if ($fail.Value -ceq '<file>') {
                        $fail.Reason = "is export's hint; name a certificate file beside the blueprint"
                    } else {
                        $folder = Split-Path -Path $source -Parent
                        $read = & $script:BlueprintImportCertificate -Folder $folder -Value $value
                        $fail.Reason = $read.Reason

                        if ($null -eq $read.Reason -and $set.CertificateFile.ContainsKey($fail.Value)) {
                            $held = $set.CertificateFile[$fail.Value]

                            if ([System.Linq.Enumerable]::SequenceEqual($held, $read.Der)) {
                                $null = $reused.Add($fail.Value)
                            } else {
                                $fail.Reason = "policy/certificates/$($fail.Value) holds another certificate;" +
                                ' rename the file'
                            }
                        } elseif ($null -eq $read.Reason) {
                            $certificates[$fail.Value] = $read.Der
                        }

                        if ($null -eq $fail.Reason) {
                            $file = $fail.Value
                            $resolved[$placeholderName] = [ordered]@{ file = $file; thumbprint = $read.Thumbprint }
                            $certificateShown = [pscustomobject]@{ Value = $file; Resolved = $read.Thumbprint }
                            $shown[$placeholderName] = $certificateShown
                        }
                    }
                } elseif ([string]$value -cin $hints) {
                    $fail.Reason = "is export's hint; replace it with what this domain uses"
                } elseif ($prefix -ceq 'value') {
                    $resolved[$placeholderName] = [string]$value
                    $shown[$placeholderName] = [pscustomobject]@{ Value = $value; Resolved = $value }
                } else {
                    $account = [string]$value

                    if ($account.StartsWith($own, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $account = $account.Substring($own.Length)
                    }

                    # Decision 436: another domain's prefix is kept; Get-PrincipalClass asks that domain.
                    $lookup[$placeholderName] = $account
                }

                if ($fail.Contains('Reason') -and $null -ne $fail.Reason) {
                    $failures.Add((& $script:BlueprintImportFailure @fail))
                }
            }

            # Items 27.4 and 2: each account looked up by name, its class its prefix's.
            $classArgs = @{ Server = $pdc.Name; Sid = @(); Name = [string[]]@($lookup.Values) }
            $byKey = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

            foreach ($found in @(Get-PrincipalClass @classArgs)) {
                $byKey[$found.Key] = $found
            }

            foreach ($pair in $lookup.GetEnumerator()) {
                $prefix = $pair.Key -creplace '[0-9]+$', ''
                $found = $byKey[$pair.Value]
                $value = $filledHeader[$pair.Key]
                $location = [string[]]$uses[$pair.Key].ToArray()
                $fail = @{ Placeholder = $pair.Key; Value = $value; Location = $location }

                $slash = $pair.Value.IndexOf('\')
                $where = $pdc.Domain

                if ($slash -ge 0) {
                    $where = $pair.Value.Substring(0, $slash)
                }

                if ($null -eq $found.Class -and $slash -ge 0) {
                    $fail.Reason = "no group, user or computer has this name in $where, or Windows on" +
                    " $($pdc.Domain) cannot reach $where (not in the forest, not trusted, or the trust is down)"
                } elseif ($null -eq $found.Class) {
                    $fail.Reason = "no group, user or computer has this name in $where"
                } elseif ($found.Class -cne $prefix) {
                    $fail.Reason = "is a $($found.Class) in $where; $($pair.Key) names a $prefix"
                } else {
                    $resolved[$pair.Key] = [ordered]@{ sid = $found.Sid; name = $found.Name }
                    $account = "$($found.Name) ($($found.Sid))"
                    $shown[$pair.Key] = [pscustomobject]@{ Value = $value; Resolved = $account }
                }

                if ($fail.Contains('Reason')) {
                    $failures.Add((& $script:BlueprintImportFailure @fail))
                }
            }

            # Items 27.6 and 27.7: fixed RIDs in the domain, else the forest root; well-known SIDs.
            $builtin = & $script:BlueprintImportBuiltin -Content $body
            $rids = [string[]]@($builtin.DomainRid.Keys)
            $wellKnown = [string[]]@($builtin.Sid.Keys)
            $asked = [string[]]@($rids | ForEach-Object -Process { "$($pdc.Sid)-$_" }) + $wellKnown
            $named = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)

            foreach ($found in @(Get-NtAccountName -Server $pdc.Name -Sid $asked)) {
                $named[$found.Sid] = $found.Name
            }

            $rootRids = [string[]]@(
                foreach ($rid in $rids) {
                    if ($null -eq $named["$($pdc.Sid)-$rid"] -and $pdc.ForestRootSid -ne $pdc.Sid) {
                        $rid
                    }
                }
            )
            $rootAsked = [string[]]@($rootRids | ForEach-Object -Process { "$($pdc.ForestRootSid)-$_" })

            if ($rootAsked.Count -gt 0) {
                foreach ($found in @(Get-NtAccountName -Server $pdc.Name -Sid $rootAsked)) {
                    $named[$found.Sid] = $found.Name
                }
            }

            $ridMap = @{}

            foreach ($rid in $rids) {
                $sid = "$($pdc.Sid)-$rid"

                if ($null -eq $named[$sid] -and $rid -cin $rootRids) {
                    $sid = "$($pdc.ForestRootSid)-$rid"
                }

                if ($null -eq $named[$sid]) {
                    $failArgs = @{
                        Placeholder = "domainRid: $rid"
                        Value       = [int]$rid
                        Reason      = "is in neither $($pdc.Domain) nor its forest root"
                        Location    = [string[]]$builtin.DomainRid[$rid].ToArray()
                    }
                    $failures.Add((& $script:BlueprintImportFailure @failArgs))
                } else {
                    $ridMap[$rid] = [ordered]@{ sid = $sid; name = $named[$sid] }
                }
            }

            $nameMap = @{}

            foreach ($sid in $wellKnown) {
                if ($null -eq $named[$sid]) {
                    $failArgs = @{
                        Placeholder = $sid
                        Value       = $sid
                        Reason      = "has no name in $($pdc.Domain)"
                        Location    = [string[]]$builtin.Sid[$sid].ToArray()
                    }
                    $failures.Add((& $script:BlueprintImportFailure @failArgs))
                } else {
                    $nameMap[$sid] = $named[$sid]
                }
            }

            # Items 27.11, 27.12 and 27.16: the names the definitions take, once their values fill.
            $fill = [pscustomobject]@{ Errors = [System.Collections.Generic.List[string]]::new() }
            $gpoName = & $script:BlueprintFill -Text ([string]$body['name']) -Placeholder $resolved -State $fill
            $filterName = $null
            $filterReused = $false
            $sharedFilter = $null

            if ($fill.Errors.Count -eq 0 -and $gpoName -cne '<name>') {
                $definitionName = New-DefinitionName -Name $gpoName

                # The direct form's target is exempt: the blueprint overwrites it (decision 342 item 4).
                foreach ($pair in $set.Gpo.GetEnumerator()) {
                    $held = $pair.Value
                    $heldName = & $script:DefinitionNameNormal -Text ([string]$held.Content['name'])

                    if ($heldName -ceq $definitionName -and $pair.Key -cne $existingDefinition) {
                        $failArgs = @{
                            Placeholder = 'name'
                            Value       = $gpoName
                            Reason      = "makes the definition name '$definitionName', as $($held.Path) does"
                        }
                        $failures.Add((& $script:BlueprintImportFailure @failArgs))
                    }
                }

                foreach ($container in @(Get-GroupPolicyContainer -Server $pdc.Name)) {
                    $isTarget = $null -ne $existing -and [guid]$container.Id -eq $existing.Id

                    if ((& $script:DefinitionNameNormal -Text $container.DisplayName) -ceq $definitionName -and
                        -not $isTarget) {
                        $id = '{' + ([guid]$container.Id).ToString().ToUpperInvariant() + '}'
                        $failArgs = @{
                            Placeholder = 'name'
                            Value       = $gpoName
                            Reason      = "makes the definition name '$definitionName', as GPO $id" +
                            " '$($container.DisplayName)' in $($pdc.Domain) does; apply would refuse to create it"
                        }
                        $failures.Add((& $script:BlueprintImportFailure @failArgs))
                    }
                }
            }

            if ($body.Contains('wmiFilter')) {
                $embedded = $body['wmiFilter']
                $filled = @{}

                $fillArgs = @{ Text = [string]$embedded['name']; Placeholder = $resolved; State = $fill }
                $filled['name'] = & $script:BlueprintFill @fillArgs
                $filled['queries'] = [object[]]@(foreach ($embeddedQuery in $embedded['queries']) {
                        $filledQuery = @{}

                        foreach ($field in 'namespace', 'query') {
                            $fillArgs = @{
                                Text        = [string]$embeddedQuery[$field]
                                Placeholder = $resolved
                                State       = $fill
                            }
                            $filledQuery[$field] = & $script:BlueprintFill @fillArgs
                        }

                        $filledQuery
                    })

                if ($fill.Errors.Count -eq 0 -and $filled['name'] -cne '<wmi filter>') {
                    $filterName = New-DefinitionName -Name $filled['name']

                    if ($set.WmiFilter.ContainsKey($filterName)) {
                        $held = $set.WmiFilter[$filterName]
                        $sameArgs = @{ HeldQuery = $held.Content['queries']; FilledQuery = $filled['queries'] }
                        $same = & $script:BlueprintSameQuery @sameArgs

                        if ($same) {
                            $filterReused = $true
                        } else {
                            $failArgs = @{
                                Placeholder = 'wmiFilter.name'
                                Value       = $filled['name']
                                Reason      = "$($held.Path) is a WMI filter of this name with other queries;" +
                                ' rename the filter in the blueprint'
                            }
                            $failures.Add((& $script:BlueprintImportFailure @failArgs))
                        }
                    } elseif ($direct) {
                        # Decision 355: plan binds the domain's filter of this name, which other GPOs may use.
                        $shareArgs = @{ Server = $pdc.Name; Domain = $pdc.Domain; Filled = $filled }
                        $sharedFilter = & $script:BlueprintDirectFilter @shareArgs

                        if ($null -ne $sharedFilter.Reason) {
                            $failArgs = @{
                                Placeholder = 'wmiFilter.name'
                                Value       = $filled['name']
                                Reason      = $sharedFilter.Reason
                            }
                            $failures.Add((& $script:BlueprintImportFailure @failArgs))
                        }
                    }
                }
            }

            if ($failures.Count -gt 0) {
                $noun = if ($failures.Count -eq 1) { 'failure' } else { 'failures' }
                $text = "GPO blueprint '$source' does not import into $($pdc.Domain) ($($failures.Count) $noun):"

                foreach ($one in $failures) {
                    $text += "`n  $($one.Placeholder) '$($one.Value)': $($one.Reason)"
                }

                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintImportAdr)
            }

            $fromArgs = @{ Content = $body; Placeholder = $resolved; DomainRid = $ridMap }
            $target = [pscustomobject]@{
                NetBiosName       = $pdc.NetBiosName
                DnsName           = $pdc.Domain
                DistinguishedName = $pdc.DistinguishedName
            }
            $fromArgs.ScriptFile = $blueprint.ScriptFile
            $fromArgs.ScriptFolder = $blueprint.ScriptFolder
            $made = ConvertFrom-GpoBlueprint @fromArgs -WellKnownName $nameMap -Domain $target
            $gpoKey = $made.Name

            # Decision 355: the domain's filter of the name, unchanged, so apply leaves it alone.
            if ($null -ne $sharedFilter -and $null -ne $sharedFilter.Name -and $null -ne $made.WmiFilter) {
                $made.WmiFilter['name'] = $sharedFilter.Name
                $made.WmiFilter['description'] = $sharedFilter.Description
            }

            # The direct form overwrites the target's own definition, keeping the parts skipped.
            if ($null -ne $existingDefinition) {
                $gpoKey = $existingDefinition
                $keepArgs = @{
                    Made           = $made.Gpo
                    Current        = $set.Gpo[$existingDefinition].Content
                    KeepWmiFilter  = $skipWmiFilter
                    KeepPermission = $skipPermission -or -not $blueprint.Content.Contains('permissions')
                }
                $made.Gpo = & $script:BlueprintDirectKeep @keepArgs
            }

            # Decision 350: each script filled is stored as import stores one (decision 202), reusing
            # a file of the same bytes or taking the first free name, and the entries name it.
            $scriptTaken = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoreCase)
            $scriptAdded = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoreCase)
            $scriptStored = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

            foreach ($pair in $set.ScriptFile.GetEnumerator()) {
                $scriptTaken[$pair.Key] = $pair.Value
            }

            foreach ($pair in $made.ScriptFile.GetEnumerator()) {
                $stored = [pscustomobject]@{ Name = $pair.Key; Content = $pair.Value; File = "'$($pair.Key)'" }
                $fileArgs = @{ Stored = $stored; Taken = $scriptTaken; Added = $scriptAdded }
                $scriptStored[$pair.Key] = & $script:ImportContentScriptFile @fileArgs
            }

            foreach ($entry in @(& $script:BlueprintScriptEntry -Content $made.Gpo)) {
                $entry['file'] = $scriptStored[[string]$entry['file']]
            }

            # Decision 628: each script folder filled is stored as import stores one (decision 616 item 3),
            # reusing a folder of the same tree or taking the first free <name>-<n>; the entries name it.
            $folderTaken = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
            $folderAdded = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
            $folderStored = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

            foreach ($pair in $set.ScriptFolder.GetEnumerator()) {
                $folderTaken[[string]$pair.Key] = $pair.Value
            }

            foreach ($pair in $made.ScriptFolder.GetEnumerator()) {
                $tree = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoreCase)

                foreach ($inner in $pair.Value.GetEnumerator()) {
                    $tree[[string]$inner.Key] = [byte[]]$inner.Value
                }

                $folderArgs = @{ Name = [string]$pair.Key; Tree = $tree }
                $folderArgs.Taken = $folderTaken
                $folderArgs.Added = $folderAdded
                $folderStored[[string]$pair.Key] = & $script:ImportContentScriptFolder @folderArgs
            }

            foreach ($entry in @(& $script:BlueprintScriptFolderEntry -Content $made.Gpo)) {
                $entry['folder'] = $folderStored[[string]$entry['folder']]
            }

            # Item 27.17: mapped as plan maps it, against the domain's own central store.
            $allFiles = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoreCase)

            foreach ($pair in $set.CertificateFile.GetEnumerator()) {
                $allFiles[$pair.Key] = $pair.Value
            }

            foreach ($pair in $certificates.GetEnumerator()) {
                $allFiles[$pair.Key] = $pair.Value
            }

            $storePath = '\\{0}\SYSVOL\{1}\Policies\PolicyDefinitions' -f $pdc.Name, $pdc.Domain
            $store = Get-CentralStore -Path $storePath
            $mapArgs = @{ CentralStore = $store; Content = $made.Gpo; CertificateFile = $allFiles }
            $null = ConvertFrom-GpoDefinition @mapArgs -ScriptFile $scriptTaken -ScriptFolder $folderTaken

            $ordinal = [System.StringComparer]::Ordinal
            $content = [pscustomobject]@{
                PSTypeName       = 'GpoHammer.DeclarationSetContent'
                Gpo              = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                WmiFilter        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                LinkOrder        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                GpoBinding       = $set.Bindings.Gpo
                WmiFilterBinding = $set.Bindings.WmiFilter
                CertificateFile  = $certificates
                ScriptFile       = $scriptAdded
                ScriptFolder     = $folderAdded
                Cleanup          = [System.Collections.Generic.List[object]]::new()
                Note             = [string[]]@()
            }
            $content.Gpo[$gpoKey] = $made.Gpo
            $ownDefinition.Add($gpoKey)

            if (@($made.Gpo.Keys) -ccontains 'wmiFilter') {
                $ownDefinition.Add([string]$made.Gpo['wmiFilter'])
            }

            if ($null -ne $made.WmiFilter -and -not $filterReused) {
                $content.WmiFilter[$made.WmiFilterName] = $made.WmiFilter
            }

            $hadBindings = Test-Path -LiteralPath $set.Bindings.Path -PathType Leaf

            # Confirmed here: an import never prompts (ADR-0006 rule 9).
            $written = Set-DeclarationSet -Path $full -Content $content -Existing -Confirm:$false

            if ($direct) {
                # The staging folder no repo holds has no settings file and passes no gate (decisions
                # 356 and 408).
                $runArgs = @{ Mode = 'Plan'; Path = $full; Domain = $domainName; SkipCleanTreeGate = $true }

                if (-not $PlanOnly.IsPresent) {
                    # The domain's other GPOs are unbound in the staging folder (decision 356).
                    $runArgs.Mode = 'Apply'
                    $runArgs.AllowUnboundGpo = $true
                }

                if ($PSBoundParameters.ContainsKey('OverridePdcEmulator')) {
                    $runArgs.OverridePdcEmulator = $OverridePdcEmulator
                }

                $run = Invoke-Run @runArgs
            }

            $files = [object[]]@(
                & $script:BlueprintImportFile -Path $written.Gpo[$gpoKey].Path -Kind 'gpo' -Action 'Written'

                if ($null -ne $made.WmiFilter) {
                    $action = if ($filterReused) { 'Reused' } else { 'Written' }
                    $filterPath = $written.WmiFilter[$made.WmiFilterName].Path
                    & $script:BlueprintImportFile -Path $filterPath -Kind 'wmi-filter' -Action $action
                }

                foreach ($pair in $resolved.GetEnumerator()) {
                    if ($pair.Key -clike 'cert*') {
                        $file = [string]$pair.Value['file']
                        $certificateFolder = Join-Path -Path $full -ChildPath 'certificates'
                        $certificatePath = Join-Path -Path $certificateFolder -ChildPath $file
                        $action = if ($reused.Contains($file)) { 'Reused' } else { 'Written' }
                        & $script:BlueprintImportFile -Path $certificatePath -Kind 'certificate' -Action $action
                    }
                }

                $scriptFolder = Join-Path -Path $full -ChildPath 'scripts'

                foreach ($scriptName in @($scriptStored.Values | Select-Object -Unique)) {
                    $scriptPath = Join-Path -Path $scriptFolder -ChildPath $scriptName
                    $action = if ($scriptAdded.ContainsKey($scriptName)) { 'Written' } else { 'Reused' }
                    & $script:BlueprintImportFile -Path $scriptPath -Kind 'script' -Action $action
                }

                foreach ($folderName in @($folderStored.Values | Select-Object -Unique)) {
                    $treeAction = if ($folderAdded.ContainsKey($folderName)) { 'Written' } else { 'Reused' }
                    $treePath = Join-Path -Path $scriptFolder -ChildPath $folderName

                    foreach ($inner in @($folderTaken[$folderName].Keys)) {
                        $innerPath = Join-Path -Path $treePath -ChildPath $inner
                        & $script:BlueprintImportFile -Path $innerPath -Kind 'script' -Action $treeAction
                    }
                }

                if (-not $hadBindings) {
                    & $script:BlueprintImportFile -Path $written.Bindings.Path -Kind 'bindings' -Action 'Written'
                }
            )

            $placeholders = [object[]]@(
                # Every one the body uses: a direct import's skipped parts resolve none.
                foreach ($placeholderName in @($filledHeader.Keys | Where-Object -FilterScript {
                            $shown.Contains($_) })) {
                    [pscustomobject]@{
                        PSTypeName = 'GpoHammer.BlueprintImportPlaceholder'
                        Name       = [string]$placeholderName
                        Value      = $shown[$placeholderName].Value
                        Resolved   = $shown[$placeholderName].Resolved
                        Source     = if ($givenRead.FromParameter -ccontains $placeholderName) {
                            'Parameter'
                        } else {
                            'Header'
                        }
                    }
                }
            )
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
            $files = [object[]]@()
            $placeholders = [object[]]@()
        } finally {
            if ($null -ne $stage) {
                Remove-StagingFolder -Path $stage.FullName -Confirm:$false
            }
        }

        if ($direct) {
            $resultArgs = @{ Run = $run; Refusal = $refusal; Source = $source; Server = $server }
            & $script:BlueprintDirectResult @resultArgs -Definition $ownDefinition.ToArray()
        } else {
            $outcome = if ($null -ne $refusal) { 'Refused' } else { 'Imported' }

            [pscustomobject]@{
                PSTypeName   = 'GpoHammer.BlueprintImportResult'
                Outcome      = $outcome
                ExitCode     = $script:BlueprintImportExitCode[$outcome]
                Path         = $full
                GpoBlueprint = $source
                Files        = $files
                Placeholders = $placeholders
                Failures     = $failures.ToArray()
                Refusal      = $refusal
            }
        }
    }
}
