# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The settings file reader and writer - PRD-0028, project decisions 372, 373 and 408.
#
# policy/gpohammer.yaml says how a policy folder is run. Every policy folder has one (decision 408
# item 2): plan, apply and validate refuse a folder without it. It is parsed and checked by the
# declaration reader's own blocks (src/adapters/Declaration.ps1, which shares this module's script
# scope), against src/schema/settings.schema.json. Its settings are the working mode and the re-apply
# interval (decisions 409 and 410).

$script:SettingsFileAdr = 'docs/adr/0006-output-and-errors.md'
$script:SettingsFileSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/settings.schema.json'
$script:SettingsFileLeaf = 'gpohammer.yaml'
$script:SettingsFileWorkingMode = [string[]]@('folder', 'git-push', 'git-pr')

$script:SettingsFileReader = [pscustomobject]@{
    Header = 'Settings file failed validation'
    Adr    = $script:SettingsFileAdr
    Noun   = 'the settings file'
}

# The message for a policy/ folder with no settings file (decision 408 item 2).
$script:SettingsFileMissing = 'does not exist; every policy folder says how its changes reach the domain ' +
'(workingMode: folder, git-push or git-pr) in gpohammer.yaml: make it with Set-SettingsFile'

# What a refusal of a file with no domain adds: the one command that fixes an old folder (decision 408
# made the file required; the domain setting added a key to it).
$script:SettingsFileDomainFix = '; fix it with Set-SettingsFile -Path <the policy folder> ' +
'-Domain <the domain''s DNS name>'

# The settings file read, collecting instead of refusing (validate, project decision 261): Errors, its
# error records, each with its Adr; Entry, its parse, null for no file or one with an error; and
# Parsed, the parse even when the schema refused it (null only when it did not parse). A
# missing file is one error record with no position. Without Collect, a YAML syntax error refuses at
# once, its cause kept.
$script:SettingsFileReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Collect)

    $errors = [System.Collections.Generic.List[object]]::new()
    $entry = $null

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        & $script:DeclarationYamlCheck

        $parseArgs = @{ File = 0; Path = $Path; Reader = $script:SettingsFileReader; Collect = $Collect }
        $one = & $script:DeclarationParse @parseArgs
        $errors.AddRange([object[]]$one.Errors)
        $entry = $one.Read

        if ($null -ne $entry) {
            $loaded = & $script:DeclarationSchemaLoad -Path $script:SettingsFileSchemaPath

            foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
                if ($record.Message -cmatch "^the top level is missing .*'domain'") {
                    $record.Message += $script:SettingsFileDomainFix
                    $record.Text += $script:SettingsFileDomainFix
                }

                $errors.Add($record)
            }
        }
    } else {
        $missingArgs = @{ File = 0; Path = $Path; Line = 0; Column = 0 }
        $errors.Add((& $script:DeclarationError @missingArgs -Message $script:SettingsFileMissing))
    }

    $parsed = $entry

    if ($errors.Count -gt 0) {
        $entry = $null
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:SettingsFileReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Entry = $entry; Parsed = $parsed }
}

# The GpoHammer.SettingsFile for a parse.
$script:SettingsFileObject = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $storeNamed = ''

    if ($Entry.Content.Contains('centralStore')) {
        $storeNamed = [string]$Entry.Content['centralStore']
    }

    $group = $null

    if ($Entry.Content.Contains('applyGroup')) {
        $named = $Entry.Content['applyGroup']
        $group = New-Principal -Sid ([string]$named['sid']) -Name ([string]$named['name'])
    }

    $role = $script:SettingsFileRoleDefault
    $mirrorInterval = $script:SettingsFileMirrorIntervalDefault

    if ($Entry.Content.Contains('role')) {
        $role = [string]$Entry.Content['role']
    }

    if ($Entry.Content.Contains('mirrorInterval')) {
        $mirrorInterval = [string]$Entry.Content['mirrorInterval']
    }

    $dcNamed = ''

    if ($Entry.Content.Contains('overridePdcEmulator')) {
        $dcNamed = [string]$Entry.Content['overridePdcEmulator']
    }

    [pscustomobject]@{
        PSTypeName          = 'GpoHammer.SettingsFile'
        Path                = $Path
        Domain              = [string]$Entry.Content['domain']
        WorkingMode         = [string]$Entry.Content['workingMode']
        ReapplyInterval     = [string]$Entry.Content['reapplyInterval']
        CentralStore        = $storeNamed
        ApplyGroup          = $group
        Role                = $role
        MirrorInterval      = $mirrorInterval
        OverridePdcEmulator = $dcNamed
    }
}

# The domain controller a command uses (decision 520): the run parameter when it is not empty, else the
# one the settings file at Path names when that file exists and parses, else '' (the PDC emulator).
$script:SettingsFileController = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Override)

    $chosen = ''

    if ($Override.Length -gt 0) {
        $chosen = $Override
    } elseif (Test-Path -LiteralPath $Path -PathType Leaf) {
        $all = & $script:SettingsFileReadAll -Path $Path -Collect $true

        if ($null -ne $all.Entry -and $all.Entry.Content.Contains('overridePdcEmulator')) {
            $chosen = [string]$all.Entry.Content['overridePdcEmulator']
        }
    }

    $chosen
}

# What two DNS names are compared by: no trailing dot, any case.
$script:SettingsFileDomainKey = {
    [CmdletBinding()]
    param ([string]$Name)

    $Name.TrimEnd('.').ToLowerInvariant()
}

# The domain a command works in (the domain setting): the one the settings file at Path names, else the
# run parameter, else ''. A run parameter that names another domain than the file's is refused, as a
# policy folder belongs to one domain; DNS names compare in any case, a trailing dot ignored. Reads the
# file as validate does, so a file refused for another setting still holds its domain; a missing file, or
# one that names none, gives the run parameter (Get-SettingsFile refuses it where the file is required).
$script:SettingsFileDomain = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Domain)

    $chosen = $Domain

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $all = & $script:SettingsFileReadAll -Path $Path -Collect $true
        $held = ''

        if ($null -ne $all.Parsed -and $all.Parsed.Content -is [System.Collections.IDictionary] -and
            $all.Parsed.Content.Contains('domain')) {
            $held = [string]$all.Parsed.Content['domain']
        }

        if ($held.Length -gt 0) {
            $isDifferent = $Domain.Length -gt 0 -and
            (& $script:SettingsFileDomainKey -Name $Domain) -cne (& $script:SettingsFileDomainKey -Name $held)

            if ($isDifferent) {
                $text = "The run names domain '$Domain', but '$Path' names domain '$held': a policy folder " +
                "belongs to one domain. Use -Domain '$held' (or leave -Domain out) with this folder, or " +
                "make a folder for '$Domain'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsFileAdr)
            }

            $chosen = $held
        }
    }

    $chosen
}

# The domain a run works in, never empty: the run parameter, else the settings file's domain (see
# SettingsFileDomain, which also refuses a run parameter that differs from the file), else the logon domain
# ($env:UserDnsDomain), else the machine's (Get-ADDomain -Current LocalComputer). A machine in no domain, or
# whose domain cannot be read, is refused Precondition, naming -Domain, the cause kept (decision 591 item 4).
# The one place the logon domain is read: a command's -Domain parameter has no default.
$script:SettingsFileRunDomain = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Domain)

    $chosen = & $script:SettingsFileDomain -Path $Path -Domain $Domain

    if ([string]::IsNullOrEmpty($chosen)) {
        $chosen = [string]$env:UserDnsDomain
    }

    if ([string]::IsNullOrEmpty($chosen)) {
        $refusal = 'No domain is named and this machine is in no domain, or its domain cannot be read: pass ' +
        '-Domain with the domain''s DNS name'

        try {
            $chosen = [string](Get-ADDomain -Current LocalComputer -ErrorAction Stop).DNSRoot
        } catch {
            $text = "$refusal ($($_.Exception.Message))"
            throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsFileAdr, $_.Exception)
        }

        if ([string]::IsNullOrEmpty($chosen)) {
            throw [GpoHammerException]::new($refusal, 'Precondition', $script:SettingsFileAdr)
        }
    }

    $chosen
}

# The central store folder a settings file entry names (decision 465), as a full path: a relative one is
# taken from the repo, the folder that holds policy/. Empty for no entry (a missing or refused file) and
# for a file that names none.
$script:SettingsFileCentralStorePath = {
    [CmdletBinding()]
    param ([object]$Entry, [string]$Repo)

    $named = ''

    if ($null -ne $Entry -and $Entry.Content.Contains('centralStore')) {
        $named = [string]$Entry.Content['centralStore']
    }

    if ($named.Length -eq 0) {
        ''
    } elseif ([System.IO.Path]::IsPathRooted($named)) {
        $named
    } else {
        [System.IO.Path]::GetFullPath((Join-Path -Path $Repo -ChildPath $named))
    }
}

# A re-apply interval as a TimeSpan (decision 410): the schema has already held it to whole days and
# hours, at least one hour.
$script:SettingsFileInterval = {
    [CmdletBinding()]
    param ([string]$Text)

    [System.Xml.XmlConvert]::ToTimeSpan($Text)
}

# The interval the domain import and Set-SettingsFile write when none is given or held (decision 410
# item 2).
$script:SettingsFileIntervalDefault = 'PT24H'

# What a settings file with no role or no mirrorInterval means (decision 505 items 1 and 6).
$script:SettingsFileRoleDefault = 'manage'
$script:SettingsFileMirrorIntervalDefault = 'PT1H'

# The schema's own rule for a domain name, so a value is checked before anything is written.
$script:SettingsFileDomainRule = (Get-Content -LiteralPath $script:SettingsFileSchemaPath -Raw |
        ConvertFrom-Json).properties.domain

# The schema's own rule for an interval, so a value is checked before anything is written.
$script:SettingsFileIntervalRule = (Get-Content -LiteralPath $script:SettingsFileSchemaPath -Raw |
        ConvertFrom-Json).properties.reapplyInterval

# True when a value is an interval the schema takes.
$script:SettingsFileIsInterval = {
    [CmdletBinding()]
    param ([object]$Value)

    $Value -is [string] -and $Value -cmatch $script:SettingsFileIntervalRule.pattern
}

# What two apply groups are compared by: the SID and name, or '' for none.
$script:SettingsFilePrincipalKey = {
    [CmdletBinding()]
    param ([object]$Principal)

    if ($null -eq $Principal) {
        ''
    } else {
        "$($Principal.Sid) $($Principal.Name)"
    }
}

# Writes the settings file whole, as declaration text, and emits what it reads back (decision 408 item
# 6). Refuses with Codec when it reads back another mode or interval.
$script:SettingsFileWrite = {
    [CmdletBinding()]
    param ([System.Management.Automation.PSCmdlet]$Cmdlet, [string]$Path, [string]$WorkingMode,
        [string]$Interval, [string]$CentralStore, [object]$ApplyGroup = $null,
        [string]$Role = 'manage', [string]$MirrorInterval = 'PT1H', [string]$OverridePdcEmulator = '',
        [string]$Domain = '')

    $content = [ordered]@{
        kind = 'settings'; domain = $Domain; workingMode = $WorkingMode; reapplyInterval = $Interval
    }

    if ($CentralStore.Length -gt 0) {
        $content['centralStore'] = $CentralStore
    }

    if ($null -ne $ApplyGroup) {
        $content['applyGroup'] = [ordered]@{ sid = $ApplyGroup.Sid; name = $ApplyGroup.Name }
    }

    if ($Role -cne $script:SettingsFileRoleDefault) {
        $content['role'] = $Role
    }

    if ($MirrorInterval -cne $script:SettingsFileMirrorIntervalDefault) {
        $content['mirrorInterval'] = $MirrorInterval
    }

    if ($OverridePdcEmulator.Length -gt 0) {
        $content['overridePdcEmulator'] = $OverridePdcEmulator
    }

    $text = (Set-DeclarationText -Content $content).Text
    & $script:DeclarationWrite -Cmdlet $Cmdlet -Path $Path -Text $text -New $false -Adr $script:SettingsFileAdr
    $read = Get-SettingsFile -Path $Path

    if ($read.Domain -cne $Domain -or $read.WorkingMode -cne $WorkingMode -or
        $read.ReapplyInterval -cne $Interval -or
        $read.CentralStore -cne $CentralStore -or $read.Role -cne $Role -or
        $read.MirrorInterval -cne $MirrorInterval -or $read.OverridePdcEmulator -cne $OverridePdcEmulator -or
        (& $script:SettingsFilePrincipalKey -Principal $read.ApplyGroup) -cne
        (& $script:SettingsFilePrincipalKey -Principal $ApplyGroup)) {
        $message = "'$Path' reads back workingMode '$($read.WorkingMode)', reapplyInterval" +
        " '$($read.ReapplyInterval)' and centralStore '$($read.CentralStore)', not the '$WorkingMode'," +
        " '$Interval' and '$CentralStore' written"
        throw [GpoHammerException]::new($message, 'Codec', $script:SettingsFileAdr)
    }

    $read
}


function Get-SettingsFile {
    <#
        .SYNOPSIS
            Reads policy/gpohammer.yaml and validates it against src/schema/settings.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.SettingsFile: Path; WorkingMode, one of folder, git-push and git-pr
            (project decision 408 item 1); ReapplyInterval, as written: an ISO 8601 duration in
            whole days and hours, at least an hour, after which a successful apply is run again
            (decisions 409 and 410); and CentralStore, the folder of ADMX files the file names
            (decision 465), as written, or '' when it names none; and ApplyGroup, the GpoHammer.Principal
            of the group the file's applyGroup names, or $null when it names none; Role, manage or
            mirror, 'manage' when the file names none; and MirrorInterval, the interval a mirror
            takes a copy at, as written, 'PT1H' when the file names none; and OverridePdcEmulator, the domain
            controller the file names, as written, or '' when it names none; and Domain, the DNS name of
            the one domain the folder manages, as written.

            A file that does not exist refuses with a GpoHammerException, Category Precondition,
            naming the file and Set-SettingsFile, which makes it (decision 408 item 2).

            Any other error refuses the read with one GpoHammerException, Category Schema, that
            lists each error as 'file:line:column  message', by position: an empty file, or one
            holding more than one YAML document; a missing kind, domain, workingMode or reapplyInterval; a
            kind that is not settings; a working mode that is not folder, git-push or git-pr; an
            interval under an hour or not in whole days and hours; an unknown key. A YAML
            syntax error or duplicate key refuses at once, at YamlDotNet's position.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12 (ADR-0002 rule 5a).

        .PARAMETER Path
            The settings file, policy/gpohammer.yaml. Errors name it as given.

        .EXAMPLE
            $settings = Get-SettingsFile -Path 'policy/gpohammer.yaml'

            Returns the folder's working mode, or refuses with every error in the file.

        .LINK
            docs/prd/0028-settings-file.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SettingsFile')]
    param (
        # The settings file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            $text = "$Path $script:SettingsFileMissing"
            throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsFileAdr)
        }

        $all = & $script:SettingsFileReadAll -Path $Path -Collect $false

        if ($all.Errors.Count -gt 0) {
            $sorted = @($all.Errors | Sort-Object -Property Line, Column -Stable)
            $refusal = & $script:DeclarationRefusal -Header $script:SettingsFileReader.Header -Record $sorted
            throw [GpoHammerException]::new($refusal, 'Schema', $script:SettingsFileReader.Adr)
        }

        & $script:SettingsFileObject -Path $Path -Entry $all.Entry
    }
}
