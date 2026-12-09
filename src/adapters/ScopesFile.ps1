# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The scopes file reader and writer - PRD-0033, ADR-0003 rules 6, 8 and 10, project decision 405.
#
# policy/scopes.yaml records every scope in the domain by distinguished name and objectGUID. It is
# tool state, like the bindings file, and is parsed and checked by the declaration reader's own blocks
# (src/adapters/Declaration.ps1, which shares this module's script scope). A distinguished name is
# compared canonically: RDN by RDN, as src/engine/LinkOrderFileName.ps1 splits them, ignoring case
# as AD does (ADR-0003 rule 8). The file lists the scopes in tree order (decision 405 item 3).

$script:ScopesFileAdr = 'docs/adr/0003-declaration-model.md'
$script:ScopesFileSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/scopes.schema.json'
$script:ScopesFileLeaf = 'scopes.yaml'

$script:ScopesFileReader = [pscustomobject]@{
    Header = 'Scopes file failed validation'
    Adr    = $script:ScopesFileAdr
    Noun   = 'the scopes file'
}

# A distinguished name's canonical key: each RDN's type and unescaped value, joined; $null for text
# that is not a distinguished name of single-valued type=value parts. Compare keys ignoring case.
$script:ScopesFileKey = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    $whole = '^(?:' + $script:LinkOrderFileNameRdn + ')+$'
    $parsed = [regex]::Match($DistinguishedName, $whole)

    if ($parsed.Success -and @($parsed.Groups['end'].Captures.Value) -notcontains '+') {
        $rdns = @(& $script:LinkOrderFileNameSplit -DistinguishedName $DistinguishedName)
        $parts = @($rdns | ForEach-Object -Process { $_.Type + [char]1 + $_.Value })
        $parts -join [char]0
    } else {
        $null
    }
}

# Where a scope sits in tree order (decision 405 item 3): Rank 0 for the domain head, 1 for an OU, 2
# for a site, 3 for any other shape; Level, its names from the top (each OU, or the site's name).
$script:ScopesFilePlace = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    $rdns = @(& $script:LinkOrderFileNameSplit -DistinguishedName $DistinguishedName)
    $isSite = $rdns.Count -ge 3 -and $rdns[0].Type -eq 'CN' -and $rdns[1].Type -eq 'CN' -and
    $rdns[1].Value -eq 'Sites' -and $rdns[2].Type -eq 'CN' -and $rdns[2].Value -eq 'Configuration'
    $ous = @($rdns | Where-Object -FilterScript { $_.Type -eq 'OU' })
    $dcs = @($rdns | Where-Object -FilterScript { $_.Type -eq 'DC' })
    $levels = [System.Collections.Generic.List[string]]::new()
    $rank = 3

    if ($isSite) {
        $rank = 2
        $levels.Add($rdns[0].Value)
    } elseif ($rdns.Count -gt 0 -and $dcs.Count -eq $rdns.Count) {
        $rank = 0
    } elseif ($ous.Count -gt 0 -and $ous.Count + $dcs.Count -eq $rdns.Count) {
        $rank = 1

        for ($index = $ous.Count - 1; $index -ge 0; $index--) {
            $levels.Add($ous[$index].Value)
        }
    }

    [pscustomobject]@{ Rank = $rank; Level = $levels.ToArray() }
}

# Two scopes in tree order: by rank; then level by level ignoring case, a parent before its children;
# then by the whole distinguished name, ordinally, so the order is total.
$script:ScopesFileOrder = [System.Comparison[object]] {
    param ($Left, $Right)

    $leftPlace = & $script:ScopesFilePlace -DistinguishedName ([string]$Left.DistinguishedName)
    $rightPlace = & $script:ScopesFilePlace -DistinguishedName ([string]$Right.DistinguishedName)
    $order = $leftPlace.Rank.CompareTo($rightPlace.Rank)
    $shared = [System.Math]::Min($leftPlace.Level.Count, $rightPlace.Level.Count)

    for ($index = 0; $index -lt $shared -and $order -eq 0; $index++) {
        $order = [string]::Compare($leftPlace.Level[$index], $rightPlace.Level[$index],
            [System.StringComparison]::OrdinalIgnoreCase)
    }

    if ($order -eq 0) {
        $order = $leftPlace.Level.Count.CompareTo($rightPlace.Level.Count)
    }

    if ($order -eq 0) {
        $order = [string]::CompareOrdinal([string]$Left.DistinguishedName, [string]$Right.DistinguishedName)
    }

    $order
}

# Objects with a DistinguishedName, sorted into tree order, as a new list.
$script:ScopesFileSorted = {
    [CmdletBinding()]
    param ([object[]]$Scope)

    $sorted = [System.Collections.Generic.List[object]]::new([object[]]@($Scope))
    $sorted.Sort($script:ScopesFileOrder)
    , $sorted.ToArray()
}

# The checks the schema cannot make, for a file that passed it: a dn that is not a distinguished name,
# and a dn or guid an earlier scope already has (at the later value). Emits error records.
$script:ScopesFileCheck = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $firstName = [System.Collections.Generic.Dictionary[string, int]]::new($ignoreCase)
    $firstId = [System.Collections.Generic.Dictionary[guid, int]]::new()
    $list = @($Entry.Content['scopes'])

    for ($index = 0; $index -lt $list.Count; $index++) {
        $text = [string]$list[$index]['dn']
        $key = & $script:ScopesFileKey -DistinguishedName $text
        $earlier = 0
        $found = [System.Collections.Generic.List[object]]::new()

        if ($null -eq $key) {
            $found.Add(@('dn', "'$text' is not a distinguished name of type=value parts"))
        } elseif ($firstName.TryGetValue($key, [ref]$earlier)) {
            $found.Add(@('dn', "'$text' is the scope already recorded at scopes[$($earlier + 1)].dn"))
        } else {
            $firstName[$key] = $index
        }

        $id = [guid]$list[$index]['guid']

        if ($firstId.TryGetValue($id, [ref]$earlier)) {
            $found.Add(@('guid', "'$($list[$index]['guid'])' is already recorded at scopes[$($earlier + 1)].guid"))
        } else {
            $firstId[$id] = $index
        }

        foreach ($one in $found) {
            $segment = @('scopes', [string]$index, $one[0])
            $location = & $script:DeclarationLocation -Content $Entry.Content -Segment $segment
            $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $segment -Key $false
            $errorArgs = @{
                File    = 0
                Path    = $Path
                Line    = $position.Line
                Column  = $position.Column
                Message = "${location}: $($one[1])"
                Pointer = & $script:DeclarationPointer -Segment $segment
                Given   = [string]$list[$index][$one[0]]
            }
            & $script:DeclarationError @errorArgs
        }
    }
}

# The scopes file read, collecting instead of refusing (validate, project decision 261): Errors, its
# error records, each with its Adr, and Entry, its parse, null for no file or one with an error.
# Without Collect, a YAML syntax error refuses at once, its cause kept.
$script:ScopesFileReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Collect)

    $errors = [System.Collections.Generic.List[object]]::new()
    $entry = $null

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $parseArgs = @{ File = 0; Path = $Path; Reader = $script:ScopesFileReader; Collect = $Collect }
        $one = & $script:DeclarationParse @parseArgs
        $errors.AddRange([object[]]$one.Errors)
        $entry = $one.Read

        if ($null -ne $entry) {
            $loaded = & $script:DeclarationSchemaLoad -Path $script:ScopesFileSchemaPath

            foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
                $errors.Add($record)
            }

            if ($errors.Count -eq 0) {
                foreach ($record in @(& $script:ScopesFileCheck -Path $Path -Entry $entry)) {
                    $errors.Add($record)
                }
            }
        }
    }

    if ($errors.Count -gt 0) {
        $entry = $null
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:ScopesFileReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Entry = $entry }
}

# The GpoHammer.ScopesFile for a parse, or for no file when Entry is null and Exists is false.
$script:ScopesFileObject = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Exists, [object]$Entry)

    $recorded = [System.Collections.Generic.List[object]]::new()

    if ($null -ne $Entry) {
        foreach ($one in @($Entry.Content['scopes'])) {
            $recorded.Add([pscustomobject]@{
                    PSTypeName        = 'GpoHammer.RecordedScope'
                    DistinguishedName = [string]$one['dn']
                    Id                = [guid]$one['guid']
                })
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ScopesFile'
        Path       = $Path
        Exists     = $Exists
        Scope      = $recorded.ToArray()
    }
}


function Get-ScopesFile {
    <#
        .SYNOPSIS
            Reads policy/scopes.yaml and validates it against src/schema/scopes.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.ScopesFile: Path; Exists, whether the file exists; and Scope, one
            GpoHammer.RecordedScope (DistinguishedName, Id as a [guid]) per scope, in the order
            written. A file that does not exist is not an error (project decision 404 item 5):
            Exists is false and Scope is empty.

            Any error refuses the read with one GpoHammerException, Category Schema, that lists
            each error as 'file:line:column  message', by position:
              - an empty file, or one holding more than one YAML document;
              - every schema error, reworded: a missing or unknown key, a scope that is not a map,
                a dn that is not text, a guid that is not a quoted, braced upper-case GUID;
              - for a file that passes the schema: a dn that is not a distinguished name, and a dn
                (compared canonically, ignoring case) or a guid recorded twice, at the later one.
            A YAML syntax error or duplicate key refuses at once, at YamlDotNet's position.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12 (ADR-0002 rule 5a).

        .PARAMETER Path
            The scopes file, policy/scopes.yaml. Errors name it as given.

        .EXAMPLE
            $recorded = Get-ScopesFile -Path 'policy/scopes.yaml'

            Returns the recorded scopes, or refuses with every error in the file.

        .LINK
            docs/prd/0033-scopes-file.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ScopesFile')]
    param (
        # The scopes file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        $all = & $script:ScopesFileReadAll -Path $Path -Collect $false

        if ($all.Errors.Count -gt 0) {
            $sorted = @($all.Errors | Sort-Object -Property Line, Column -Stable)
            $refusal = & $script:DeclarationRefusal -Header $script:ScopesFileReader.Header -Record $sorted
            throw [GpoHammerException]::new($refusal, 'Schema', $script:ScopesFileReader.Adr)
        }

        $exists = Test-Path -LiteralPath $Path -PathType Leaf
        & $script:ScopesFileObject -Path $Path -Exists $exists -Entry $all.Entry
    }
}


function Set-ScopesFile {
    <#
        .SYNOPSIS
            Writes policy/scopes.yaml whole, in tree order, and checks it reads back.

        .DESCRIPTION
            Writes scopes:, one { dn, guid } per scope given, the GUID quoted, braced and upper case,
            as declaration text (project decision 405 item 1), in tree order (item 3): the domain
            head, then OUs, a parent before its children and siblings by name ignoring case, then
            sites by name. Replaces any file there: the scopes file has one canonical form and is
            rewritten whole. Then reads it back with Get-ScopesFile and emits what it read, one
            GpoHammer.ScopesFile.

            Refused with a GpoHammerException:
              - Precondition: the file cannot be written, or a distinguished name cannot be split;
              - Schema: a file Get-ScopesFile refuses, such as one scope given twice;
              - Codec: a file that reads back differently from the scopes written, naming the first
                difference.

        .PARAMETER Path
            The scopes file, policy/scopes.yaml.

        .PARAMETER Scope
            Every scope to record: objects with DistinguishedName and Id ([guid]), as Get-Scope
            -Every emits them.

        .EXAMPLE
            $recorded = Set-ScopesFile -Path 'policy/scopes.yaml' -Scope @(Get-Scope -Server $pdc -Every)

            Records every scope in the domain.

        .LINK
            docs/prd/0033-scopes-file.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.ScopesFile')]
    param (
        # The scopes file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # Every scope to record.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Scope
    )

    process {
        & $script:DeclarationYamlCheck

        $list = [System.Collections.Generic.List[object]]::new()

        foreach ($one in (& $script:ScopesFileSorted -Scope $Scope)) {
            $list.Add([ordered]@{
                    dn   = [string]$one.DistinguishedName
                    guid = '{' + ([guid]$one.Id).ToString().ToUpperInvariant() + '}'
                })
        }

        $content = [ordered]@{ scopes = $list }
        $text = (Set-DeclarationText -Content $content).Text

        if ($PSCmdlet.ShouldProcess($Path, 'Write scopes file')) {
            $writeArgs = @{
                Cmdlet = $PSCmdlet
                Path   = $Path
                Text   = $text
                New    = $false
                Adr    = $script:ScopesFileAdr
            }
            & $script:DeclarationWrite @writeArgs

            $read = Get-ScopesFile -Path $Path
            $readBack = [System.Collections.Generic.List[object]]::new()

            foreach ($one in $read.Scope) {
                $readBack.Add([ordered]@{
                        dn   = $one.DistinguishedName
                        guid = '{' + $one.Id.ToString().ToUpperInvariant() + '}'
                    })
            }

            $readContent = [ordered]@{ scopes = $readBack }
            $difference = & $script:DeclarationSame -Written $content -Read $readContent -Location ''

            if ($null -ne $difference) {
                $message = "'$Path' reads back differently from the scopes written, at $difference"
                throw [GpoHammerException]::new($message, 'Codec', $script:ScopesFileAdr)
            }

            $read
        }
    }
}
