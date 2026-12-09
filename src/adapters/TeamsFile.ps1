# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The teams file reader - PRD-0039, ADR-0003 rule 10, project decision 512.
#
# policy/teams.yaml says which team owns which part of the policy folder. Like the scopes file it is
# parsed and checked by the declaration reader's own blocks (src/adapters/Declaration.ps1, which shares
# this module's script scope) against src/schema/teams.schema.json. Every value is read with the line
# and column it stands at, so a rule that finds a fault in it (the cross-file rules do) can say where.

$script:TeamsFileAdr = 'docs/adr/0003-declaration-model.md'
$script:TeamsFileSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/teams.schema.json'

$script:TeamsFileReader = [pscustomobject]@{
    Header = 'Teams file failed validation'
    Adr    = $script:TeamsFileAdr
    Noun   = 'the teams file'
}

# One value with its position: Value, Line and Column, the value's own (the key's when Key is set).
$script:TeamsFileValue = {
    [CmdletBinding()]
    param ([object]$Entry, [object]$Value, [string[]]$Segment, [bool]$Key = $false)

    $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $Segment -Key $Key
    [pscustomobject]@{
        PSTypeName = 'GpoHammer.TeamsFileValue'
        Value      = $Value
        Line       = $position.Line
        Column     = $position.Column
    }
}

# A list of strings at a path, each with its position, as an array (empty when the key is absent).
$script:TeamsFileList = {
    [CmdletBinding()]
    param ([object]$Entry, [object]$Parent, [string]$Name, [string[]]$Segment)

    $items = [System.Collections.Generic.List[object]]::new()

    if ($Parent.Contains($Name)) {
        $given = @($Parent[$Name])

        for ($index = 0; $index -lt $given.Count; $index++) {
            $at = @($Segment) + @($Name, [string]$index)
            $items.Add((& $script:TeamsFileValue -Entry $Entry -Value ([string]$given[$index]) -Segment $at))
        }
    }

    , $items.ToArray()
}

# The GpoHammer.TeamsFile for a parse that passed the schema.
$script:TeamsFileObject = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $content = $Entry.Content
    $pins = [System.Collections.Generic.List[object]]::new()
    $teams = [System.Collections.Generic.List[object]]::new()
    $adTeam = & $script:TeamsFileValue -Entry $Entry -Value ([string]$content['adTeam']) -Segment @('adTeam')

    if ($content.Contains('blockInheritance')) {
        $given = @($content['blockInheritance'])

        for ($index = 0; $index -lt $given.Count; $index++) {
            $at = @('blockInheritance', [string]$index)
            $scopeValue = [string]$given[$index]['scope']
            $flag = [bool]$given[$index]['value']
            $pins.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.TeamsFilePin'
                    Scope      = & $script:TeamsFileValue -Entry $Entry -Value $scopeValue -Segment ($at + 'scope')
                    Value      = & $script:TeamsFileValue -Entry $Entry -Value $flag -Segment ($at + 'value')
                })
        }
    }

    if ($content.Contains('teams')) {
        foreach ($name in @($content['teams'].get_Keys())) {
            $at = @('teams', [string]$name)
            $one = $content['teams'][$name]
            $nameValue = & $script:TeamsFileValue -Entry $Entry -Value ([string]$name) -Segment $at -Key $true
            $valueArgs = @{ Entry = $Entry }
            $gitHubText = [string]$one['github']
            $prefixText = [string]$one['prefix']
            $gitHubValue = & $script:TeamsFileValue @valueArgs -Value $gitHubText -Segment ($at + 'github')
            $prefixValue = & $script:TeamsFileValue @valueArgs -Value $prefixText -Segment ($at + 'prefix')
            $listArgs = @{ Entry = $Entry; Parent = $one; Segment = $at }
            $teams.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.TeamsFileTeam'
                    Name       = $nameValue
                    GitHub     = $gitHubValue
                    Prefix     = $prefixValue
                    Scopes     = [object[]](& $script:TeamsFileList @listArgs -Name 'scopes')
                    Exclude    = [object[]](& $script:TeamsFileList @listArgs -Name 'exclude')
                })
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.TeamsFile'
        Path       = $Path
        AdTeam     = $adTeam
        Shared     = [object[]](& $script:TeamsFileList -Entry $Entry -Parent $content -Name 'shared' -Segment @())
        Pins       = $pins.ToArray()
        Teams      = $teams.ToArray()
    }
}

# The teams file read, collecting instead of refusing (validate, decision 514 item 5), as
# ScopesFileReadAll does: Errors, its error records, each with its Adr, and Entry, its parse, null for
# no file or one with an error. Without Collect, a YAML syntax error refuses at once, its cause kept.
$script:TeamsFileReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Collect)

    $errors = [System.Collections.Generic.List[object]]::new()
    $entry = $null

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $parseArgs = @{ File = 0; Path = $Path; Reader = $script:TeamsFileReader; Collect = $Collect }
        $one = & $script:DeclarationParse @parseArgs
        $errors.AddRange([object[]]$one.Errors)
        $entry = $one.Read

        if ($null -ne $entry) {
            $loaded = & $script:DeclarationSchemaLoad -Path $script:TeamsFileSchemaPath

            foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
                $errors.Add($record)
            }
        }
    }

    if ($errors.Count -gt 0) {
        $entry = $null
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:TeamsFileReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Entry = $entry }
}


function Get-TeamsFile {
    <#
        .SYNOPSIS
            Reads policy/teams.yaml and validates it against src/schema/teams.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.TeamsFile, or nothing when the file does not exist (a policy folder
            without a teams file has no team ownership). The object holds Path; AdTeam; Shared, the
            definition names only the AD team may change; Pins, one object per pinned
            blockInheritance setting (Scope, Value); and Teams, one object per team (Name, GitHub,
            Prefix, Scopes, Exclude). Each value is a GpoHammer.TeamsFileValue: Value, Line and
            Column, where it stands in the file. A team's Name is positioned at its key.

            Any error refuses the read with one GpoHammerException, Category Schema, that lists
            each error as 'file:line:column  message', by position: an empty file, or one holding
            more than one YAML document; and every schema error, reworded (a missing or unknown key,
            a value of the wrong type or shape). A YAML syntax error or duplicate key refuses at
            once, at YamlDotNet's position. The rules between files (a prefix two teams share, a
            scope the scopes file does not record) are not checked here.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12.

        .PARAMETER Path
            The teams file, policy/teams.yaml. Errors name it as given.

        .EXAMPLE
            $teams = Get-TeamsFile -Path 'policy/teams.yaml'

            Returns the teams file, nothing when there is none, or refuses with every error in it.

        .LINK
            docs/prd/0039-team-ownership.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.TeamsFile')]
    param (
        # The teams file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        $teamsRead = & $script:TeamsFileReadAll -Path $Path -Collect $false

        if ($teamsRead.Errors.Count -gt 0) {
            $sorted = @($teamsRead.Errors | Sort-Object -Property Line, Column -Stable)
            $refusal = & $script:DeclarationRefusal -Header $script:TeamsFileReader.Header -Record $sorted
            throw [GpoHammerException]::new($refusal, 'Schema', $script:TeamsFileReader.Adr)
        }

        if ($null -ne $teamsRead.Entry) {
            & $script:TeamsFileObject -Path $Path -Entry $teamsRead.Entry
        }
    }
}
