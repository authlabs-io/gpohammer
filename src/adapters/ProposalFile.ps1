# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The proposal file reader - project decision 496 items 1-3.
#
# The Studio's Propose writes <repo>/.gpohammer/proposals/<Id>.json; this reads one, by Id or the newest
# by Created, and checks it against src/schema/proposal.schema.json with JsonSchema.Net, the library
# Test-Json wraps, for the keyword and place of each error. The file is parsed once, and the same parse
# is checked and read, so a field named twice cannot pass the schema with one value and be read with
# the other: System.Text.Json refuses it. The fields' own safety is the engine's (Test-Proposal).

$script:ProposalFileAdr = 'docs/adr/0006-output-and-errors.md'

# The module folder (src/ in a checkout), which ships the schemas (project decision 94).
$script:ProposalFileSchemaPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath (
    'schema/proposal.schema.json')

# A proposal file's name: its Id, six lower-case hex digits, and .json. Other files are not proposals.
$script:ProposalFileName = [regex]::new('^[0-9a-f]{6}\.json$')

# Created as RFC 3339 writes a date and time, with its offset (JavaScript's toISOString() among them).
$script:ProposalFileCreated = [regex]::new(
    '^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$')

# Throws a refusal of a proposal file.
$script:ProposalFileRefuse = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Category, [System.Exception]$Cause = $null)

    if ($null -eq $Cause) {
        throw [GpoHammerException]::new($Text, $Category, $script:ProposalFileAdr)
    }

    throw [GpoHammerException]::new($Text, $Category, $script:ProposalFileAdr, $Cause)
}

# The segments of a JSON Pointer, unescaped.
$script:ProposalFileSegment = {
    [CmdletBinding()]
    param ([string]$Pointer)

    foreach ($part in @($Pointer -split '/' | Select-Object -Skip 1)) {
        $part.Replace('~1', '/').Replace('~0', '~')
    }
}

# A place in the proposal as the admin reads it: 'Changes[1].Path', or 'the proposal' for the top.
$script:ProposalFileLocation = {
    [CmdletBinding()]
    param ([string[]]$Segment)

    $place = ''

    foreach ($part in $Segment) {
        if ($place.Length -gt 0 -and $part -match '^\d+$') {
            $place += '[' + ([int]$part + 1) + ']'
        } elseif ($place.Length -gt 0) {
            $place += '.' + $part
        } else {
            $place = $part
        }
    }

    if ($place.Length -eq 0) {
        $place = 'the proposal'
    }

    $place
}

# The node a list of segments names, in the schema's tree or the file's parse.
$script:ProposalFileNodeAt = {
    [CmdletBinding()]
    param ([object]$Root, [string[]]$Segment)

    $node = $Root

    foreach ($part in $Segment) {
        if ($node -is [System.Text.Json.Nodes.JsonArray]) {
            $node = $node[[int]$part]
        } else {
            $node = $node[$part]
        }
    }

    , $node
}

# A value as JSON writes it, for a message: '+', '<' and the like as themselves, not \u escapes. The
# message is text for the admin, not HTML.
$script:ProposalFileJson = [System.Text.Json.JsonSerializerOptions]::new()
$script:ProposalFileJson.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping

$script:ProposalFileShown = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($null -eq $Value) {
        'null'
    } else {
        $Value.ToJsonString($script:ProposalFileJson)
    }
}

# One schema error, reworded from its keyword and the schema node that failed: the place, then what is
# wrong there.
$script:ProposalFileProblem = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Schema, [object]$Parsed, [string[]]$Instance, [string[]]$Evaluation,
        [string]$Keyword, [string]$Library)

    $rule = & $script:ProposalFileNodeAt -Root $Schema -Segment $Evaluation
    $value = & $script:ProposalFileNodeAt -Root $Parsed -Segment $Instance
    $place = & $script:ProposalFileLocation -Segment $Instance
    $shown = & $script:ProposalFileShown -Value $value

    if ($Keyword -eq '') {
        "$place is not a field a proposal has"
    } elseif ($Keyword -eq 'required') {
        $missing = @($rule['required'] | Where-Object -FilterScript { -not $value.ContainsKey($_) })
        "$place is missing " + ($missing -join ', ')
    } elseif ($Keyword -eq 'enum') {
        "$place is $shown; allowed: " + (@($rule['enum']) -join ', ')
    } elseif ($Keyword -eq 'const') {
        "$place is $shown; it must be $($rule['const'])"
    } elseif ($Keyword -eq 'type') {
        "$place must be a " + (@($rule['type']) -join ' or a ')
    } elseif ($Keyword -eq 'pattern') {
        "$place is $shown, which does not match $($rule['pattern'])"
    } elseif ($Keyword -eq 'minLength') {
        "$place is empty"
    } elseif ($Keyword -eq 'minItems') {
        "$place lists nothing"
    } else {
        "${place}: $Library"
    }
}

# Every error the schema finds in a parse, reworded, in ordinal order, each once.
$script:ProposalFileSchemaError = {
    [CmdletBinding()]
    param ([object]$Parsed)

    $schemaText = [System.IO.File]::ReadAllText($script:ProposalFileSchemaPath)
    $options = [Json.Schema.EvaluationOptions]::new()
    $options.OutputFormat = [Json.Schema.OutputFormat]::List
    $schema = [Json.Schema.JsonSchema]::FromText($schemaText)
    $tree = ConvertFrom-Json -InputObject $schemaText -AsHashtable
    $result = $schema.Evaluate($Parsed, $options)
    $found = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($detail in @($result.Details)) {
        if ($null -eq $detail.Errors -or $detail.Errors.Count -eq 0) {
            continue
        }

        $instance = [string[]]@(& $script:ProposalFileSegment -Pointer $detail.InstanceLocation.ToString())
        $evaluation = [string[]]@(& $script:ProposalFileSegment -Pointer $detail.EvaluationPath.ToString())

        foreach ($keyword in $detail.Errors.Keys) {
            $problemArgs = @{
                Schema     = $tree
                Parsed     = $Parsed
                Instance   = $instance
                Evaluation = $evaluation
                Keyword    = $keyword
                Library    = $detail.Errors[$keyword]
            }
            $null = $found.Add((& $script:ProposalFileProblem @problemArgs))
        }
    }

    , [string[]]@($found)
}

# When a Created value was written, or $null when it is not an RFC 3339 date and time.
$script:ProposalFileWhen = {
    [CmdletBinding()]
    param ([string]$Created)

    $when = [System.DateTimeOffset]::MinValue
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $style = [System.Globalization.DateTimeStyles]::None

    if ($script:ProposalFileCreated.IsMatch($Created) -and
        [System.DateTimeOffset]::TryParse($Created, $culture, $style, [ref]$when)) {
        $when
    }
}

# Reads one proposal file and checks it against the schema. Emits the GPOHammer.Proposal, or refuses.
$script:ProposalFileRead = {
    [CmdletBinding()]
    param ([string]$File)

    $text = [System.IO.File]::ReadAllText($File)
    $errors = @()
    $parsed = $null

    try {
        $parsed = [System.Text.Json.Nodes.JsonNode]::Parse($text)

        # Evaluating reads every field, so a field named twice throws here. A top that is not an
        # object fails the schema too, and is refused below before its errors are read.
        $errors = & $script:ProposalFileSchemaError -Parsed $parsed
    } catch [System.Text.Json.JsonException] {
        $refusal = "The proposal file '$File' is not JSON."
        throw [GpoHammerException]::new($refusal, 'Schema', $script:ProposalFileAdr, $_.Exception)
    } catch [System.ArgumentException] {
        $refusal = "The proposal file '$File' names a field twice."
        throw [GpoHammerException]::new($refusal, 'Schema', $script:ProposalFileAdr, $_.Exception)
    }

    if ($parsed -isnot [System.Text.Json.Nodes.JsonObject]) {
        $refusal = "The proposal file '$File' does not hold a JSON object."
        & $script:ProposalFileRefuse -Text $refusal -Category 'Schema'
    }

    if ($errors.Count -eq 0) {
        $created = $parsed['Created'].GetValue[string]()

        if ($null -eq (& $script:ProposalFileWhen -Created $created)) {
            $shown = & $script:ProposalFileShown -Value $parsed['Created']
            $errors = @("Created is $shown, which is not a date and time")
        }
    }

    if ($errors.Count -gt 0) {
        $refusal = "The proposal file '$File' failed validation:"

        foreach ($line in $errors) {
            $refusal += "`n  " + $line
        }

        & $script:ProposalFileRefuse -Text $refusal -Category 'Schema'
    }

    $named = [System.IO.Path]::GetFileNameWithoutExtension($File)
    $written = $parsed['Id'].GetValue[string]()

    if ($written -cne $named) {
        $refusal = "The proposal file '$File' holds the Id '$written', and its name says '$named'."
        & $script:ProposalFileRefuse -Text $refusal -Category 'Schema'
    }

    $changes = [System.Collections.Generic.List[object]]::new()

    foreach ($change in $parsed['Changes']) {
        $changes.Add([pscustomobject]@{
                Status = $change['Status'].GetValue[string]()
                Path   = $change['Path'].GetValue[string]()
            })
    }

    $fields = [ordered]@{ PSTypeName = 'GPOHammer.Proposal'; FormatVersion = 1 }

    foreach ($name in @('Id', 'Created', 'WorkingMode', 'DefaultBranch', 'Head', 'HeadBranch', 'Branch',
            'CommitMessage', 'PullRequestTitle', 'PullRequestNotes')) {
        $fields[$name] = $parsed[$name].GetValue[string]()
    }

    $fields['Changes'] = $changes.ToArray()
    $fields['FilePath'] = $File
    [pscustomobject]$fields
}


function Get-ProposalFile {
    <#
        .SYNOPSIS
            Reads a proposal file from a clone and validates it against src/schema/proposal.schema.json.

        .DESCRIPTION
            Reads <Repository>/.gpohammer/proposals/<Id>.json, or with no Id the newest proposal by
            Created (then the greater Id), among the files named as six lower-case hex digits then
            '.json'; other files there are left out. Emits one GPOHammer.Proposal: FormatVersion, Id,
            Created (the text written), WorkingMode, DefaultBranch, Head, HeadBranch, Branch,
            CommitMessage, PullRequestTitle, PullRequestNotes, Changes (objects with Status and
            Path, always a list) and FilePath (the file's full path). The fields are checked for
            safety by Test-Proposal, not here.

            Refused with a GpoHammerException:
              - Precondition: no proposal in the clone, or none with the Id given;
              - Schema: a file that is not JSON, holds no JSON object, names a field twice, fails
                the schema (each error on its own line), has a Created that is not an RFC 3339
                date and time with its offset, or holds an Id that is not its file name. With no
                Id, any proposal file that fails refuses the read, naming it.

        .PARAMETER Repository
            The clone's top folder.

        .PARAMETER Id
            The proposal's Id, six lower-case hex digits; the newest when left out.

        .EXAMPLE
            $proposal = Get-ProposalFile -Repository 'C:\GPOHammer\policy-repo' -Id 'a1b2c3'

            Returns the proposal a1b2c3, or refuses.

        .LINK
            docs/decisions/0496-invoke-proposal-runs-the-studios-propose-in-a-tui.md
    #>

    # No SupportsShouldProcess: it reads a file and changes nothing.
    [CmdletBinding()]
    [OutputType('GPOHammer.Proposal')]
    param (
        # The clone's top folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Repository,

        # The proposal's Id.
        [ValidatePattern('^[0-9a-f]{6}$', Options = 'None')]
        [string]$Id
    )

    process {
        $top = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Repository)
        $folder = [System.IO.Path]::Combine($top, '.gpohammer', 'proposals')

        if ($PSBoundParameters.ContainsKey('Id')) {
            $file = [System.IO.Path]::Combine($folder, $Id + '.json')

            if (-not [System.IO.File]::Exists($file)) {
                $text = "There is no proposal $Id in ${Repository}: press Propose in the Studio."
                & $script:ProposalFileRefuse -Text $text -Category 'Precondition'
            }

            & $script:ProposalFileRead -File $file
        } else {
            $files = @()

            if ([System.IO.Directory]::Exists($folder)) {
                $files = @([System.IO.Directory]::GetFiles($folder) | Where-Object -FilterScript {
                        $script:ProposalFileName.IsMatch([System.IO.Path]::GetFileName($_))
                    })
            }

            if ($files.Count -eq 0) {
                $text = "There is no proposal in ${Repository}: press Propose in the Studio."
                & $script:ProposalFileRefuse -Text $text -Category 'Precondition'
            }

            $newest = $null
            $newestWhen = [System.DateTimeOffset]::MinValue

            foreach ($file in $files) {
                $proposal = & $script:ProposalFileRead -File $file
                $when = & $script:ProposalFileWhen -Created $proposal.Created
                $later = $null -eq $newest -or $when -gt $newestWhen -or
                ($when -eq $newestWhen -and [string]::CompareOrdinal($proposal.Id, $newest.Id) -gt 0)

                if ($later) {
                    $newest = $proposal
                    $newestWhen = $when
                }
            }

            $newest
        }
    }
}
