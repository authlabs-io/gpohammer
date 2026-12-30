# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The seed file reader - PRD-0043, ADR-0003, project decisions 583 and 584 item 7.
#
# A seed file (kind: seed) holds gpos, GPO blueprint import requests, and linkOrders, link orders on
# OUs or the domain head. It is parsed and checked by the declaration reader's own blocks
# (src/adapters/Declaration.ps1, which shares this module's script scope).
# src/schema/seed.schema.json checks the outer shape only; each entry is then
# checked against the schema of the file it becomes, with its kind added, so no field list
# is copied and the schemas cannot drift: a gpos entry against gpo-blueprint-import.schema.json, a
# linkOrders entry against gpohammer.schema.json. A value still holding a template's variable is refused
# too (decision 581 item 6). Every fault of every entry is collected and refused together.

$script:SeedFileAdr = 'docs/adr/0003-declaration-model.md'
$script:SeedFileSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/seed.schema.json'
$script:SeedFileGpoSchemaFile = 'schema/gpo-blueprint-import.schema.json'
$script:SeedFileGpoSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath $script:SeedFileGpoSchemaFile
$script:SeedFileLinkSchemaPath = $script:DeclarationSchemaPath

$script:SeedFileReader = [pscustomobject]@{
    Header = 'Seed file failed validation'
    Adr    = $script:SeedFileAdr
    Noun   = 'the seed file'
}

$script:SeedFileRenderNote = 'render the file before the seed reads it'

# What an unrendered value holds: a template's '{{' or '}}', or a '${' that does not open one of the
# three names the domain fills (decision 349). The names are case-sensitive.
$script:SeedFileUnrenderedPattern = [regex]::new('\{\{|\}\}|\$\{(?!(?:domainNetBios|domainDns|domainDn)\})')

# The YAML node of one list entry (the seed file's root when a link of the path is not there).
$script:SeedFileNode = {
    [CmdletBinding()]
    param ([object]$Root, [string]$List, [int]$Index)

    $node = $Root

    if ($Root -is [YamlDotNet.RepresentationModel.YamlMappingNode]) {
        foreach ($pair in $Root.Children.GetEnumerator()) {
            $isScalar = $pair.Key -is [YamlDotNet.RepresentationModel.YamlScalarNode]
            $isNamed = $isScalar -and $pair.Key.Value -ceq $List
            $isList = $pair.Value -is [YamlDotNet.RepresentationModel.YamlSequenceNode]

            if ($isNamed -and $isList -and $Index -lt $pair.Value.Children.Count) {
                $node = $pair.Value.Children[$Index]
            }
        }
    }

    # A YAML mapping node is enumerable: the comma keeps the pipeline from unrolling it into its pairs.
    , $node
}

# The error records of one list's entries, each checked against Loaded, the schema of the file it
# becomes, with Kind added. A record's pointer is prefixed with the entry's place in the seed file.
$script:SeedFileEntryError = {
    [CmdletBinding()]
    param ([object]$Seed, [string]$List, [object]$Loaded, [string]$Kind)

    $content = $Seed.Content

    if ($content.Contains($List) -and $content[$List] -is [System.Collections.IList]) {
        $items = $content[$List]

        for ($index = 0; $index -lt $items.Count; $index++) {
            $item = $items[$index]

            if ($item -isnot [System.Collections.IDictionary]) {
                continue
            }

            # A kind the entry writes itself is kept, and the schema judges it.
            $typed = [ordered]@{ kind = $Kind }

            foreach ($name in @($item.get_Keys())) {
                $typed[$name] = $item[$name]
            }

            # A link order may leave blockInheritance out (decision 589 item 5): the schema of the file it
            # becomes requires it, so the copy it judges gets one; the entry returned stays without.
            # A site's link order refuses it, so only an OU's or a domain's gets the copy's value.
            $scope = if ($typed.Contains('scope')) { [string]$typed['scope'] } else { '' }
            $isHead = $scope -match '^(?:[Oo][Uu]|[Dd][Cc])=' -or $scope -ceq '${domainDn}'

            # The reserved name is filled after the read; the copy judged stands in a domain head for it.
            if ($List -eq 'linkOrders' -and $scope -ceq '${domainDn}') {
                $typed['scope'] = 'DC=domain,DC=example'
            }

            if ($List -eq 'linkOrders' -and $isHead -and -not $typed.Contains('blockInheritance')) {
                $typed['blockInheritance'] = $false
            }

            $nodeArgs = @{ Root = $Seed.Root; List = $List; Index = $index }
            $entry = [pscustomobject]@{
                File    = $Seed.File
                Path    = $Seed.Path
                Root    = & $script:SeedFileNode @nodeArgs
                Content = $typed
            }

            $where = '{0}[{1}]' -f $List, ($index + 1)

            foreach ($record in @(& $script:DeclarationSchemaError -Loaded $Loaded -Entry $entry)) {
                # The schema's messages place a fault from the entry's own top level; name the entry.
                $said = $record.Message

                if ($said.StartsWith('the top level ', [System.StringComparison]::Ordinal)) {
                    $said = $where + $said.Substring('the top level'.Length)
                } elseif ($said.Contains(' at the top level;')) {
                    $said = $said.Replace(' at the top level;', " in $where;")
                } else {
                    $said = "${where}: $said"
                }

                $errorArgs = @{
                    File    = $record.File
                    Path    = $record.Path
                    Line    = $record.Line
                    Column  = $record.Column
                    Message = $said
                    Pointer = "/$List/$index" + [string]$record.Pointer
                    Given   = $record.Given
                    Allowed = $record.Allowed
                }
                & $script:DeclarationError @errorArgs
            }
        }
    }
}

# The error records of every string in a value (and every map key) that holds an unrendered
# variable, each at its position and pointer.
$script:SeedFileUnrendered = {
    [CmdletBinding()]
    param ([object]$Seed, [object]$Value, [string[]]$Segment = @(), [bool]$Key = $false)

    if ($Value -is [string]) {
        $found = $script:SeedFileUnrenderedPattern.Match($Value)

        if ($found.Success) {
            $position = & $script:DeclarationPosition -Root $Seed.Root -Segment $Segment -Key $Key
            $errorArgs = @{
                File    = $Seed.File
                Path    = $Seed.Path
                Line    = $position.Line
                Column  = $position.Column
                Message = "'$Value' holds an unrendered '$($found.Value)'; " + $script:SeedFileRenderNote
                Pointer = & $script:DeclarationPointer -Segment $Segment
                Given   = $Value
            }
            & $script:DeclarationError @errorArgs
        }
    } elseif ($Value -is [System.Collections.IDictionary]) {
        foreach ($name in @($Value.get_Keys())) {
            $at = @($Segment) + @([string]$name)
            & $script:SeedFileUnrendered -Seed $Seed -Value ([string]$name) -Segment $at -Key $true
            & $script:SeedFileUnrendered -Seed $Seed -Value $Value[$name] -Segment $at
        }
    } elseif ($Value -is [System.Collections.IList]) {
        for ($index = 0; $index -lt $Value.Count; $index++) {
            $at = @($Segment) + @([string]$index)
            & $script:SeedFileUnrendered -Seed $Seed -Value $Value[$index] -Segment $at
        }
    }
}

# The seed file read, collecting: Errors, every error record of the file and of each entry, and Seed,
# its parse, null for no file or one with an error.
$script:SeedFileReadAll = {
    [CmdletBinding()]
    param ([string]$Path)

    $errors = [System.Collections.Generic.List[object]]::new()
    $parseArgs = @{ File = 0; Path = $Path; Reader = $script:SeedFileReader; Collect = $true }
    $one = & $script:DeclarationParse @parseArgs
    $errors.AddRange([object[]]$one.Errors)
    $seed = $one.Read

    if ($null -ne $seed) {
        $outer = & $script:DeclarationSchemaLoad -Path $script:SeedFileSchemaPath
        $gpoSchema = & $script:DeclarationSchemaLoad -Path $script:SeedFileGpoSchemaPath
        $linkSchema = & $script:DeclarationSchemaLoad -Path $script:SeedFileLinkSchemaPath
        $found = @(& $script:DeclarationSchemaError -Loaded $outer -Entry $seed)
        $gpoArgs = @{ Seed = $seed; List = 'gpos'; Loaded = $gpoSchema; Kind = 'gpo-blueprint-import' }
        $found += @(& $script:SeedFileEntryError @gpoArgs)
        $linkArgs = @{ Seed = $seed; List = 'linkOrders'; Loaded = $linkSchema; Kind = 'link-order' }
        $found += @(& $script:SeedFileEntryError @linkArgs)
        $found += @(& $script:SeedFileUnrendered -Seed $seed -Value $seed.Content)

        # The outer schema and an entry's own can both refuse the same value: list it once.
        $listed = [System.Collections.Generic.HashSet[string]]::new()

        foreach ($record in $found) {
            if ($listed.Add($record.Text + "`n" + $record.Pointer)) {
                $errors.Add($record)
            }
        }
    }

    if ($errors.Count -gt 0) {
        $seed = $null
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:SeedFileReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Seed = $seed }
}

# One list's entries as ordered maps without their kind.
$script:SeedFileEntryCopy = {
    [CmdletBinding()]
    param ([object]$Content, [string]$List)

    $copies = [System.Collections.Generic.List[object]]::new()

    if ($Content.Contains($List)) {
        foreach ($item in $Content[$List]) {
            $copy = [ordered]@{}

            foreach ($name in @($item.get_Keys())) {
                if ($name -ne 'kind') {
                    $copy[$name] = $item[$name]
                }
            }

            $copies.Add($copy)
        }
    }

    , $copies.ToArray()
}

# A seed file with decision 349's reserved names filled from the domain (decision 586 item 6): in each
# linkOrders scope and each string placeholder value, and nowhere else. A new GpoHammer.SeedFile; the
# one given is not changed.
$script:SeedFileFill = {
    [CmdletBinding()]
    param (
        [PSTypeName('GpoHammer.SeedFile')]
        [object]$Seed,
        [string]$NetBiosName,
        [string]$DnsName,
        [string]$DistinguishedName
    )

    $reservedName = [ordered]@{
        domainNetBios = $NetBiosName
        domainDns     = $DnsName
        domainDn      = $DistinguishedName
    }

    $fill = {
        [CmdletBinding()]
        param ([object]$Value, [System.Collections.IDictionary]$Names)

        $text = $Value

        if ($Value -is [string]) {
            foreach ($reserved in @($Names.get_Keys())) {
                $text = $text.Replace('${' + $reserved + '}', [string]$Names[$reserved])
            }
        }

        $text
    }

    $gpos = [System.Collections.Generic.List[object]]::new()

    foreach ($request in $Seed.Gpo) {
        $copy = [ordered]@{}

        foreach ($key in @($request.get_Keys())) {
            $copy[$key] = $request[$key]
        }

        if ($copy.Contains('placeholders') -and $copy['placeholders'] -is [System.Collections.IDictionary]) {
            $given = $copy['placeholders']
            $placeholders = [ordered]@{}

            foreach ($key in @($given.get_Keys())) {
                $placeholders[$key] = & $fill -Value $given[$key] -Names $reservedName
            }

            $copy['placeholders'] = $placeholders
        }

        $gpos.Add($copy)
    }

    $linkOrders = [System.Collections.Generic.List[object]]::new()

    foreach ($linkOrder in $Seed.LinkOrder) {
        $copy = [ordered]@{}

        foreach ($key in @($linkOrder.get_Keys())) {
            $copy[$key] = $linkOrder[$key]
        }

        if ($copy.Contains('scope')) {
            $copy['scope'] = & $fill -Value $copy['scope'] -Names $reservedName
        }

        $linkOrders.Add($copy)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.SeedFile'
        Path       = $Seed.Path
        Gpo        = [object[]]$gpos.ToArray()
        LinkOrder  = [object[]]$linkOrders.ToArray()
    }
}

function Get-SeedFile {
    <#
        .SYNOPSIS
            Reads a seed file and validates it against its own schema and each entry's.

        .DESCRIPTION
            Emits one GpoHammer.SeedFile: Path, the file's full path; Gpo, one ordered map per gpos
            entry (a GPO blueprint import request without its kind, its blueprint path as written,
            relative to the folder holding policy/); and LinkOrder, one ordered map per linkOrders
            entry (a link order without its kind).

            Any fault refuses the read with one GpoHammerException, Category Schema, that lists every
            fault as 'file:line:column  message', by position: the file's outer shape
            (src/schema/seed.schema.json: kind, a gpos list of one or more, a linkOrders list whose
            scopes are OUs or the domain head, a site refused); each gpos entry against
            gpo-blueprint-import.schema.json and each linkOrders entry against gpohammer.schema.json,
            each with its kind added (a link order may leave blockInheritance out: decision 589); and
            every string holding a template's '{{' or '}}' or a '${' other than ${domainNetBios},
            ${domainDns} and ${domainDn}. A YAML syntax error is one more fault in the list.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly 0.4.12.

        .PARAMETER Path
            The seed file. Errors name it as given.

        .EXAMPLE
            $seed = Get-SeedFile -Path 'seed.yaml'

            Returns the seed file's requests and link orders, or refuses with every fault in it.

        .LINK
            docs/prd/0043-pipeline-requirements-and-blueprint-import.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SeedFile')]
    param (
        # The seed file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        $seedRead = & $script:SeedFileReadAll -Path $Path

        if ($seedRead.Errors.Count -gt 0) {
            $sorted = @($seedRead.Errors | Sort-Object -Property Line, Column -Stable)
            $refusal = & $script:DeclarationRefusal -Header $script:SeedFileReader.Header -Record $sorted
            throw [GpoHammerException]::new($refusal, 'Schema', $script:SeedFileReader.Adr)
        }

        $content = $seedRead.Seed.Content
        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SeedFile'
            Path       = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
            Gpo        = [object[]](& $script:SeedFileEntryCopy -Content $content -List 'gpos')
            LinkOrder  = [object[]](& $script:SeedFileEntryCopy -Content $content -List 'linkOrders')
        }
    }
}
