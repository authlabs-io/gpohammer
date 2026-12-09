# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The bindings file reader - ADR-0004 rule 12, project decisions 64 to 67.
#
# policy/bindings.yaml is tool state, not a declaration, so it has its own schema
# (src/schema/bindings.schema.json), but it is parsed and checked by the declaration reader's own blocks
# (src/adapters/Declaration.ps1, which shares this module's script scope): the same positions, the
# same refusal of keys differing only in case, the same reworded schema errors. Checks across files
# (a binding with no definition) are the declaration set's (src/adapters/DeclarationSet.ps1).

$script:BindingsFileAdr = 'docs/adr/0004-gpo-identity.md'
$script:BindingsFileSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/bindings.schema.json'

$script:BindingsFileReader = [pscustomobject]@{
    Header = 'Bindings file failed validation'
    Adr    = $script:BindingsFileAdr
    Noun   = 'the bindings file'
}

# Each section, by its key in the file, and the output property that holds it.
$script:BindingsFileSection = [ordered]@{
    'gpo'        = 'Gpo'
    'wmi-filter' = 'WmiFilter'
}

# The checks the schema cannot make, for a file that passed it: a key that is not a definition name
# (at the key), and one GUID bound twice in a section (at the later value). Emits error records.
$script:BindingsFileCheck = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    foreach ($section in $script:BindingsFileSection.Keys) {
        $first = [System.Collections.Generic.Dictionary[guid, string]]::new()

        foreach ($name in @($Entry.Content[$section].Keys)) {
            $segment = @($section, [string]$name)
            $location = & $script:DeclarationLocation -Content $Entry.Content -Segment $segment
            $text = $Entry.Content[$section][$name]
            $earlier = $null
            $message = $null

            if ($name -cnotmatch $script:DeclarationNamePattern) {
                $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $segment -Key $true
                $message = "${location}: definition name '$name' is not 1 to 64 of a-z, 0-9 and -"
                $errorArgs = @{
                    File    = 0
                    Path    = $Path
                    Line    = $position.Line
                    Column  = $position.Column
                    Message = $message
                }
                & $script:DeclarationError @errorArgs
            }

            if ($first.TryGetValue([guid]$text, [ref]$earlier)) {
                $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $segment -Key $false
                $already = & $script:DeclarationLocation -Content $Entry.Content -Segment @($section, $earlier)
                $message = "${location}: GUID '$text' is already bound at $already"
                $errorArgs = @{
                    File    = 0
                    Path    = $Path
                    Line    = $position.Line
                    Column  = $position.Column
                    Message = $message
                }
                & $script:DeclarationError @errorArgs
            } else {
                $first[[guid]$text] = [string]$name
            }
        }
    }
}

# Reads and checks the bindings file, and emits its parse (Path, Root, Content), or nothing when the
# file does not exist. Any error refuses. Get-BindingsFile and Get-DeclarationSet share it: the set's
# check of each binding against the definitions needs Root, for the binding's position.
$script:BindingsFileRead = {
    [CmdletBinding()]
    param ([string]$Path)

    $all = & $script:BindingsFileReadAll -Path $Path -Collect $false

    if ($all.Errors.Count -gt 0) {
        $sorted = @($all.Errors | Sort-Object -Property Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:BindingsFileReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:BindingsFileReader.Adr)
    }

    $all.Entry
}

# The bindings file read as BindingsFileRead reads it, collecting instead of refusing (validate,
# project decision 261): Errors, its error records, and Entry, its parse, null for no file or one
# with an error. Without Collect, a YAML syntax error refuses at once, its cause kept.
$script:BindingsFileReadAll = {
    [CmdletBinding()]
    param ([string]$Path, [bool]$Collect)

    $errors = [System.Collections.Generic.List[object]]::new()
    $entry = $null

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $parseArgs = @{ File = 0; Path = $Path; Reader = $script:BindingsFileReader; Collect = $Collect }
        $one = & $script:DeclarationParse @parseArgs
        $errors.AddRange([object[]]$one.Errors)
        $entry = $one.Read

        if ($null -ne $entry) {
            $loaded = & $script:DeclarationSchemaLoad -Path $script:BindingsFileSchemaPath

            foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
                $errors.Add($record)
            }

            if ($errors.Count -eq 0) {
                foreach ($record in @(& $script:BindingsFileCheck -Path $Path -Entry $entry)) {
                    $errors.Add($record)
                }
            }
        }
    }

    if ($errors.Count -gt 0) {
        $entry = $null
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:BindingsFileReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Entry = $entry }
}

# The bindings file's parse, or $null for no file, as the GpoHammer.BindingsFile Get-BindingsFile
# emits.
$script:BindingsFileObject = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Entry)

    $bound = [ordered]@{}

    foreach ($property in $script:BindingsFileSection.Values) {
        $byName = [System.Collections.Generic.Dictionary[string, guid]]::new([System.StringComparer]::Ordinal)
        $bound[$property] = $byName
    }

    if ($null -ne $Entry) {
        foreach ($section in $script:BindingsFileSection.Keys) {
            $byName = $bound[$script:BindingsFileSection[$section]]

            foreach ($name in @($Entry.Content[$section].Keys)) {
                $byName.Add([string]$name, [guid]$Entry.Content[$section][$name])
            }
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.BindingsFile'
        Path       = $Path
        Gpo        = $bound['Gpo']
        WmiFilter  = $bound['WmiFilter']
    }
}


function Get-BindingsFile {
    <#
        .SYNOPSIS
            Reads policy/bindings.yaml and validates it against src/schema/bindings.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.BindingsFile: its Path, and Gpo and WmiFilter, each a dictionary
            from definition name to [guid], in the order written. Names are looked up exactly, as
            definition names are lower case. A GUID is a value, so the Default Domain Controllers
            Policy's, which AD spells with one lower-case f, matches its upper-case binding.

            A file that does not exist is no bindings (project decision 67): every definition then
            binds by name.

            Any error refuses the read with one GpoHammerException, Category Schema, that lists
            each error as 'file:line:column  message', by position:
              - an empty file, or one holding more than one YAML document;
              - every schema error, reworded: a missing or unknown section, a section that is not a
                map (an empty one is written {}), a value that is not a quoted, braced upper-case
                GUID (an unquoted one reads as a map);
              - for a file that passes the schema: a key that is not a definition name, and one
                GUID bound twice in a section.
            A YAML syntax error or duplicate key refuses at once, at YamlDotNet's position, and two
            keys differing only in case are an error at the later key.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12 (ADR-0002 rule 5a).

        .PARAMETER Path
            The bindings file, policy/bindings.yaml. Errors name it as given.

        .EXAMPLE
            $bindings = Get-BindingsFile -Path 'policy/bindings.yaml'

            Returns the bindings, or refuses with every error in the file.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.BindingsFile')]
    param (
        # The bindings file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        $entry = & $script:BindingsFileRead -Path $Path
        & $script:BindingsFileObject -Path $Path -Entry $entry
    }
}


function Set-BindingsFile {
    <#
        .SYNOPSIS
            Writes policy/bindings.yaml whole, and checks it reads back.

        .DESCRIPTION
            Writes both sections, gpo then wmi-filter, each sorted ordinally by definition name,
            each GUID quoted, braced and upper case, an empty section as {} (ADR-0004 rule 12,
            project decision 67), as declaration text. Replaces any file there: the bindings file
            has one canonical form and is rewritten whole (ADR-0004 rule 5). Then reads it back with
            Get-BindingsFile and emits what it read, one GpoHammer.BindingsFile.

            Refused with a GpoHammerException:
              - Precondition: the file cannot be written;
              - Schema: a file Get-BindingsFile refuses, such as a name that is not a definition
                name or one GUID bound twice in a section;
              - Codec: a file that reads back differently from the bindings written, naming the
                first difference.

        .PARAMETER Path
            The bindings file, policy/bindings.yaml.

        .PARAMETER Gpo
            Each GPO definition's definition name to its GPO's ID ([guid]).

        .PARAMETER WmiFilter
            Each WMI filter definition's definition name to its filter's ID ([guid]).

        .EXAMPLE
            $bindings = Set-BindingsFile -Path 'policy/bindings.yaml' -Gpo $gpoIds -WmiFilter $filterIds

            Writes the bindings and returns them as read back.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.BindingsFile')]
    param (
        # The bindings file.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # GPO definition names to GPO IDs.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Gpo,

        # WMI filter definition names to filter IDs.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$WmiFilter
    )

    process {
        & $script:DeclarationYamlCheck

        $given = @{
            Gpo       = $Gpo
            WmiFilter = $WmiFilter
        }
        $content = [ordered]@{}

        foreach ($section in $script:BindingsFileSection.Keys) {
            $byName = $given[$script:BindingsFileSection[$section]]
            $names = [string[]]@($byName.Keys | ForEach-Object -Process { [string]$_ })
            [array]::Sort($names, [System.StringComparer]::Ordinal)
            $written = [ordered]@{}

            foreach ($name in $names) {
                $written[$name] = '{' + ([guid]$byName[$name]).ToString().ToUpperInvariant() + '}'
            }

            $content[$section] = $written
        }

        $text = (Set-DeclarationText -Content $content).Text

        if ($PSCmdlet.ShouldProcess($Path, 'Write bindings file')) {
            $writeArgs = @{
                Cmdlet = $PSCmdlet
                Path   = $Path
                Text   = $text
                New    = $false
                Adr    = $script:BindingsFileAdr
            }
            & $script:DeclarationWrite @writeArgs

            $read = Get-BindingsFile -Path $Path
            $readBack = [ordered]@{}

            foreach ($section in $script:BindingsFileSection.Keys) {
                $byName = $read.($script:BindingsFileSection[$section])
                $readSection = [ordered]@{}

                foreach ($name in $byName.Keys) {
                    $readSection[$name] = '{' + $byName[$name].ToString().ToUpperInvariant() + '}'
                }

                $readBack[$section] = $readSection
            }

            $difference = & $script:DeclarationSame -Written $content -Read $readBack -Location ''

            if ($null -ne $difference) {
                $message = "'$Path' reads back differently from the bindings written, at $difference"
                throw [GpoHammerException]::new($message, 'Codec', $script:BindingsFileAdr)
            }

            $read
        }
    }
}
