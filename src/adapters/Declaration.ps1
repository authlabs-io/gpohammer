# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The declaration reader - ADR-0002 rules 4, 5a and 5b, PRD-0006 decision 11.
#
# Each file is read three ways:
#   - YamlDotNet's YamlStream (the copy powershell-yaml bundles) gives every node's position, and
#     reports a syntax error or duplicate key at its own position; keys differing only in case are
#     found in it too, because powershell-yaml would merge them;
#   - the values come from a second YamlStream, typed as powershell-yaml 0.4.12's
#     ConvertFrom-Yaml -Ordered types them, by its rules copied here (DeclarationYamlValue): the
#     cmdlet took 5 of validate's 9 seconds reading a test domain's 227 files, the copy 1.5 (decision 396);
#   - JsonSchema.Net, the library Test-Json wraps, checks them against src/schema/gpohammer.schema.json.
# Test-Json itself is not used: it reports the errors inside the schema's 'if' branches as real ones
# and returns only text. The library's list output carries each error's keyword and evaluation path,
# so errors under an 'if' are dropped, and each kept one is reworded from the schema node it names.
#
# An adapter, not engine code: it reads files and wraps two libraries we do not own, whose failures
# are rethrown typed here (ADR-0006 rule 5). A file that does not parse stops the read at once; every
# other error, in every file, is collected and refused together.

$script:DeclarationAdr = 'docs/adr/0002-runtime-and-stack.md'
$script:DeclarationYamlVersion = [version]'0.4.12'
# The module folder (src/ in a checkout), which ships the schemas (project decision 94).
$script:DeclarationRoot = Split-Path -Path $PSScriptRoot -Parent
$script:DeclarationSchemaPath = Join-Path -Path $script:DeclarationRoot -ChildPath 'schema/gpohammer.schema.json'
$script:DeclarationNamePattern = '^[a-z0-9-]{1,64}$'
$script:DeclarationCompare = [System.StringComparer]::OrdinalIgnoreCase

# What the shared parse and schema check below say about the files they read: the refusal's first
# line, the ADR it cites, and what one file is called. The bindings file reader has its own
# (src/adapters/BindingsFile.ps1, project decision 67).
$script:DeclarationReader = [pscustomobject]@{
    Header = 'Declarations failed validation'
    Adr    = $script:DeclarationAdr
    Noun   = 'a declaration'
}

# How a JSON Schema type reads to someone writing YAML.
$script:DeclarationTypeText = @{
    string  = 'a string'
    integer = 'an integer'
    number  = 'a number'
    boolean = 'true or false'
    array   = 'a list'
    object  = 'a map'
    null    = 'empty'
}

# A JSON pointer ('/computer/policies/0') as its unescaped segments.
$script:DeclarationSegment = {
    [CmdletBinding()]
    param ([string]$Pointer)

    if ($Pointer.Length -gt 1) {
        foreach ($segment in $Pointer.Substring(1).Split('/')) {
            $segment.Replace('~1', '/').Replace('~0', '~')
        }
    }
}

# The parsed value at a path of segments, or $null.
$script:DeclarationValueAt = {
    [CmdletBinding()]
    param ([object]$Content, [string[]]$Segment)

    $value = $Content

    foreach ($name in $Segment) {
        if ($value -is [System.Collections.IDictionary]) {
            $value = $value[$name]
        } elseif ($value -is [System.Collections.IList]) {
            $value = $value[[int]$name]
        } else {
            $value = $null
        }
    }

    , $value
}

# The JSON Schema type of a parsed value.
$script:DeclarationTypeOf = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($null -eq $Value) {
        'null'
    } elseif ($Value -is [bool]) {
        'boolean'
    } elseif ($Value -is [string]) {
        'string'
    } elseif ($Value -is [System.Collections.IDictionary]) {
        'object'
    } elseif ($Value -is [System.Collections.IList]) {
        'array'
    } elseif ($Value -is [int] -or $Value -is [long] -or $Value -is [System.Numerics.BigInteger]) {
        'integer'
    } else {
        'number'
    }
}

# A path of segments as the admin reads it: computer.policies[2], counting list items from 1.
$script:DeclarationLocation = {
    [CmdletBinding()]
    param ([object]$Content, [string[]]$Segment)

    if ($Segment.Count -eq 0) {
        'the top level'
    } else {
        $text = ''
        $value = $Content

        foreach ($name in $Segment) {
            if ($value -is [System.Collections.IList]) {
                $text += '[' + ([int]$name + 1) + ']'
                $value = $value[[int]$name]
            } else {
                if ($text.Length -gt 0) {
                    $text += '.'
                }

                $text += $name
                $value = & $script:DeclarationValueAt -Content $value -Segment @($name)
            }
        }

        $text
    }
}

# The schema node an evaluation path names. A '$ref' segment follows the current node's local
# reference ('#/$defs/...'), the only kind the schema uses.
$script:DeclarationSchemaNode = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Schema, [string[]]$Segment)

    $node = $Schema

    foreach ($name in $Segment) {
        if ($name -eq '$ref') {
            $reference = [string]$node['$ref']
            $node = $Schema

            foreach ($part in (& $script:DeclarationSegment -Pointer $reference.Substring(1))) {
                $node = $node[$part]
            }
        } elseif ($node -is [System.Collections.IList]) {
            $node = $node[[int]$name]
        } else {
            $node = $node[$name]
        }
    }

    , $node
}

# The position of the YAML node at a path of segments: the key's, when Key is set and the last
# segment is a map key, else the value's. A segment YamlDotNet cannot follow (a key powershell-yaml
# retyped) leaves the position at the deepest node found.
$script:DeclarationPosition = {
    [CmdletBinding()]
    param ([object]$Root, [string[]]$Segment, [bool]$Key)

    $node = $Root
    $keyNode = $null

    foreach ($name in $Segment) {
        $next = $null
        $keyNode = $null

        if ($node -is [YamlDotNet.RepresentationModel.YamlMappingNode]) {
            foreach ($pair in $node.Children.GetEnumerator()) {
                $isScalar = $pair.Key -is [YamlDotNet.RepresentationModel.YamlScalarNode]

                if ($isScalar -and $pair.Key.Value -ceq $name) {
                    $keyNode = $pair.Key
                    $next = $pair.Value
                }
            }
        } elseif ($node -is [YamlDotNet.RepresentationModel.YamlSequenceNode]) {
            $next = $node.Children[[int]$name]
        }

        if ($null -eq $next) {
            break
        }

        $node = $next
    }

    $mark = $node.Start

    if ($Key -and $null -ne $keyNode) {
        $mark = $keyNode.Start
    }

    [pscustomobject]@{ Line = [int]$mark.Line; Column = [int]$mark.Column }
}

# One schema error, reworded from its keyword and the schema node its evaluation path names.
$script:DeclarationSchemaMessage = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Schema, [object]$Content, [string[]]$Instance,
        [string[]]$Evaluation, [string]$Keyword, [string]$Library)

    $node = & $script:DeclarationSchemaNode -Schema $Schema -Segment $Evaluation
    $value = & $script:DeclarationValueAt -Content $Content -Segment $Instance
    $location = & $script:DeclarationLocation -Content $Content -Segment $Instance
    $useKey = $false
    # Project decision 386 item 2: the value given and what is allowed, for an unknown field, enum and
    # type; null otherwise. An unknown field's Given is its name.
    $given = $null
    $allowedList = $null
    # Project decision 427: an Enabled ADMX policy's option left empty reads in plan's words. The schema
    # node tells which part of the option failed; the policy's name is read from the declaration.
    # Other files' schemas (a working mode's, a blueprint's) hold no option, and some no '$defs'.
    $option = $null
    $optionProblem = $null
    $optionDepth = 1

    if ($Schema.Contains('$defs') -and $Schema['$defs'].Contains('admxElementValue')) {
        $option = $Schema['$defs']['admxElementValue']
    }

    if ($null -eq $option) {
        $optionProblem = $null
    } elseif ($Keyword -eq 'minLength' -and [object]::ReferenceEquals($node, $option['items'])) {
        $optionProblem = 'needs one or more non-empty entries'
        $optionDepth = 2
    } elseif ($Keyword -eq 'minProperties' -and [object]::ReferenceEquals($node, $option)) {
        $optionProblem = 'needs one or more named entries'
    } elseif ($Keyword -eq 'minLength' -and (
            [object]::ReferenceEquals($node, $option['additionalProperties']) -or
            [object]::ReferenceEquals($node, $option['propertyNames']))) {
        $optionProblem = 'needs every entry to have a non-empty name, and text (which may be empty)'
        $optionDepth = 2
        $useKey = [object]::ReferenceEquals($node, $option['propertyNames'])
    }

    if ($null -ne $optionProblem) {
        $elementName = $Instance[$Instance.Count - $optionDepth]
        $policyPath = [string[]]@($Instance | Select-Object -SkipLast ($optionDepth + 1))
        $declared = & $script:DeclarationValueAt -Content $Content -Segment $policyPath
        $text = "Element '$elementName' of ADMX policy '$($declared['policy'])' $optionProblem"
    } elseif ($Keyword -eq '' -and $Evaluation.Count -gt 0 -and $Evaluation[-1] -eq 'additionalProperties') {
        $parent = @($Instance | Select-Object -SkipLast 1)
        $ownerPath = @($Evaluation | Select-Object -SkipLast 1)
        $owner = & $script:DeclarationSchemaNode -Schema $Schema -Segment $ownerPath
        $allowed = @($owner['properties'].Keys) -join ', '
        $where = 'at the top level'

        if ($parent.Count -gt 0) {
            $where = 'in ' + (& $script:DeclarationLocation -Content $Content -Segment $parent)
        }

        $text = "unknown field '$($Instance[-1])' $where; allowed: $allowed"
        $useKey = $true
        $given = $Instance[-1]
        $allowedList = [string[]]@($owner['properties'].Keys)

        # A side's own preferenceTargets block is the old shape, not a misspelling (decision 486 item 6).
        if ($Instance.Count -eq 3 -and $Instance[0] -cin 'user', 'computer' -and
            $Instance[1] -ceq 'preferences' -and $Instance[2] -ceq 'preferenceTargets') {
            $text = "$($Instance[0]).preferences.preferenceTargets is no longer read: move each target into the" +
            ' items whose targets: name it, or import again'
            $useKey = $false
            $given = $null
            $allowedList = $null
        }
    } elseif ($Keyword -eq 'required') {
        # The parse's maps ignore case, and JSON Schema does not: 'Name:' is no 'name:'. Compare the
        # keys exactly, or the missing name drops out of the message.
        $present = [string[]]@($value.Keys)
        $missing = @($node['required'] | Where-Object -FilterScript { $present -cnotcontains $_ })
        $text = "$location is missing '" + ($missing -join "', '") + "'"
    } elseif ($Keyword -eq 'dependentRequired') {
        $missing = [System.Collections.Generic.List[string]]::new()

        foreach ($present in $node['dependentRequired'].Keys) {
            if ($value.Contains($present)) {
                foreach ($needed in $node['dependentRequired'][$present]) {
                    if (-not $value.Contains($needed) -and -not $missing.Contains($needed)) {
                        $missing.Add($needed)
                    }
                }
            }
        }

        $text = "$location is missing '" + ($missing -join "', '") + "'"
    } elseif ($Keyword -in 'minProperties', 'maxProperties') {
        # Only a GPO blueprint's principal uses these, both 1: one field of several (decision 119).
        $text = "$location must hold exactly one of '" + (@($node['properties'].Keys) -join "', '") + "'"
    } elseif ($Keyword -eq 'enum') {
        $text = "$location is '$value'; allowed: " + (@($node['enum']) -join ', ')
        $given = $value
        $allowedList = [string[]]@($node['enum'])
    } elseif ($Keyword -eq 'type') {
        $expected = @($node['type'])
        $actual = & $script:DeclarationTypeOf -Value $value
        $wanted = @($expected | ForEach-Object -Process { $script:DeclarationTypeText[$_] }) -join ' or '
        $text = "$location must be $wanted, not $($script:DeclarationTypeText[$actual])"
        $given = $value
        $allowedList = [string[]]$expected

        if ($expected -contains 'string' -and $actual -in 'integer', 'number', 'boolean') {
            $text += '; quote it'
        }
    } elseif ($Keyword -eq 'pattern' -and $node.Contains('description')) {
        $text = "$location '$value' is not $($node['description'])"
        $given = $value
    } elseif ($Keyword -eq 'pattern') {
        $text = "$location '$value' does not match '$($node['pattern'])'"
        $given = $value
    } else {
        $text = "${location}: $Library"
    }

    [pscustomobject]@{ Message = $text; Key = $useKey; Given = $given; Allowed = $allowedList }
}

# Builds one error record. Line 0 means no position is known. Pointer is the RFC 6901 JSON Pointer
# of the node in the file, Given the value found there and Allowed what may stand there, each null
# when not known (project decisions 386, 390); Adr is set by the stage that collects the record.
$script:DeclarationError = {
    [CmdletBinding()]
    param ([int]$File, [string]$Path, [int]$Line, [int]$Column, [string]$Message, [object]$Pointer = $null,
        [object]$Given = $null, [object]$Allowed = $null)

    $text = '{0}:{1}:{2}  {3}' -f $Path, $Line, $Column, $Message

    if ($Line -eq 0) {
        $text = '{0}  {1}' -f $Path, $Message
    }

    [pscustomobject]@{
        File    = $File
        Path    = $Path
        Line    = $Line
        Column  = $Column
        Message = $Message
        Text    = $text
        Pointer = $Pointer
        Given   = $Given
        Allowed = $Allowed
        Adr     = $null
    }
}

# A path of segments as an RFC 6901 JSON Pointer: '/computer/policies/0'.
$script:DeclarationPointer = {
    [CmdletBinding()]
    param ([string[]]$Segment)

    $pointer = ''

    foreach ($name in $Segment) {
        $pointer += '/' + $name.Replace('~', '~0').Replace('/', '~1')
    }

    $pointer
}

# Sets each record's Adr, where no earlier stage set it.
$script:DeclarationErrorAdr = {
    [CmdletBinding()]
    param ([object[]]$Record, [string]$Adr)

    foreach ($item in $Record) {
        if ($null -eq $item.Adr) {
            $item.Adr = $Adr
        }
    }
}

# The refusal message for a list of error records.
$script:DeclarationRefusal = {
    [CmdletBinding()]
    param ([string]$Header, [object[]]$Record)

    $text = '{0} ({1} errors):' -f $Header, $Record.Count

    foreach ($item in $Record) {
        $text += "`n  " + $item.Text
    }

    $text
}

# Map keys that differ only in case, in one parsed document. powershell-yaml reads every map into a
# case-insensitive dictionary, so it would keep one of the two and drop the other without a word
# (measured on 0.4.12, 2026-10-18). YamlDotNet still holds both: it refuses only an exact repeat.
# Emits one error record per later key, at its position.
$script:DeclarationCaseDuplicate = {
    [CmdletBinding()]
    param ([int]$File, [string]$Path, [object]$Root)

    $pending = [System.Collections.Generic.Stack[object]]::new()
    $pending.Push($Root)

    while ($pending.Count -gt 0) {
        $node = $pending.Pop()

        if ($node -is [YamlDotNet.RepresentationModel.YamlMappingNode]) {
            $first = [System.Collections.Generic.Dictionary[string, object]]::new($script:DeclarationCompare)

            foreach ($pair in $node.Children.GetEnumerator()) {
                $key = $pair.Key
                $earlier = $null

                if ($key -is [YamlDotNet.RepresentationModel.YamlScalarNode] -and $null -ne $key.Value) {
                    if ($first.TryGetValue($key.Value, [ref]$earlier)) {
                        $message = "key '$($key.Value)' differs from '$($earlier.Value)' on line " +
                        "$($earlier.Start.Line) only in case; YAML would keep one and silently drop the other"
                        $errorArgs = @{
                            File    = $File
                            Path    = $Path
                            Line    = $key.Start.Line
                            Column  = $key.Start.Column
                            Message = $message
                        }
                        & $script:DeclarationError @errorArgs
                    } else {
                        $first[$key.Value] = $key
                    }
                }

                $pending.Push($pair.Value)
            }
        } elseif ($node -is [YamlDotNet.RepresentationModel.YamlSequenceNode]) {
            foreach ($child in $node.Children) {
                $pending.Push($child)
            }
        }
    }
}

# Refuses (Category Precondition) unless exactly powershell-yaml 0.4.12 is loaded (ADR-0002 rule 5a):
# the positions come from its bundled YamlDotNet. With none loaded, as in a fresh pwsh, it loads 0.4.12
# when installed, as Test-Prerequisite does: the settings file, offline validate and the watcher read
# YAML before a run's prerequisite check (decision 412).
$script:DeclarationYamlCheck = {
    [CmdletBinding()]
    param ()
    $yamlName = 'powershell-yaml'
    $loaded = @(Get-Module -Name $yamlName)
    $loadedText = 'none'

    if ($loaded.Count -eq 0) {
        $installed = @(Get-Module -ListAvailable -SkipEditionCheck -Name $yamlName)
        $pinned = @($installed | Where-Object -FilterScript { $_.Version -eq $script:DeclarationYamlVersion })

        if ($pinned.Count -eq 0) {
            $versions = 'none'
            if ($installed.Count -gt 0) {
                $versions = @($installed | ForEach-Object -Process { [string]$_.Version }) -join ', '
            }
            $text = "$yamlName $script:DeclarationYamlVersion is required and not installed (installed:" +
            " $versions); Install-Module -Name $yamlName -RequiredVersion $script:DeclarationYamlVersion"
            throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationAdr)
        }

        try {
            Import-Module -Name $yamlName -RequiredVersion $script:DeclarationYamlVersion -ErrorAction Stop
        } catch {
            $text = "Cannot load module '$yamlName': $($_.Exception.Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationAdr, $_.Exception)
        }
        $loaded = @([pscustomobject]@{ Version = $script:DeclarationYamlVersion })
    } else {
        $loadedText = @($loaded | ForEach-Object -Process { [string]$_.Version }) -join ', '
    }

    if ($loaded.Count -ne 1 -or $loaded[0].Version -ne $script:DeclarationYamlVersion) {
        $text = "powershell-yaml $script:DeclarationYamlVersion is required; '$loadedText' is loaded"
        throw [GpoHammerException]::new($text, 'Precondition', $script:DeclarationAdr)
    }
}

# A schema file, as the library evaluates it and as a tree the messages read.
$script:DeclarationSchemaLoad = {
    [CmdletBinding()]
    param ([string]$Path)

    $schemaText = Get-Content -LiteralPath $Path -Raw
    # One options object for every file: JsonSchema.Net builds the schema's checks again for each new
    # one, which took 2 of validate's seconds over a test domain's 227 files (decision 396).
    $options = [Json.Schema.EvaluationOptions]::new()
    $options.OutputFormat = [Json.Schema.OutputFormat]::List
    [pscustomobject]@{
        # JsonSchema.Net directly, not Test-Json, for the keyword and evaluation path of each error.
        Schema  = [Json.Schema.JsonSchema]::FromText($schemaText)
        Tree    = ConvertFrom-Json -InputObject $schemaText -AsHashtable
        Options = $options
    }
}

# Parses one file the first two ways (see the top of this file). Emits one object: Errors, the
# file's error records, and Read, its parse (null when there are errors). A YAML syntax error or
# duplicate key refuses at once, as the reader's refusal; with Collect it is one more error record
# (validate, project decision 261). Text, when not null, stands in for the file's own (a draft,
# project decision 377): nothing is read from disk for it.
$script:DeclarationYamlStyle = [System.Globalization.NumberStyles]'Float, Integer'
$script:DeclarationYamlCulture = [System.Globalization.CultureInfo]::InvariantCulture
$script:DeclarationYamlInfinity = [regex]::new('^[-+]?(\.inf|\.Inf|\.INF)$')
$script:DeclarationYamlNull = [string[]]@('', '~', 'null', 'Null', 'NULL')
# Every plain scalar the typing below could turn from text: a boolean, a number (a digit, or .NET's
# infinity and NaN words or sign), or a null word. Others are text without trying.
$script:DeclarationYamlTyped = [regex]::new('\d|true|false|inf|nan|null|' + [char]0x221E + '|^\s*$|^~$',
    [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

# A whole number as powershell-yaml gives it: an int when it fits, else a long, else the BigInteger.
$script:DeclarationYamlWhole = {
    [CmdletBinding()]
    param ([System.Numerics.BigInteger]$Number)

    $whole = $Number -as [int]

    if ($null -eq $whole) {
        $whole = $Number -as [long]
    }

    if ($null -eq $whole) {
        $whole = $Number
    }

    $whole
}

# One scalar's value, by powershell-yaml 0.4.12's Convert-ValueToProperType: an explicit
# yaml.org tag first; then, for a plain scalar, a boolean, a whole number, a decimal, a double or
# null, in that order; else the text.
$script:DeclarationYamlScalar = {
    [CmdletBinding()]
    param ([YamlDotNet.RepresentationModel.YamlScalarNode]$Scalar)

    $text = $Scalar.Value
    $tag = [string]$Scalar.Tag
    $isDone = $false
    $value = $text

    if ($text -isnot [string]) {
        $value = $Scalar
        $isDone = $true
    } elseif ($tag.StartsWith('tag:yaml.org,2002:', [System.StringComparison]::Ordinal)) {
        $isDone = $tag -in 'tag:yaml.org,2002:str', 'tag:yaml.org,2002:null', 'tag:yaml.org,2002:bool',
        'tag:yaml.org,2002:int', 'tag:yaml.org,2002:float', 'tag:yaml.org,2002:timestamp'
        $flag = $false
        $big = [System.Numerics.BigInteger]::Zero
        $number = [decimal]0

        if ($tag -ceq 'tag:yaml.org,2002:null') {
            $value = $null
        } elseif ($tag -ceq 'tag:yaml.org,2002:bool') {
            if (-not [bool]::TryParse($text, [ref]$flag)) {
                throw [System.FormatException]::new("failed to parse scalar $text as boolean")
            }

            $value = $flag
        } elseif ($tag -ceq 'tag:yaml.org,2002:int') {
            $prefix = if ($text.Length -gt 2) { $text.Substring(0, 2) } else { '' }

            if ($prefix -ceq '0o' -or $prefix -ceq '0x') {
                $big = [System.Numerics.BigInteger]::new([System.Convert]::ToInt64($text.Substring(2),
                        $(if ($prefix -ceq '0o') { 8 } else { 16 })))
            } elseif (-not [System.Numerics.BigInteger]::TryParse($text, $script:DeclarationYamlStyle,
                    $script:DeclarationYamlCulture, [ref]$big)) {
                throw [System.FormatException]::new("failed to parse scalar $text as long")
            }

            $value = & $script:DeclarationYamlWhole -Number $big
        } elseif ($tag -ceq 'tag:yaml.org,2002:float') {
            if ($script:DeclarationYamlInfinity.IsMatch($text)) {
                $value = [double]::PositiveInfinity

                if ($text.StartsWith('-')) {
                    $value = [double]::NegativeInfinity
                }
            } elseif ([decimal]::TryParse($text, [System.Globalization.NumberStyles]::Float,
                    $script:DeclarationYamlCulture, [ref]$number)) {
                $value = $number
            } else {
                throw [System.FormatException]::new("failed to parse scalar $text as decimal")
            }
        } elseif ($tag -ceq 'tag:yaml.org,2002:timestamp') {
            $stamp = [datetime]::SpecifyKind([datetime]$text, [System.DateTimeKind]::Utc)
            $roundTrip = [System.Globalization.DateTimeStyles]::RoundtripKind
            $value = [datetime]::Parse($stamp.ToString('o'), $null, $roundTrip)
        }
    }

    if (-not $isDone -and $Scalar.Style -eq [YamlDotNet.Core.ScalarStyle]::Plain) {
        $flag = $false
        $big = [System.Numerics.BigInteger]::Zero
        $number = [decimal]0
        $double = [double]0

        if ([bool]::TryParse($text, [ref]$flag)) {
            $value = $flag
        } elseif ([System.Numerics.BigInteger]::TryParse($text, $script:DeclarationYamlStyle,
                $script:DeclarationYamlCulture, [ref]$big)) {
            $value = & $script:DeclarationYamlWhole -Number $big
        } elseif ([decimal]::TryParse($text, [System.Globalization.NumberStyles]::Float,
                $script:DeclarationYamlCulture, [ref]$number)) {
            $value = $number
        } elseif ([double]::TryParse($text, [System.Globalization.NumberStyles]::Float,
                $script:DeclarationYamlCulture, [ref]$double)) {
            $value = $double
        } elseif ($text -in $script:DeclarationYamlNull) {
            $value = $null
        }
    }

    $value
}

# One node's values as powershell-yaml 0.4.12's ConvertFrom-Yaml -Ordered gives them: a mapping as
# an [ordered] dictionary, a sequence as a List[object], a scalar typed as above.
# A mapping whose keys merged ignoring case goes into Merged, when given.
$script:DeclarationYamlValue = {
    [CmdletBinding()]
    param ([YamlDotNet.RepresentationModel.YamlNode]$Node, [object]$Merged = $null)

    if ($Node -is [YamlDotNet.RepresentationModel.YamlMappingNode]) {
        $map = [ordered]@{}

        foreach ($key in $Node.Children.Keys) {
            $map[$key.Value] = & $script:DeclarationYamlValue -Node $Node.Children[$key] -Merged $Merged
        }

        if ($null -ne $Merged -and $map.Count -lt $Node.Children.Count) {
            $Merged.Add($Node)
        }

        $map
    } elseif ($Node -is [YamlDotNet.RepresentationModel.YamlSequenceNode]) {
        $list = [System.Collections.Generic.List[object]]::new()

        foreach ($child in $Node.Children) {
            $list.Add((& $script:DeclarationYamlValue -Node $child -Merged $Merged))
        }

        , $list
    } else {
        # Text that can only stay text, most of a file, skips the typing (decision 396).
        $isText = $Node.Tag.IsEmpty -and $Node.Value -is [string]

        if ($isText -and $Node.Style -eq [YamlDotNet.Core.ScalarStyle]::Plain) {
            $isText = -not $script:DeclarationYamlTyped.IsMatch($Node.Value)
        }

        if ($isText) {
            $Node.Value
        } else {
            & $script:DeclarationYamlScalar -Scalar $Node
        }
    }
}

# A file's values. ConvertFrom-Yaml parses the text with a line feed added, which a kept block
# scalar at the end ('|+') holds, so this parses the same text.
$script:DeclarationYamlContent = {
    [CmdletBinding()]
    param ([string]$Text, [object]$Merged = $null)

    $stream = [YamlDotNet.RepresentationModel.YamlStream]::new()
    $stream.Load([System.IO.StringReader]::new($Text + "`n"))

    if ($stream.Documents.Count -gt 0) {
        & $script:DeclarationYamlValue -Node $stream.Documents[0].RootNode -Merged $Merged
    }
}

$script:DeclarationParse = {
    [CmdletBinding()]
    param ([int]$File, [string]$Path, [object]$Reader, [object]$Text = $null, [bool]$Collect = $false)

    $atStart = @{
        File   = $File
        Path   = $Path
        Line   = 1
        Column = 1
    }
    $found = [System.Collections.Generic.List[object]]::new()
    $read = $null

    $isLoaded = $true

    if ($null -eq $Text -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $found.Add((& $script:DeclarationError @atStart -Message 'does not exist'))
    } else {
        $yamlSource = $Text

        if ($null -eq $yamlSource) {
            $yamlSource = Get-Content -LiteralPath $Path -Raw -Encoding 'utf8'
        }

        if ($null -eq $yamlSource) {
            $yamlSource = ''
        }

        # YamlDotNet's own parse, for node positions; powershell-yaml exposes none.
        $stream = [YamlDotNet.RepresentationModel.YamlStream]::new()

        # The one catch here turns YamlDotNet's failure into a typed refusal, or into a record when
        # collecting (ADR-0006 rule 5).
        try {
            $stream.Load([System.IO.StringReader]::new($yamlSource))
        } catch {
            $cause = $_.Exception

            while ($null -ne $cause -and $cause -isnot [YamlDotNet.Core.YamlException]) {
                $cause = $cause.InnerException
            }

            # YamlDotNet 16 throws a bare System.Exception, with no position, for some errors: an
            # unclosed '[' that runs into the next line (measured 2026-10-17).
            $errorArgs = @{
                File    = $File
                Path    = $Path
                Line    = 0
                Column  = 0
                Message = 'is not valid YAML; YamlDotNet gives no position for this error'
            }

            if ($null -ne $cause) {
                $errorArgs.Line = $cause.Start.Line
                $errorArgs.Column = $cause.Start.Column
                $errorArgs.Message = $cause.Message
            } else {
                $cause = $_.Exception
            }

            $record = & $script:DeclarationError @errorArgs
            $isLoaded = $false

            if (-not $Collect) {
                $refusal = & $script:DeclarationRefusal -Header $Reader.Header -Record @($record)
                throw [GpoHammerException]::new($refusal, 'Schema', $Reader.Adr, $cause)
            }

            $found.Add($record)
        }

        if ($isLoaded -and $stream.Documents.Count -eq 0) {
            $found.Add((& $script:DeclarationError @atStart -Message 'is empty'))
        } elseif ($isLoaded -and $stream.Documents.Count -gt 1) {
            $start = $stream.Documents[1].RootNode.Start
            $errorArgs = @{
                File    = $File
                Path    = $Path
                Line    = $start.Line
                Column  = $start.Column
                Message = "holds $($stream.Documents.Count) YAML documents; $($Reader.Noun) is one"
            }
            $found.Add((& $script:DeclarationError @errorArgs))
        } elseif ($isLoaded) {
            # A case-only repeat leaves the parsed values wrong, so the file goes no further. Only a
            # mapping the values merged can hold one, so the walk for its position runs only then
            # (decision 396).
            $mergedMap = [System.Collections.Generic.List[object]]::new()
            $content = & $script:DeclarationYamlContent -Text $yamlSource -Merged $mergedMap
            $repeated = @()

            if ($mergedMap.Count -gt 0) {
                $caseArgs = @{ File = $File; Path = $Path; Root = $stream.Documents[0].RootNode }
                $repeated = @(& $script:DeclarationCaseDuplicate @caseArgs)
            }

            if ($repeated.Count -gt 0) {
                $found.AddRange([object[]]$repeated)
            } else {
                $read = [pscustomobject]@{
                    File    = $File
                    Path    = $Path
                    Root    = $stream.Documents[0].RootNode
                    Content = $content
                }
            }
        }
    }

    [pscustomobject]@{ Errors = $found.ToArray(); Read = $read }
}

# Every schema error in one parsed file (the third way), reworded, as error records.
$script:DeclarationSchemaError = {
    [CmdletBinding()]
    param ([object]$Loaded, [object]$Entry)

    $json = ConvertTo-Json -InputObject $Entry.Content -Depth 100 -Compress
    $result = $Loaded.Schema.Evaluate([System.Text.Json.Nodes.JsonNode]::Parse($json), $Loaded.Options)
    $seen = [System.Collections.Generic.HashSet[string]]::new()

    foreach ($detail in $result.Details) {
        if ($null -eq $detail.Errors -or $detail.Errors.Count -eq 0) {
            continue
        }

        $evaluation = @(& $script:DeclarationSegment -Pointer $detail.EvaluationPath.ToString())

        # An 'if' failing is how the schema chooses a branch, not a declaration error.
        if ($evaluation -contains 'if') {
            continue
        }

        $instance = @(& $script:DeclarationSegment -Pointer $detail.InstanceLocation.ToString())

        foreach ($keyword in $detail.Errors.Keys) {
            $messageArgs = @{
                Schema     = $Loaded.Tree
                Content    = $Entry.Content
                Instance   = $instance
                Evaluation = $evaluation
                Keyword    = $keyword
                Library    = $detail.Errors[$keyword]
            }
            $message = & $script:DeclarationSchemaMessage @messageArgs
            $position = & $script:DeclarationPosition -Root $Entry.Root -Segment $instance -Key $message.Key
            $errorArgs = @{
                File    = $Entry.File
                Path    = $Entry.Path
                Line    = $position.Line
                Column  = $position.Column
                Message = $message.Message
                Pointer = & $script:DeclarationPointer -Segment $instance
                Given   = $message.Given
                Allowed = $message.Allowed
            }
            $record = & $script:DeclarationError @errorArgs

            # One failed value can fail several branches the same way.
            if ($seen.Add($record.Text)) {
                $record
            }
        }
    }
}

# The checks a JSON Schema cannot make, for a file that passed the schema: a definition name that is
# its file name (ADR-0004), and no ADMX policy, raw registry setting or link given twice (PRD-0006
# decisions 3, 4 and 10). Emits error records.
$script:DeclarationDuplicate = {
    [CmdletBinding()]
    param ([int]$File, [string]$Path, [object]$Content, [object]$Root, [string]$Name)

    # Each list to check: where it sits, and the field that names an entry.
    $lists = [System.Collections.Generic.List[object]]::new()

    # A GPO definition and a WMI filter definition are named by their file (project decision 61).
    if ($Content['kind'] -in 'gpo', 'wmi-filter' -and $Name -cnotmatch $script:DeclarationNamePattern) {
        $message = "definition name '$Name' is not 1 to 64 of a-z, 0-9 and -"
        & $script:DeclarationError -File $File -Path $Path -Line 1 -Column 1 -Message $message
    }

    if ($Content['kind'] -eq 'gpo') {
        foreach ($side in 'computer', 'user') {
            $lists.Add([pscustomobject]@{ Base = @($side, 'policies'); Field = 'policy' })
            $lists.Add([pscustomobject]@{ Base = @($side, 'registry'); Field = 'key' })
        }
    } elseif ($Content['kind'] -eq 'link-order') {
        $lists.Add([pscustomobject]@{ Base = @('links'); Field = 'gpo' })
    }

    foreach ($list in $lists) {
        $value = & $script:DeclarationValueAt -Content $Content -Segment $list.Base

        if ($null -eq $value) {
            continue
        }

        $entries = @($value)
        $seen = [System.Collections.Generic.Dictionary[string, int]]::new($script:DeclarationCompare)

        for ($index = 0; $index -lt $entries.Count; $index++) {
            $entry = $entries[$index]
            $identity = [string]$entry[$list.Field]

            # A raw registry setting is its key and value name; a key-only one has no value name.
            # Another domain's GPO is its domain and braced GUID (project decision 439).
            if ($list.Field -eq 'gpo' -and $entry.Contains('domain')) {
                $identity = ([string]$entry['domain']).ToLowerInvariant() + '/' +
                ([guid][string]$entry['gpoId']).ToString('B').ToUpperInvariant()
            } elseif ($list.Field -eq 'key' -and $entry.Contains('value')) {
                $identity += "`nvalue:" + $entry['value']
            } elseif ($list.Field -eq 'key' -and $entry.Contains('clearValues')) {
                $identity += "`nclearValues"
            } elseif ($list.Field -eq 'key' -and $entry.Contains('deleteSubkeys')) {
                $identity += "`ndeleteSubkeys"
            } elseif ($list.Field -eq 'key') {
                $identity += "`nkey"
            }

            if ($seen.ContainsKey($identity)) {
                $firstSegment = $list.Base + [string]$seen[$identity]
                $first = & $script:DeclarationLocation -Content $Content -Segment $firstSegment
                $segment = $list.Base + [string]$index + $list.Field
                $location = & $script:DeclarationLocation -Content $Content -Segment $segment

                $why = switch ($list.Base[-1]) {
                    'policies' {
                        "ADMX policy '$identity' is already declared at $first"
                    }
                    'registry' {
                        "the same raw registry setting is already declared at $first"
                    }
                    'links' {
                        "GPO '$identity' is already linked at $first; one GPO twice at a scope is not supported"
                    }
                }

                $position = & $script:DeclarationPosition -Root $Root -Segment $segment -Key $false
                $errorArgs = @{
                    File    = $File
                    Path    = $Path
                    Line    = $position.Line
                    Column  = $position.Column
                    Message = "${location}: $why"
                    Pointer = & $script:DeclarationPointer -Segment $segment
                }
                & $script:DeclarationError @errorArgs
            } else {
                $seen[$identity] = $index
            }
        }
    }
}

# Reads and checks declaration files. Emits one object: Errors, every file's error records; Parsed,
# each parse (File, its index in Path; Path; Root, its YAML node tree; Content); and Failed, the
# File index of each parse with an error. Text maps a path to the text that stands in for it (a
# draft). Collect keeps going past a YAML syntax error (validate, project decision 261).
$script:DeclarationReadAll = {
    [CmdletBinding()]
    param ([string[]]$Path, [System.Collections.IDictionary]$Text = @{}, [bool]$Collect = $false)

    $loaded = & $script:DeclarationSchemaLoad -Path $script:DeclarationSchemaPath
    $errors = [System.Collections.Generic.List[object]]::new()
    $parsed = [System.Collections.Generic.List[object]]::new()
    $failed = [System.Collections.Generic.HashSet[int]]::new()

    for ($file = 0; $file -lt $Path.Count; $file++) {
        $parseArgs = @{
            File    = $file
            Path    = $Path[$file]
            Reader  = $script:DeclarationReader
            Text    = $Text[$Path[$file]]
            Collect = $Collect
        }
        $one = & $script:DeclarationParse @parseArgs
        $errors.AddRange([object[]]$one.Errors)

        if ($null -ne $one.Read) {
            $parsed.Add($one.Read)
        }
    }

    foreach ($entry in $parsed) {
        $found = [System.Collections.Generic.List[object]]::new()

        foreach ($record in @(& $script:DeclarationSchemaError -Loaded $loaded -Entry $entry)) {
            $found.Add($record)
        }

        if ($found.Count -eq 0) {
            $duplicateArgs = @{
                File    = $entry.File
                Path    = $entry.Path
                Content = $entry.Content
                Root    = $entry.Root
                Name    = [System.IO.Path]::GetFileNameWithoutExtension($entry.Path)
            }

            foreach ($record in @(& $script:DeclarationDuplicate @duplicateArgs)) {
                $found.Add($record)
            }
        }

        $errors.AddRange($found)

        if ($found.Count -gt 0) {
            $null = $failed.Add($entry.File)
        }
    }

    & $script:DeclarationErrorAdr -Record $errors.ToArray() -Adr $script:DeclarationReader.Adr
    [pscustomobject]@{ Errors = $errors.ToArray(); Parsed = $parsed.ToArray(); Failed = $failed }
}

# Reads and checks declaration files, and emits each one's parse (File, its index in Path; Path; Root,
# its YAML node tree; Content) once every file has passed. Any error, in any file, refuses them all
# together. Get-Declaration and Get-DeclarationSet share it: the set's checks across files need Root.
$script:DeclarationRead = {
    [CmdletBinding()]
    param ([string[]]$Path)

    $all = & $script:DeclarationReadAll -Path $Path

    if ($all.Errors.Count -gt 0) {
        $sorted = @($all.Errors | Sort-Object -Property File, Line, Column -Stable)
        $refusal = & $script:DeclarationRefusal -Header $script:DeclarationReader.Header -Record $sorted
        throw [GpoHammerException]::new($refusal, 'Schema', $script:DeclarationReader.Adr)
    }

    $all.Parsed
}

# One file's parse as the GpoHammer.Declaration Get-Declaration emits.
$script:DeclarationObject = {
    [CmdletBinding()]
    param ([object]$Entry)

    $held = $null

    if ($Entry.Content -is [System.Collections.IDictionary] -and $Entry.Content.Contains('reference')) {
        $held = $Entry.Content['reference']
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.Declaration'
        Path       = $Entry.Path
        Kind       = $Entry.Content['kind']
        Name       = [System.IO.Path]::GetFileNameWithoutExtension($Entry.Path)
        Content    = $Entry.Content
        # The reference block of a reference GPO; null for a managed GPO and the other kinds.
        Reference  = $held
    }
}


function Get-Declaration {
    <#
        .SYNOPSIS
            Reads declaration files and validates them against src/schema/gpohammer.schema.json.

        .DESCRIPTION
            Emits one GpoHammer.Declaration per file, in the order given: its Path, Kind (gpo,
            wmi-filter or link-order), Name (the file name without .yaml; a definition name for a
            GPO or WMI filter definition) and Content (the values, as ConvertFrom-Yaml -Ordered
            reads them).

            Every file is checked before anything is emitted. Any error refuses the whole read with
            one GpoHammerException, Category Schema, that lists each error as
            'file:line:column  message', file by file in the order given, then by position:
              - a file that does not exist, is empty, or holds more than one YAML document;
              - every schema error, reworded: an unknown field names the allowed ones, an enum
                lists its values, a number where text belongs asks for quotes (ADR-0002 rule 5a);
              - for a file that passes the schema: a GPO or WMI filter definition's file name that
                is not a definition name, and the same ADMX policy, raw registry setting or linked
                GPO twice.
            A YAML syntax error or duplicate key refuses at once, at YamlDotNet's position. Two keys
            of one map that differ only in case are an error at the later key, and that file is not
            checked further: powershell-yaml would read them as one, silently dropping a value.

            Refused with Category Precondition when the loaded powershell-yaml is not exactly
            0.4.12 (ADR-0002 rule 5a): the positions come from its bundled YamlDotNet.

        .PARAMETER Path
            The declaration files, each a .yaml file under policy/. Errors name them as given.

        .EXAMPLE
            $declarations = Get-Declaration -Path $files

            Returns the declarations, or refuses with every error in every file.

        .LINK
            docs/prd/0006-declaration-schema.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.Declaration')]
    param (
        # The declaration files.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Path
    )

    process {
        & $script:DeclarationYamlCheck

        foreach ($entry in @(& $script:DeclarationRead -Path $Path)) {
            & $script:DeclarationObject -Entry $entry
        }
    }
}

# The first place a read-back value differs from the value written, as text, or nothing when they
# are the same: maps with the same keys in the same order, lists of the same length, strings equal
# exactly, integers equal in value whatever their type, booleans equal. A commented value is compared
# as its value: the reader ignores comments.
$script:DeclarationSame = {
    [CmdletBinding()]
    param ([object]$Written, [object]$Read, [string]$Location)

    $where = $Location

    if ($where.Length -eq 0) {
        $where = '(the whole file)'
    }

    if (& $script:DeclarationTextIsCommented -Value $Written) {
        & $script:DeclarationSame -Written $Written.Value -Read $Read -Location $Location
    } elseif ($Written -is [System.Collections.IDictionary]) {
        $writtenKeys = [string[]]@($Written.Keys | ForEach-Object -Process { [string]$_ })
        $readKeys = [string[]]@()

        if ($Read -is [System.Collections.IDictionary]) {
            $readKeys = [string[]]@($Read.Keys | ForEach-Object -Process { [string]$_ })
        }

        if (-not [System.Linq.Enumerable]::SequenceEqual($writtenKeys, $readKeys)) {
            "${where}: wrote the keys '$($writtenKeys -join ', ')' and read '$($readKeys -join ', ')'"
        } else {
            $differences = foreach ($key in $writtenKeys) {
                $childArgs = @{
                    Written  = $Written[$key]
                    Read     = $Read[$key]
                    Location = "$Location.$key".TrimStart('.')
                }
                & $script:DeclarationSame @childArgs
            }

            @($differences) | Select-Object -First 1
        }
    } elseif ($Written -is [System.Collections.IList]) {
        if ($Read -isnot [System.Collections.IList] -or $Read.Count -ne $Written.Count) {
            "${where}: wrote a list of $($Written.Count) and read '$Read'"
        } else {
            $differences = for ($index = 0; $index -lt $Written.Count; $index++) {
                $childArgs = @{
                    Written  = $Written[$index]
                    Read     = $Read[$index]
                    Location = "$Location[$index]"
                }
                & $script:DeclarationSame @childArgs
            }

            @($differences) | Select-Object -First 1
        }
    } else {
        $same = $false

        if ($Written -is [string] -or $Written -is [bool]) {
            $same = $null -ne $Read -and $Read.GetType() -eq $Written.GetType() -and $Read -ceq $Written
        } elseif ($null -ne $Written -and $null -ne $Read -and $Read -isnot [string] -and $Read -isnot [bool]) {
            $same = [decimal]$Read -eq [decimal]$Written
        }

        if (-not $same) {
            "${where}: wrote '$Written' and read '$Read'"
        }
    }
}

# Writes text to a file as UTF-8 without a BOM, creating its folder. With New, refuses a file that
# already exists, at the moment of creation.
$script:DeclarationWrite = {
    [CmdletBinding()]
    param (
        [System.Management.Automation.PSCmdlet]$Cmdlet, [string]$Path, [string]$Text, [bool]$New, [string]$Adr,
        [byte[]]$Byte
    )

    $full = $Cmdlet.GetUnresolvedProviderPathFromPSPath($Path)
    $mode = [System.IO.FileMode]::Create

    if ($New) {
        $mode = [System.IO.FileMode]::CreateNew
    }

    try {
        $folder = [System.IO.Path]::GetDirectoryName($full)

        if (-not [string]::IsNullOrEmpty($folder)) {
            [void][System.IO.Directory]::CreateDirectory($folder)
        }

        # GetBytes never writes a BOM. Bytes given (a script file, decision 350) are written as they are.
        $bytes = $Byte

        if ($null -eq $bytes) {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        }
        $stream = [System.IO.File]::Open($full, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)

        try {
            $stream.Write($bytes, 0, $bytes.Length)
        } finally {
            $stream.Dispose()
        }
    } catch {
        $message = "Cannot write '$Path': $($_.Exception.Message)"
        throw [GpoHammerException]::new($message, 'Precondition', $Adr, $_.Exception)
    }
}


function Set-Declaration {
    <#
        .SYNOPSIS
            Writes a declaration's content to a new declaration file, and checks it reads back.

        .DESCRIPTION
            Writes the content as declaration text (Set-DeclarationText, project decision 68), UTF-8
            without a BOM, creating the file's folder, then reads the file back with
            Get-Declaration and emits what it read, one GpoHammer.Declaration. Only import writes a
            declaration; apply never edits one (ADR-0004 rule 5).

            With -Force, a file that exists is replaced, its comments and formatting lost: one
            GPO's import rewrites its definition and the link orders it inserts a link into
            (project decisions 81 and 95 item 1).

            Refused with a GpoHammerException:
              - Precondition: the file already exists without -Force (import writes only into a
                new folder, project decision 72), or cannot be written;
              - Codec: content Set-DeclarationText refuses, or a file that reads back differently
                from the content written, naming the first difference (an import bug; the file is
                left for inspection);
              - Schema: a file Get-Declaration refuses (an import bug too).

        .PARAMETER Path
            The file to write: under policy/gpos/, policy/wmi-filters/ or policy/links/,
            <name>.yaml.

        .PARAMETER Content
            The content, from ConvertTo-GpoDefinition, ConvertTo-WmiFilterDefinition or
            ConvertTo-LinkOrder.

        .PARAMETER Force
            Replace a file that exists.

        .EXAMPLE
            $declaration = Set-Declaration -Path 'policy/gpos/default-domain-policy.yaml' -Content $content

            Writes the GPO definition and returns it as read back.

        .LINK
            docs/adr/0002-runtime-and-stack.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.Declaration')]
    param (
        # The file to write.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The content to write.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Replace a file that exists.
        [Parameter()]
        [switch]$Force
    )

    process {
        & $script:DeclarationYamlCheck

        $text = (Set-DeclarationText -Content $Content).Text

        if (-not $Force -and (Test-Path -LiteralPath $Path)) {
            $message = "'$Path' already exists; import writes declarations only into a new folder"
            throw [GpoHammerException]::new($message, 'Precondition', $script:DeclarationAdr)
        }

        if ($PSCmdlet.ShouldProcess($Path, 'Write declaration')) {
            $writeArgs = @{
                Cmdlet = $PSCmdlet
                Path   = $Path
                Text   = $text
                New    = -not $Force
                Adr    = $script:DeclarationAdr
            }
            & $script:DeclarationWrite @writeArgs

            $read = Get-Declaration -Path $Path
            $difference = & $script:DeclarationSame -Written $Content -Read $read.Content -Location ''

            if ($null -ne $difference) {
                $message = "'$Path' reads back differently from the content written, at $difference"
                throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationAdr)
            }

            $read
        }
    }
}


function Remove-Declaration {
    <#
        .SYNOPSIS
            Deletes a declaration file.

        .DESCRIPTION
            Deletes the file, and emits its path. Only Import-ScopesFile deletes a declaration: the
            link order file of a scope deleted in AD, and the old name of one it renames (PRD-0033,
            project decision 405 items 7 and 8).

            Refused with a GpoHammerException, Category Precondition: a file that does not exist, or
            cannot be deleted, with the cause as the inner exception.

        .PARAMETER Path
            The file to delete.

        .EXAMPLE
            $null = Remove-Declaration -Path 'policy/links/stage.yaml'

            Deletes the link order file.

        .LINK
            docs/prd/0033-scopes-file.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param (
        # The file to delete.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path
    )

    process {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            $message = "'$Path' does not exist, so it cannot be deleted"
            throw [GpoHammerException]::new($message, 'Precondition', $script:DeclarationAdr)
        }

        if ($PSCmdlet.ShouldProcess($Path, 'Delete declaration')) {
            try {
                Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
            } catch {
                $message = "Cannot delete '$Path': $($_.Exception.Message)"
                throw [GpoHammerException]::new($message, 'Precondition', $script:DeclarationAdr, $_.Exception)
            }

            $Path
        }
    }
}
