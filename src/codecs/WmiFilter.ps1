# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# WMI filter codec - ADR-0003 rule 9, PRD-0006 decision 8.
#
# Two small text formats, verified in docs/reference/gpo-data-sources.md (WMI filters):
#   - the WMI filter query, a filter's msWMI-Parm2, the query count and then each query whole:
#       1;3;10;55;WQL;root\CIMv2;Select * From Win32_ComputerSystem where DomainRole = 5;
#       2;3;10;57;WQL;root\CIMv2;<57 characters>;3;10;55;WQL;root\CIMv2;<55 characters>;
#     the count, then for each query the lengths of its language, namespace and query and its three
#     strings, each followed by ';'. No spec defines the numbers; the domain's capture does, and
#     GPMC's own filters of two and three queries (docs/reference/live-probes.md, 2026-11-15).
#     MS-GPOL's own example (4.4.2) has a wrong query length, so it is refused here.
#   - the WMI filter reference, a GPO's gPCWQLFilter: [<domain FQDN>;<filter ID>;<flags>]
#     (MS-GPOL 2.2.4).
#
# Pure: text in, typed objects out. Raw-preserving: Raw is the exact text, and every other field is
# derived from it. Each format has one validator, its parser. The build form puts the text together
# from parts and parses it, so encode is exactly as strict as decode. Only captured shapes are
# accepted: one or more WQL queries, ASCII text, flags 0, an upper-case braced filter ID.

$script:WmiFilterAdr = 'docs/adr/0003-declaration-model.md'
$script:WmiFilterNumber = '(?:0|[1-9][0-9]*)'
$script:WmiFilterLanguage = 'WQL'
$script:WmiFilterCountPattern = ('^(?<count>{0});' -f $script:WmiFilterNumber)
# One query's three lengths, read from the cursor (\G).
$script:WmiFilterHeaderPattern = (
    '\G(?<language>{0});(?<namespace>{0});(?<query>{0});' -f $script:WmiFilterNumber
)
$script:WmiFilterReferencePattern = '^\[(?<domain>[^;\[\]]*);(?<id>[^;\[\]]*);(?<flags>[^;\[\]]*)\]$'
$script:WmiFilterLabel = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
$script:WmiFilterDomainPattern = ('^{0}(?:\.{0})*$' -f $script:WmiFilterLabel)

# The query text's parser, shared by both parameter sets of Get-WmiFilterQuery.
$script:WmiFilterQueryParse = {
    [CmdletBinding()]
    param ([string]$Text)

    if ($Text -match '[^\x20-\x7E]') {
        $message = 'WMI filter query holds non-ASCII text; no capture shows how its lengths are counted'
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    $countMatch = [regex]::Match($Text, $script:WmiFilterCountPattern)

    if (-not $countMatch.Success) {
        $message = "WMI filter query '$Text' does not start with a ';'-terminated decimal count"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    $count = 0

    if (-not [int]::TryParse($countMatch.Groups['count'].Value, [ref]$count) -or $count -gt $Text.Length) {
        $message = "WMI filter query count $($countMatch.Groups['count'].Value) does not match its text"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    if ($count -eq 0) {
        $message = 'WMI filter query holds no query; GPMC saves a filter with at least one'
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    # Each query is read whole, in turn: its three lengths, then its three strings. The strings are
    # read by their declared lengths, never by splitting on ';': a query may hold one.
    $cursor = $countMatch.Length
    $item = [System.Collections.Generic.List[object]]::new()

    for ($number = 1; $number -le $count; $number++) {
        $found = [regex]::new($script:WmiFilterHeaderPattern).Match($Text, $cursor)

        if (-not $found.Success) {
            $message = "WMI filter query $number does not start with three ';'-terminated decimal numbers"
            throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
        }

        $cursor += $found.Length
        $parts = [ordered]@{}

        foreach ($name in 'language', 'namespace', 'query') {
            $length = [int]$found.Groups[$name].Value
            $end = $cursor + $length

            if ($length -eq 0) {
                $message = "WMI filter query $number has an empty $name"
                throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
            }

            if ($end -ge $Text.Length -or $Text[$end] -ne ';') {
                $message = "WMI filter query $number's $name length $length does not match its text"
                throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
            }

            $parts[$name] = $Text.Substring($cursor, $length)
            $cursor = $end + 1
        }

        if ($parts.language -cne $script:WmiFilterLanguage) {
            $message = "WMI filter query $number language '$($parts.language)' is not WQL, the only one captured"
            throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
        }

        $item.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.WmiFilterQueryItem'
                Language   = $parts.language
                Namespace  = $parts.namespace
                Query      = $parts.query
            })
    }

    if ($cursor -ne $Text.Length) {
        $message = "WMI filter query has text after its last query: '$($Text.Substring($cursor))'"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.WmiFilterQuery'
        Raw        = $Text
        Count      = $count
        Queries    = $item.ToArray()
    }
}

# WQL syntax (project decision 113 item 3): MS-WMI's WQL schema and data query grammar, section "WQL
# Schema and Data Query", read with letters in either case (its ALPHA is upper case only), a string
# constant in "" or '' (from its prose; its STRING rule is malformed), NOT before an operand (GPMC
# saved it and WMI ran it), brackets balanced, and an object path as Class, Class=@ or
# Class.Key=value[,Key=value] (MS-WMI section "CIM Path and Namespace"). Keywords ignore case.
# Syntax only: a class or
# property that does not exist is not found here. Blanks are spaces and tabs.
$script:WmiFilterWqlLexer = [regex]::new(
    '\G(?:(?<blank>[ \t]+)|(?<string>"[^"]*"|''[^'']*'')|(?<number>[-+]?(?:\d*\.\d+|\d+))|' +
    '(?<word>(?:__)?[A-Za-z](?:[A-Za-z0-9]|_+[A-Za-z0-9])*)|(?<symbol><>|!=|<=|>=|[=<>,*(){}.@]))'
)

# Words that are never a class or property name.
$script:WmiFilterWqlReserved = [string[]]@(
    'SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT', 'IS', 'LIKE', 'NULL', 'TRUE', 'FALSE', 'ASSOCIATORS',
    'REFERENCES', 'OF'
)

# The WHERE keywords of ASSOCIATORS OF and REFERENCES OF; all but the last two take '=' and a name.
$script:WmiFilterWqlAssociator = [string[]]@(
    'AssocClass', 'RequiredAssocQualifier', 'RequiredQualifier', 'ResultClass', 'ResultRole', 'Role',
    'KeysOnly', 'ClassDefsOnly'
)
$script:WmiFilterWqlReference = [string[]]@(
    'RequiredQualifier', 'ResultClass', 'Role', 'KeysOnly', 'ClassDefsOnly'
)
$script:WmiFilterWqlComparison = [string[]]@('=', '!=', '<>', '<=', '>=', '<', '>')

# The first thing wrong with a WQL query, as text naming its character (counted from 1); nothing when
# it is valid. Every step below does nothing once a problem is found, so the first one stands.
$script:WmiFilterWqlProblem = {
    [CmdletBinding()]
    param ([string]$Query)

    $state = @{ Token = [System.Collections.Generic.List[object]]::new(); Index = 0; Problem = $null }
    $cursor = 0

    while ($null -eq $state.Problem -and $cursor -lt $Query.Length) {
        $found = $script:WmiFilterWqlLexer.Match($Query, $cursor)

        if (-not $found.Success) {
            $character = $Query[$cursor]
            $shown = if ([int]$character -lt 0x20 -or [int]$character -gt 0x7E) {
                'U+{0:X4}' -f [int]$character
            } else {
                "'$character'"
            }
            $state.Problem = if ($character -eq '"' -or $character -eq "'") {
                "the string at character $($cursor + 1) has no closing quote ($character)"
            } else {
                "character $($cursor + 1), $shown, is not part of WQL"
            }
        } else {
            foreach ($kind in 'string', 'number', 'word', 'symbol') {
                if ($found.Groups[$kind].Success) {
                    $state.Token.Add([pscustomobject]@{ Kind = $kind; Text = $found.Value; At = $cursor + 1 })
                }
            }

            $cursor += $found.Length
        }
    }

    $state.Token.Add([pscustomobject]@{ Kind = 'end'; Text = ''; At = $Query.Length + 1 })

    $isWord = {
        param ([string[]]$Word)

        $token = $state.Token[$state.Index]
        $token.Kind -ceq 'word' -and $Word -contains $token.Text
    }
    $isSymbol = {
        param ([string[]]$Symbol)

        $token = $state.Token[$state.Index]
        $token.Kind -ceq 'symbol' -and $Symbol -ccontains $token.Text
    }
    $fail = {
        param ([string]$Wanted)

        if ($null -eq $state.Problem) {
            $token = $state.Token[$state.Index]
            $shown = if ($token.Kind -ceq 'end') { 'the end of the query' } else { "'$($token.Text)'" }
            $state.Problem = "expected $Wanted at character $($token.At), found $shown"
        }
    }
    $word = {
        param ([string]$Word)

        if ($null -eq $state.Problem) {
            if (& $isWord $Word) { $state.Index++ } else { & $fail $Word }
        }
    }
    $symbol = {
        param ([string[]]$Symbol, [string]$Wanted)

        if ($null -eq $state.Problem) {
            if (& $isSymbol $Symbol) { $state.Index++ } else { & $fail $Wanted }
        }
    }
    $name = {
        param ([string]$Wanted)

        if ($null -eq $state.Problem) {
            $token = $state.Token[$state.Index]

            if ($token.Kind -ceq 'word' -and $script:WmiFilterWqlReserved -notcontains $token.Text) {
                $state.Index++
            } else {
                & $fail $Wanted
            }
        }
    }
    $constant = {
        if ($null -eq $state.Problem) {
            $token = $state.Token[$state.Index]

            if ($token.Kind -cin 'number', 'string' -or (& $isWord 'TRUE', 'FALSE')) {
                $state.Index++
            } else {
                & $fail 'a number, a string in quotes, TRUE or FALSE'
            }
        }
    }

    # A WHERE expression: operands joined by AND or OR, each with any NOTs before it, in balanced
    # brackets. An operand is Property op constant, Property IS [NOT] NULL, or __CLASS = Class.
    $expression = {
        $depth = 0
        $operand = $true
        $done = $false

        while ($null -eq $state.Problem -and -not $done) {
            if ($operand) {
                while (& $isWord 'NOT') {
                    $state.Index++
                }

                if (& $isSymbol '(') {
                    $state.Index++
                    $depth++
                } elseif (& $isWord '__CLASS') {
                    $state.Index++
                    & $symbol @('=', '!=', '<>') '='
                    & $name 'a class name'
                    $operand = $false
                } else {
                    & $name 'a property name, NOT or ('

                    if ($null -eq $state.Problem) {
                        if (& $isWord 'IS') {
                            $state.Index++

                            if (& $isWord 'NOT') {
                                $state.Index++
                            }

                            & $word 'NULL'
                        } elseif ((& $isSymbol $script:WmiFilterWqlComparison) -or (& $isWord 'LIKE')) {
                            $state.Index++
                            & $constant
                        } else {
                            & $fail 'a comparison operator, LIKE or IS'
                        }
                    }

                    $operand = $false
                }
            } elseif ($depth -gt 0 -and (& $isSymbol ')')) {
                $state.Index++
                $depth--
            } elseif (& $isWord 'AND', 'OR') {
                $state.Index++
                $operand = $true
            } elseif ($depth -gt 0) {
                & $fail 'AND, OR or )'
            } else {
                $done = $true
            }
        }
    }

    # An object path, by MS-WMI's CIM path grammar (section "CIM Path and Namespace", OBJECT-PATH):
    # Class, Class=@, or Class.Key=value with any ,Key=value after it.
    $path = {
        & $name 'a class name'

        if ($null -eq $state.Problem -and (& $isSymbol '=')) {
            $state.Index++
            & $symbol '@' '@'
        } elseif ($null -eq $state.Problem -and (& $isSymbol '.')) {
            $state.Index++
            & $name 'a key property name'
            & $symbol '=' '='
            & $constant

            while ($null -eq $state.Problem -and (& $isSymbol ',')) {
                $state.Index++
                & $name 'a key property name'
                & $symbol '=' '='
                & $constant
            }
        }
    }

    # The WHERE of ASSOCIATORS OF or REFERENCES OF: at least one of its keywords, each at most once.
    $related = {
        param ([string[]]$Allowed)

        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $wanted = ($Allowed[0..($Allowed.Count - 2)] -join ', ') + ' or ' + $Allowed[-1]
        $any = $false

        while ($null -eq $state.Problem -and (& $isWord $Allowed)) {
            $token = $state.Token[$state.Index]

            if (-not $seen.Add($token.Text)) {
                $state.Problem = "'$($token.Text)' at character $($token.At) is given twice"
            } else {
                $state.Index++
                $any = $true

                if ($token.Text -notin 'KeysOnly', 'ClassDefsOnly') {
                    & $symbol '=' '='
                    & $name 'a name'
                }
            }
        }

        if (-not $any) {
            & $fail $wanted
        }
    }

    if ($null -eq $state.Problem) {
        if (& $isWord 'SELECT') {
            $state.Index++
            $all = & $isSymbol '*'

            if ($all) {
                $state.Index++
            } else {
                & $name 'a property name or *'

                while ($null -eq $state.Problem -and (& $isSymbol ',')) {
                    $state.Index++
                    & $name 'a property name'
                }
            }

            & $word 'FROM'

            if ($null -eq $state.Problem -and $all -and (& $isWord 'META_CLASS')) {
                $state.Index++

                if (& $isWord 'WHERE') {
                    $state.Index++
                    & $word '__THIS'
                    & $word 'ISA'
                    & $name 'a class name'
                }
            } else {
                & $name 'a class name'

                if ($null -eq $state.Problem -and (& $isWord 'WHERE')) {
                    $state.Index++
                    & $expression
                }
            }
        } elseif (& $isWord 'ASSOCIATORS', 'REFERENCES') {
            $allowed = $script:WmiFilterWqlReference

            if (& $isWord 'ASSOCIATORS') {
                $allowed = $script:WmiFilterWqlAssociator
            }

            $state.Index++
            & $word 'OF'
            & $symbol '{' '{'
            & $path
            & $symbol '}' '}'

            if ($null -eq $state.Problem -and (& $isWord 'WHERE')) {
                $state.Index++
                & $related $allowed
            }
        } else {
            & $fail 'SELECT, ASSOCIATORS or REFERENCES'
        }
    }

    if ($null -eq $state.Problem -and $state.Token[$state.Index].Kind -cne 'end') {
        & $fail 'the end of the query'
    }

    $state.Problem
}

# A WMI namespace (project decision 113 item 3), by MS-WMI's grammar (section "CIM Path and
# Namespace", NAMESPACE): names joined by \, each a letter then letters, digits or _ (an _ never
# last), letters in either case. Emits the problem as text; nothing when it is valid.
$script:WmiFilterNamespaceName = '[A-Za-z](?:[A-Za-z0-9]|_+[A-Za-z0-9])*'
$script:WmiFilterNamespacePattern = '^{0}(?:\\{0})*$' -f $script:WmiFilterNamespaceName

$script:WmiFilterNamespaceProblem = {
    [CmdletBinding()]
    param ([string]$Namespace)

    if ($Namespace -cnotmatch $script:WmiFilterNamespacePattern) {
        "'$Namespace' is not names joined by \, each a letter then letters, digits or _"
    }
}


$script:WmiFilterReferenceParse = {
    [CmdletBinding()]
    param ([string]$Text)

    $found = [regex]::Match($Text, $script:WmiFilterReferencePattern)

    if (-not $found.Success) {
        $message = "WMI filter reference '$Text' is not [<domain>;<filter ID>;<flags>]"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    $domain = $found.Groups['domain'].Value
    $idText = $found.Groups['id'].Value
    $flags = $found.Groups['flags'].Value

    if ($domain.Length -gt 253 -or $domain -notmatch $script:WmiFilterDomainPattern) {
        $message = "WMI filter reference domain '$domain' is not a DNS name"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    $id = [guid]::Empty
    $isBraced = [guid]::TryParseExact($idText, 'B', [ref]$id)

    if (-not $isBraced -or $idText -cne ('{' + $id.ToString().ToUpperInvariant() + '}')) {
        $message = "WMI filter reference ID '$idText' is not an upper-case braced GUID, the captured form"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    if ($flags -cne '0') {
        $message = "WMI filter reference flags '$flags' are not 0, the only value captured"
        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.WmiFilterReference'
        Raw        = $Text
        Domain     = $domain
        Id         = $id
        Flags      = 0
    }
}


function Get-WmiFilterQuery {
    <#
        .SYNOPSIS
            Decodes a WMI filter query (msWMI-Parm2), or builds one from its queries.

        .DESCRIPTION
            Returns one GpoHammer.WmiFilterQuery: the exact text (Raw), the count, and Queries, the
            list of GpoHammer.WmiFilterQueryItem (language, namespace and query) read from it, in the
            order the text holds them. The Build set writes the text from the queries, then parses
            it, so both sets enforce the same rules.

            Refused with a GpoHammerException, Category Codec: non-ASCII text, a count that is not a
            ';'-terminated decimal number (no leading zeros or signs), a count of 0, a query whose
            lengths are not three ';'-terminated decimal numbers, an empty part, a length that does
            not match its text, text after the last query, and a language other than WQL in any query.
            The Build set also refuses a query without a Language, Namespace or Query.

        .PARAMETER Text
            The msWMI-Parm2 value.

        .PARAMETER Queries
            The queries, in order: each a dictionary or an object with Language, Namespace and Query.
            WQL is the only language supported; a namespace, for example root\CIMv2, is kept as
            spelled.

        .EXAMPLE
            $query = Get-WmiFilterQuery -Text '1;3;10;24;WQL;root\CIMv2;Select * From Win32_Bios;'

            Returns Count 1, and Queries holding Language WQL, Namespace root\CIMv2 and Query
            'Select * From Win32_Bios'.

        .EXAMPLE
            $item = @{ Language = 'WQL'; Namespace = 'root\CIMv2'; Query = $wql }
            $query = Get-WmiFilterQuery -Queries @($item)

            Builds the text for a declared filter.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    [OutputType('GpoHammer.WmiFilterQuery')]
    param (
        # The msWMI-Parm2 value.
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [AllowEmptyString()]
        [string]$Text,

        # The queries, each with Language, Namespace and Query.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyCollection()]
        [object[]]$Queries
    )

    process {
        $source = $Text

        if ($PSCmdlet.ParameterSetName -eq 'Build') {
            $source = '{0};' -f @($Queries).Count
            $number = 0

            foreach ($one in $Queries) {
                $number++
                $given = @{}

                foreach ($field in 'Language', 'Namespace', 'Query') {
                    $value = if ($one -is [System.Collections.IDictionary]) {
                        if ($one.Contains($field)) { $one[$field] }
                    } elseif ($null -ne $one -and $null -ne $one.PSObject.Properties[$field]) {
                        $one.PSObject.Properties[$field].Value
                    }

                    if ($null -eq $value) {
                        $message = "WMI filter query $number has no $field"
                        throw [GpoHammerException]::new($message, 'Codec', $script:WmiFilterAdr)
                    }

                    $given[$field] = [string]$value
                }

                $lengths = '{0};{1};{2};' -f $given.Language.Length, $given.Namespace.Length, $given.Query.Length
                $source += $lengths + $given.Language + ';' + $given.Namespace + ';' + $given.Query + ';'
            }
        }

        & $script:WmiFilterQueryParse -Text $source
    }
}


function Set-WmiFilterQuery {
    <#
        .SYNOPSIS
            Encodes a WMI filter query as its msWMI-Parm2 text.

        .DESCRIPTION
            Rebuilds the text from the query's list of queries through Get-WmiFilterQuery, so it is
            validated exactly as a decoded one is. For a decoded query the result equals its Raw.

        .PARAMETER WmiFilterQuery
            A GpoHammer.WmiFilterQuery from Get-WmiFilterQuery.

        .EXAMPLE
            $text = Set-WmiFilterQuery -WmiFilterQuery $query

            Returns the msWMI-Parm2 value to write.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The query to encode.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.WmiFilterQuery')]
        [pscustomobject]$WmiFilterQuery
    )

    process {
        (Get-WmiFilterQuery -Queries $WmiFilterQuery.Queries).Raw
    }
}


function Get-WmiFilterReference {
    <#
        .SYNOPSIS
            Decodes a WMI filter reference (gPCWQLFilter), or builds one from a domain and filter ID.

        .DESCRIPTION
            Returns one GpoHammer.WmiFilterReference: the exact text, the domain's DNS name, the
            filter ID as a GUID, and the flags. The Build set writes '[<domain>;{<ID>};0]', with the
            ID upper case as the capture has it, then parses it, so both sets enforce the same rules.

            Refused with a GpoHammerException, Category Codec: text that is not three ';'-separated
            parts in brackets, a domain that is not a DNS name, an ID that is not an upper-case
            braced GUID, and flags other than 0. MS-GPOL 2.2.4 says clients ignore the flags; 0 is
            the only value captured.

        .PARAMETER Text
            The gPCWQLFilter value.

        .PARAMETER Domain
            The DNS name of the domain the filter lives in.

        .PARAMETER Id
            The filter's ID, its msWMI-ID.

        .EXAMPLE
            $reference = Get-WmiFilterReference -Text $gpo.gPCWQLFilter

            Returns the domain and the ID of the filter the GPO uses.

        .EXAMPLE
            $reference = Get-WmiFilterReference -Domain 'contoso.com' -Id $filterId

            Builds the value to write to a GPO.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    [OutputType('GpoHammer.WmiFilterReference')]
    param (
        # The gPCWQLFilter value.
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [AllowEmptyString()]
        [string]$Text,

        # The filter's domain.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyString()]
        [string]$Domain,

        # The filter's ID.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [guid]$Id
    )

    process {
        $source = $Text

        if ($PSCmdlet.ParameterSetName -eq 'Build') {
            $source = '[' + $Domain + ';{' + $Id.ToString().ToUpperInvariant() + '};0]'
        }

        & $script:WmiFilterReferenceParse -Text $source
    }
}


function Set-WmiFilterReference {
    <#
        .SYNOPSIS
            Encodes a WMI filter reference as its gPCWQLFilter text.

        .DESCRIPTION
            Rebuilds the text from the reference's domain and filter ID through
            Get-WmiFilterReference, so it is validated exactly as a decoded one is. For a decoded
            reference the result equals its Raw.

        .PARAMETER WmiFilterReference
            A GpoHammer.WmiFilterReference from Get-WmiFilterReference.

        .EXAMPLE
            $text = Set-WmiFilterReference -WmiFilterReference $reference

            Returns the gPCWQLFilter value to write.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The reference to encode.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.WmiFilterReference')]
        [pscustomobject]$WmiFilterReference
    )

    process {
        (Get-WmiFilterReference -Domain $WmiFilterReference.Domain -Id $WmiFilterReference.Id).Raw
    }
}
