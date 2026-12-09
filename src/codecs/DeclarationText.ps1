# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The declaration text codec - project decision 68, ADR-0002 rule 5.
#
# Writes a declaration's content (or the bindings file's) as block-style YAML. powershell-yaml cannot
# choose a style per string, and its block text turns a CR into LF (decision 47), so this codec is
# the project's own. Its rules:
#   - keys in the content's order, two-space indent, a list under a key at the key's indent, LF line
#     ends and a final LF; an empty list is [] and an empty map {};
#   - a string is plain only when it starts with a letter, holds no control character, no ': ' or
#     ' #', does not end in ':' or a space, and is not a word YAML reads as true, false or null;
#   - a string with a control character (CR, LF, tab, ...), an invisible format character (a BOM, a
#     zero-width space) or a Unicode line or paragraph separator is double-quoted with escapes on one
#     line; any other string is single-quoted;
#   - integers in invariant digits, booleans as true or false;
#   - a string, integer or boolean may carry a comment (decision 119 item 15), written after it on
#     its line as '  # <comment>'; a comment that is empty, or holds a line break or other control
#     character, is refused, and so is a comment on a map, a list or a commented value.
# Only the shapes the mapping functions build are accepted: an ordered map (or one of at most one
# key, whose order cannot vary) with string keys, a list, a string, an integer, a boolean and a
# commented value. A null, any other type, or an unordered map is refused, as content whose text
# would not be stable.
#
# Pure: content in, text out. Whether the text reads back as the content is checked where the file
# is written (Set-Declaration and Set-BindingsFile, src/adapters/), by the real reader.

$script:DeclarationTextAdr = 'docs/adr/0002-runtime-and-stack.md'
$script:DeclarationTextIndent = '  '
$script:DeclarationTextControl = '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]'
$script:DeclarationTextPlain = '^[A-Za-z]'
$script:DeclarationTextUnsafe = ': | #|[: ]$'
$script:DeclarationTextKeyword = '^(?i:y|n|yes|no|true|false|on|off|null)$'

# A value carrying a comment: [pscustomobject]@{ PSTypeName = 'GpoHammer.CommentedValue'; Value = 512;
# Comment = 'Domain Admins' } is written 'domainRid: 512  # Domain Admins'.
$script:DeclarationTextCommented = 'GpoHammer.CommentedValue'
$script:DeclarationTextIsCommented = {
    [CmdletBinding()]
    param ([object]$Value)

    $null -ne $Value -and $Value.PSObject.TypeNames[0] -eq $script:DeclarationTextCommented
}
$script:DeclarationTextInteger = @(
    [byte], [sbyte], [int16], [uint16], [int32], [uint32], [int64], [uint64]
)

# The named escapes of a YAML double-quoted string; any other control character is written \xHH or
# \uHHHH.
$script:DeclarationTextEscape = @{
    [char]0x00   = '\0'
    [char]0x07   = '\a'
    [char]0x08   = '\b'
    [char]0x09   = '\t'
    [char]0x0A   = '\n'
    [char]0x0B   = '\v'
    [char]0x0C   = '\f'
    [char]0x0D   = '\r'
    [char]0x1B   = '\e'
    [char]0x22   = '\"'
    [char]0x5C   = '\\'
    [char]0x85   = '\N'
    [char]0x2028 = '\L'
    [char]0x2029 = '\P'
}

# One string as a YAML scalar: plain, single-quoted or double-quoted with escapes.
$script:DeclarationTextString = {
    [CmdletBinding()]
    param ([string]$Text)

    $plain = $Text -cmatch $script:DeclarationTextPlain -and $Text -notmatch $script:DeclarationTextUnsafe
    $plain = $plain -and $Text -notmatch $script:DeclarationTextKeyword

    if ($Text -match $script:DeclarationTextControl) {
        $quoted = [System.Text.StringBuilder]::new('"')

        foreach ($character in $Text.ToCharArray()) {
            $escape = $script:DeclarationTextEscape[$character]

            if ($null -ne $escape) {
                [void]$quoted.Append($escape)
            } elseif ([string]$character -match $script:DeclarationTextControl) {
                if ([int]$character -le 0xFF) {
                    [void]$quoted.Append(('\x{0:X2}' -f [int]$character))
                } else {
                    [void]$quoted.Append(('\u{0:X4}' -f [int]$character))
                }
            } else {
                [void]$quoted.Append($character)
            }
        }

        [void]$quoted.Append('"')
        $quoted.ToString()
    } elseif ($plain) {
        $Text
    } else {
        "'" + $Text.Replace("'", "''") + "'"
    }
}

# A scalar's text, refusing a value that is not a string, an integer or a boolean. A commented value
# is its value's text and then its comment.
$script:DeclarationTextScalar = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Location)

    if (& $script:DeclarationTextIsCommented -Value $Value) {
        $comment = $Value.Comment

        if ($comment -isnot [string] -or $comment.Length -eq 0) {
            $message = "Content at '$Location' has a comment that is empty or not a string"
            throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationTextAdr)
        }

        if ($comment -match $script:DeclarationTextControl) {
            $message = "Content at '$Location' has a comment holding a line break or other control character;"
            $message += ' a comment must fit on its line'
            throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationTextAdr)
        }

        (& $script:DeclarationTextScalar -Value $Value.Value -Location $Location) + '  # ' + $comment
    } elseif ($Value -is [string]) {
        & $script:DeclarationTextString -Text $Value
    } elseif ($Value -is [bool]) {
        ([string]$Value).ToLowerInvariant()
    } elseif ($null -ne $Value -and $script:DeclarationTextInteger -contains $Value.GetType()) {
        $Value.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    } else {
        $type = 'null'

        if ($null -ne $Value) {
            $type = $Value.GetType().FullName
        }

        $message = "Content at '$Location' is $type; declaration text holds only maps, lists, strings,"
        $message += ' integers and booleans'
        throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationTextAdr)
    }
}

# What kind of node a value is: Map, List or Scalar. A map must have string keys and a stable order;
# a commented value is a scalar, and must hold one.
$script:DeclarationTextNode = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Location)

    if (& $script:DeclarationTextIsCommented -Value $Value) {
        $inner = $Value.Value
        $holds = $null

        if ($inner -is [System.Collections.IDictionary]) {
            $holds = 'a map'
        } elseif ($inner -is [System.Collections.IList]) {
            $holds = 'a list'
        } elseif (& $script:DeclarationTextIsCommented -Value $inner) {
            $holds = 'a commented value'
        }

        if ($null -ne $holds) {
            $message = "Content at '$Location' has a comment on $holds; only a string, an integer or a boolean"
            $message += ' carries one'
            throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationTextAdr)
        }

        'Scalar'
    } elseif ($Value -is [System.Collections.IDictionary]) {
        if ($Value -isnot [System.Collections.Specialized.OrderedDictionary] -and $Value.Count -gt 1) {
            $message = "Content at '$Location' is an unordered map; its key order, and so its text, would"
            $message += ' not be stable'
            throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationTextAdr)
        }

        foreach ($key in $Value.Keys) {
            if ($key -isnot [string]) {
                $message = "Content at '$Location' has the key '$key', a $($key.GetType().FullName), not a string"
                throw [GpoHammerException]::new($message, 'Codec', $script:DeclarationTextAdr)
            }
        }

        'Map'
    } elseif ($Value -is [System.Collections.IList]) {
        'List'
    } else {
        'Scalar'
    }
}

# A map's or a list's lines, each starting with the indent given.
$script:DeclarationTextLines = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Indent, [string]$Location)

    $node = & $script:DeclarationTextNode -Value $Value -Location $Location

    if ($node -eq 'Map') {
        foreach ($key in $Value.Keys) {
            $child = $Value[$key]
            $where = "$Location.$key".TrimStart('.')
            $keyText = & $script:DeclarationTextString -Text $key
            $childNode = & $script:DeclarationTextNode -Value $child -Location $where

            if ($childNode -eq 'Scalar') {
                $Indent + $keyText + ': ' + (& $script:DeclarationTextScalar -Value $child -Location $where)
            } elseif ($child.Count -eq 0) {
                $empty = '{}'

                if ($childNode -eq 'List') {
                    $empty = '[]'
                }

                $Indent + $keyText + ': ' + $empty
            } else {
                $Indent + $keyText + ':'
                $childIndent = $Indent

                if ($childNode -eq 'Map') {
                    $childIndent = $Indent + $script:DeclarationTextIndent
                }

                & $script:DeclarationTextLines -Value $child -Indent $childIndent -Location $where
            }
        }
    } else {
        for ($index = 0; $index -lt $Value.Count; $index++) {
            $item = $Value[$index]
            $where = "$Location[$index]"
            $itemNode = & $script:DeclarationTextNode -Value $item -Location $where

            if ($itemNode -eq 'Scalar') {
                $Indent + '- ' + (& $script:DeclarationTextScalar -Value $item -Location $where)
            } elseif ($item.Count -eq 0) {
                $empty = '{}'

                if ($itemNode -eq 'List') {
                    $empty = '[]'
                }

                $Indent + '- ' + $empty
            } else {
                # The item's first line goes on the dash; the rest line up under it.
                $inner = $Indent + $script:DeclarationTextIndent
                $itemLines = @(& $script:DeclarationTextLines -Value $item -Indent $inner -Location $where)
                $Indent + '- ' + $itemLines[0].Substring($inner.Length)
                $itemLines | Select-Object -Skip 1
            }
        }
    }
}


function Set-DeclarationText {
    <#
        .SYNOPSIS
            Writes a declaration's content as declaration text.

        .DESCRIPTION
            Returns one GpoHammer.DeclarationText whose Text is the content as block-style YAML
            (project decision 68): keys in the content's order, two-space indent, LF line ends and
            a final LF. A string is quoted only where YAML would read it as something else ('0',
            '{GUID}', '%windir%\x', 'a: b', '', 'true'), single-quoted; a string holding a carriage
            return or other control character is double-quoted with escapes on one line, so the CR
            in an AppLocker rule survives. An empty list is [] and an empty map {}.

            A string, integer or boolean may carry a comment, for a GPO blueprint's notes (project
            decision 119 item 15): given as a GpoHammer.CommentedValue with Value and Comment, it is
            written 'domainRid: 512  # Domain Admins'. The reader ignores comments.

            Refused with a GpoHammerException, Category Codec: content that is not a map; a null or
            a value of any type but string, integer and boolean; a map with a key that is not a
            string; a map of more than one key that is not ordered, whose text would not be
            stable; and a comment that is empty, holds a line break or other control character, or
            is on a map, a list or a commented value.

            Whether the text reads back as the content is checked by Set-Declaration and
            Set-BindingsFile, through the real reader.

        .PARAMETER Content
            The content, an ordered map, as ConvertTo-GpoDefinition, ConvertTo-WmiFilterDefinition
            and ConvertTo-LinkOrder build it.

        .EXAMPLE
            $text = (Set-DeclarationText -Content $definition.Content).Text

            Returns the text import writes to policy/gpos/<definition name>.yaml.

        .LINK
            docs/adr/0002-runtime-and-stack.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DeclarationText')]
    param (
        # The content to write.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content
    )

    process {
        $lines = @(& $script:DeclarationTextLines -Value $Content -Indent '' -Location '')

        if ($lines.Count -eq 0) {
            $lines = @('{}')
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.DeclarationText'
            Text       = ($lines -join "`n") + "`n"
        }
    }
}
