# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Link order file names for import - project decision 69.
#
# A scope's OU path, top down, each OU name through ADR-0004 rule 10's rule, levels joined by '.';
# the domain head is 'domain'. A site is 'site.' and its name, normalised as an OU level (project
# decision 303 item 2). No level can hold a '.', so two scopes give one file name only when sibling
# OU names normalise alike, a top-level OU normalises to 'domain', or a top-level OU 'Site' has a
# child named as a site is; that clash is refused by the caller, which sees every scope.
#
# The distinguished name is split as RFC 4514 writes it: RDNs at each unescaped ',', a value's
# '\<character>' and '\<two hex digits>' escapes undone. A hex escape becomes one character per
# byte, not a UTF-8 decode: a byte above 7F is never in a-z0-9, so an escaped accented letter is one
# run of '-' either way (a mutation proved the decode had no effect). Only the captured shapes are
# accepted, one attribute each: OU RDNs then DC RDNs, or CN=<site>,CN=Sites,CN=Configuration then DC
# RDNs.

$script:LinkOrderFileNameAdr = 'docs/adr/0003-declaration-model.md'
$script:LinkOrderFileNameDomain = 'domain'
$script:LinkOrderFileNameSite = 'site'
$script:LinkOrderFileNameRdn = '(?<type>[^=,+\\]+)=(?<value>(?:\\.|[^,+\\])*)(?<end>,|\+|$)'
$script:LinkOrderFileNameEscape = '\\(?:(?<hex>[0-9A-Fa-f]{2})|(?<character>.))'

# A distinguished name's RDNs, in order, as { Type; Value } with the value unescaped.
$script:LinkOrderFileNameSplit = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    $position = 0

    while ($position -lt $DistinguishedName.Length) {
        $found = [regex]::new($script:LinkOrderFileNameRdn).Match($DistinguishedName, $position)

        if (-not $found.Success -or $found.Index -ne $position) {
            $message = "'$DistinguishedName' is not a distinguished name of type=value parts"
            throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderFileNameAdr)
        }

        if ($found.Groups['end'].Value -eq '+') {
            $message = "'$DistinguishedName' has a multi-valued RDN; no capture shows one, so it is refused"
            throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderFileNameAdr)
        }

        $unescape = [System.Text.RegularExpressions.MatchEvaluator] {
            param ($Escape)

            if ($Escape.Groups['hex'].Success) {
                [string][char][System.Convert]::ToByte($Escape.Groups['hex'].Value, 16)
            } else {
                $Escape.Groups['character'].Value
            }
        }

        [pscustomobject]@{
            Type  = $found.Groups['type'].Value.Trim()
            Value = [regex]::Replace($found.Groups['value'].Value, $script:LinkOrderFileNameEscape, $unescape)
        }

        $position = $found.Index + $found.Length
    }
}


function New-LinkOrderFileName {
    <#
        .SYNOPSIS
            Makes the file name import gives a scope's link order.

        .DESCRIPTION
            Returns the scope's OU path from the domain down, each OU name lower-cased with each
            run of characters outside a-z and 0-9 turned into '-' and '-' trimmed from its ends,
            the levels joined by '.' (project decision 69). The domain head is 'domain'.
            'OU=Test 2,OU=Test,DC=contoso,DC=com' is 'test.test-2'. A site is 'site.'
            and its name normalised alike (decision 303): 'CN=Default-First-Site-Name,CN=Sites,
            CN=Configuration,DC=contoso,DC=com' is 'site.default-first-site-name'.
            Escapes in the distinguished name are undone first, so 'OU=Sales\, East' is
            'sales-east'.

            Refused with a GpoHammerException, Category Precondition, naming the scope: a
            distinguished name that is not OU parts then DC parts, nor a site then DC parts (one
            attribute each), and an OU or site name with no letter or digit in a-z or 0-9. Two
            scopes giving one file name is the caller's to refuse.

        .PARAMETER DistinguishedName
            The scope's distinguished name, as Get-Scope reads it.

        .EXAMPLE
            $fileName = New-LinkOrderFileName -DistinguishedName $scope.DistinguishedName

            Returns the file name, without .yaml, for the scope's link order.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The scope's distinguished name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName
    )

    process {
        $rdns = @(& $script:LinkOrderFileNameSplit -DistinguishedName $DistinguishedName)
        $levels = [System.Collections.Generic.List[string]]::new()
        $inDomain = $false
        $isSite = $rdns.Count -ge 3 -and $rdns[0].Type -eq 'CN' -and $rdns[1].Type -eq 'CN' -and
        $rdns[1].Value -eq 'Sites' -and $rdns[2].Type -eq 'CN' -and $rdns[2].Value -eq 'Configuration'
        $start = 0

        # A site: 'site.' and its name, as an OU level (project decision 303 item 2).
        if ($isSite) {
            $level = & $script:DefinitionNameNormal -Text $rdns[0].Value

            if ($level.Length -eq 0) {
                $message = "Scope '$DistinguishedName': site name '$($rdns[0].Value)' has no letter or digit in"
                $message += ' a-z or 0-9, so import cannot make a link order file name from it'
                throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderFileNameAdr)
            }

            $levels.Add($script:LinkOrderFileNameSite)
            $levels.Add($level)
            $start = 3
        }

        foreach ($rdn in @($rdns | Select-Object -Skip $start)) {
            if ($rdn.Type -eq 'DC') {
                $inDomain = $true
            } elseif ($rdn.Type -eq 'OU' -and -not $inDomain -and -not $isSite) {
                $level = & $script:DefinitionNameNormal -Text $rdn.Value

                if ($level.Length -eq 0) {
                    $message = "Scope '$DistinguishedName': OU name '$($rdn.Value)' has no letter or digit in a-z"
                    $message += ' or 0-9, so import cannot make a link order file name from it'
                    throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderFileNameAdr)
                }

                $levels.Insert(0, $level)
            } else {
                $message = "Scope '$DistinguishedName' is not OU parts then DC parts; '$($rdn.Type)=' is not"
                $message += ' captured in a scope'
                throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderFileNameAdr)
            }
        }

        if (-not $inDomain) {
            $message = "Scope '$DistinguishedName' has no DC parts, so it is not in a domain"
            throw [GpoHammerException]::new($message, 'Precondition', $script:LinkOrderFileNameAdr)
        }

        if ($levels.Count -eq 0) {
            $script:LinkOrderFileNameDomain
        } else {
            $levels -join '.'
        }
    }
}
