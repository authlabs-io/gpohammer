# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Firewall rule string codec - PRD-0017, decision 254 item 2, ADR-0008 rule 19.
#
# One firewall rule string, the REG_SZ data of a value under WindowsFirewall\FirewallRules
# (MS-GPFAS): its own version, then Field=Value pairs, each ended by '|', for example
# 'v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Web|'. Decoder and encoder share this file: they are
# one contract. The codec is structure-only. It keeps the version and every pair as written, in
# order, a field repeated as often as it is (LPort=80|LPort=443|), and interprets no value; the
# engine's src/engine/FirewallRule.ps1 maps pairs to GPMC's dialog words.
#
# Known fields are those a probe captured, listed in src/data/firewall.json (probe-fw-03 to -09,
# tests/fixtures/firewall/). Anything else is refused: loosening the grammar needs a capture.

$script:FirewallRuleStringAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:FirewallRuleStringData = Get-Content -Raw -LiteralPath (
    Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\firewall.json') | ConvertFrom-Json
$script:FirewallRuleStringKnown = @{
    FirewallRule           = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($script:FirewallRuleStringData.fields.name), [StringComparer]::Ordinal)
    ConnectionSecurityRule = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@(@($script:FirewallRuleStringData.ipsec.ruleFields) +
            @($script:FirewallRuleStringData.ipsec.refusedRuleFields.name)), [StringComparer]::Ordinal)
    MainModeRule           = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]@($script:FirewallRuleStringData.ipsec.mainModeRuleFields), [StringComparer]::Ordinal)
}
# The one field a string may hold empty: a connection security rule's Desc, as GPMC writes it. A main mode
# rule holds none empty: its probe wrote Desc only when given.
$script:FirewallRuleStringEmpty = @{ FirewallRule = @(); ConnectionSecurityRule = @('Desc'); MainModeRule = @() }
$script:FirewallRuleStringVersionPattern = '^v\d+\.\d+$'

# One validated pair. Where names the string for a refusal; Kind picks the fields known.
$script:FirewallRuleStringPair = {
    [CmdletBinding()]
    param ([string]$Name, [string]$Value, [string]$Where, [string]$Kind)

    if (-not $script:FirewallRuleStringKnown[$Kind].Contains($Name)) {
        $text = "$Where holds the field '$Name', which no probe captured"
        throw [GpoHammerException]::new($text, 'Codec', $script:FirewallRuleStringAdr, 'fw.field-unknown', $null)
    }

    if ($Value.Length -eq 0 -and $script:FirewallRuleStringEmpty[$Kind] -cnotcontains $Name) {
        $text = "$Where holds the field '$Name' with no value, which no probe captured"
        throw [GpoHammerException]::new($text, 'Codec', $script:FirewallRuleStringAdr, 'fw.field-empty', $null)
    }

    if ($Value.Contains('|') -or $Value.IndexOfAny([char[]]@([char]0, "`r", "`n")) -ge 0) {
        $text = "$Where would not read back: the field '$Name' holds a '|', a null or a line break"
        throw [GpoHammerException]::new($text, 'Codec', $script:FirewallRuleStringAdr,
            'fw.guard-field-text', $null)
    }

    [pscustomobject]@{ PSTypeName = 'GpoHammer.FirewallRuleStringField'; Name = $Name; Value = $Value }
}


function Get-FirewallRuleString {
    <#
        .SYNOPSIS
            Decodes a firewall rule string into its version and fields.

        .DESCRIPTION
            Returns one GpoHammer.FirewallRuleString: Version (as written, for example v2.33) and
            Field, a GpoHammer.FirewallRuleStringField (Name, Value) per pair, in string order,
            repeats kept. The value is everything after the first '=', so it may hold '=' itself.
            A connection security rule's string (PRD-0018) has the same grammar and its own fields,
            and may hold Desc empty, as GPMC writes it.

            Refused with a GpoHammerException, Category Codec: no leading version, a string not
            ended by '|', an empty pair, a pair without '=', a field no probe captured, and a field
            with no value.

        .PARAMETER Text
            The rule string, as a firewall rule's REG_SZ holds it, without its null terminator.

        .PARAMETER Kind
            FirewallRule (the default) or ConnectionSecurityRule: which fields are known.

        .EXAMPLE
            $rule = Get-FirewallRuleString -Text 'v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Web|'

            $rule.Field | Where-Object -Property Name -EQ -Value 'Name'

            Returns the Name pair, Web.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.FirewallRuleString')]
    param (
        # The rule string.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text,

        # Which rule the string is.
        [Parameter()]
        [ValidateSet('FirewallRule', 'ConnectionSecurityRule', 'MainModeRule')]
        [string]$Kind = 'FirewallRule'
    )

    process {
        $where = "Firewall rule string '$Text'"
        $parts = $Text.Split('|')

        if ($parts.Count -lt 2 -or $parts[0] -cnotmatch $script:FirewallRuleStringVersionPattern) {
            $message = "$where does not start with a version (v2.33|)"
            throw [GpoHammerException]::new($message, 'Codec', $script:FirewallRuleStringAdr,
                'fw.string-version', $null)
        }

        if ($parts[-1].Length -ne 0) {
            $message = "$where does not end with '|'"
            throw [GpoHammerException]::new($message, 'Codec', $script:FirewallRuleStringAdr,
                'fw.string-end', $null)
        }

        $fields = for ($index = 1; $index -lt $parts.Count - 1; $index++) {
            $pair = $parts[$index]
            $at = $pair.IndexOf('=')

            if ($at -lt 1) {
                $message = "$where holds '$pair', which is not a Field=Value pair"
                throw [GpoHammerException]::new($message, 'Codec', $script:FirewallRuleStringAdr,
                    'fw.string-pair', $null)
            }

            $value = $pair.Substring($at + 1)
            & $script:FirewallRuleStringPair -Name $pair.Substring(0, $at) -Value $value -Where $where -Kind $Kind
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.FirewallRuleString'
            Version    = $parts[0]
            Field      = @($fields)
        }
    }
}


function Set-FirewallRuleString {
    <#
        .SYNOPSIS
            Encodes a firewall rule string from its version and fields.

        .DESCRIPTION
            Writes the version, then each field as Field=Value, every one ended by '|', in the
            order given. The text is then decoded, so encode is exactly as strict as decode: a
            value holding '|', a null or a line break, or a field no probe captured, is refused
            (Category Codec).

        .PARAMETER FirewallRuleString
            A GpoHammer.FirewallRuleString, from Get-FirewallRuleString or built by the engine.

        .PARAMETER Kind
            FirewallRule (the default) or ConnectionSecurityRule: which fields are known.

        .EXAMPLE
            $text = Set-FirewallRuleString -FirewallRuleString (Get-FirewallRuleString -Text $held)

            Returns the held text unchanged.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The rule string to encode.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.FirewallRuleString')]
        [pscustomobject]$FirewallRuleString,

        # Which rule the string is.
        [Parameter()]
        [ValidateSet('FirewallRule', 'ConnectionSecurityRule', 'MainModeRule')]
        [string]$Kind = 'FirewallRule'
    )

    process {
        $version = [string]$FirewallRuleString.Version

        if ($version -cnotmatch $script:FirewallRuleStringVersionPattern) {
            $text = "Firewall rule string version '$version' is not of the form v2.33"
            throw [GpoHammerException]::new($text, 'Codec', $script:FirewallRuleStringAdr,
                'fw.guard-version-text', $null)
        }

        $text = [System.Text.StringBuilder]::new($version + '|')

        foreach ($field in @($FirewallRuleString.Field)) {
            $pairArgs = @{ Name = $field.Name; Value = $field.Value; Where = 'A rule'; Kind = $Kind }
            $checked = & $script:FirewallRuleStringPair @pairArgs
            $null = $text.Append($checked.Name + '=' + $checked.Value + '|')
        }

        $encoded = $text.ToString()
        $null = Get-FirewallRuleString -Text $encoded -Kind $Kind
        $encoded
    }
}
