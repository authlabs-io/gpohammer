# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Link order codec - ADR-0003 rule 12, PRD-0006 decision 10.
#
# A scope's link order as AD stores it, verified in docs/reference/gpo-data-sources.md (Links):
#   - gPLink, a run of [<GPO path>;<options>] entries (MS-GPOL 2.2.2), for example
#       [LDAP://cn={<GPO ID>},cn=policies,cn=system,DC=contoso,DC=com;0]
#     The options are bit 0 (1) disabled and bit 1 (2) enforced, which GPMC calls No Override.
#     The LAST entry is link order 1: MS-GPOL does not say which way round, the domain's capture does.
#     A gPLink of a single space holds no links: GPMC leaves it when it removes the last link.
#   - gPOptions, 1 when the scope blocks inheritance and 0 or absent when it does not: GPMC writes
#     0 when it clears Block Inheritance (the link probe, docs/reference/live-probes.md).
# A built link order writes neither leftover (project decision 115 items 3 and 4): no links is
# gPLink absent and not blocked is gPOptions absent, as a new OU holds them.
#
# Pure: text in, typed objects out. Raw-preserving: each link keeps its exact entry text, because
# the domain spells the path both cn= and CN= and the GUID in both cases; every other field is
# derived from it. One validator per format, its parser. The build forms put the text together and
# parse it, so encode is exactly as strict as decode. A built link is written the way 19 of the
# domain's 23 links are: lower-case cn=policies,cn=system and an upper-case GUID. Only captured or
# specified shapes are accepted: a GPO in a domain's CN=Policies,CN=System, options 0 to 3, gPOptions
# absent, 0 or 1, and no GPO linked twice to one scope.

$script:LinkOrderAdr = 'docs/adr/0003-declaration-model.md'
$script:LinkOrderNoLinks = ' '
$script:LinkOrderEntryPattern = '\[(?<path>[^\[\];]*);(?<option>[^\[\];]*)\]'
$script:LinkOrderTextPattern = '^(?:\[[^\[\];]*;[^\[\];]*\])+$'
$script:LinkOrderPathPattern = '^LDAP://(?i:cn)=(?<id>[^,]*),(?i:cn=policies,cn=system),(?<domain>.*)$'
$script:LinkOrderLabel = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
$script:LinkOrderDomainPattern = ('^(?i:dc)={0}(?:,(?i:dc)={0})*$' -f $script:LinkOrderLabel)
$script:LinkOrderOptionPattern = '^(?:0|[1-9][0-9]*)$'

# One gPLink entry's parser, shared by both parameter sets of Get-Link and by the gPLink parser.
$script:LinkOrderLinkParse = {
    [CmdletBinding()]
    param ([string]$Text)

    $found = [regex]::Match($Text, ('^' + $script:LinkOrderEntryPattern + '$'))

    if (-not $found.Success) {
        $message = "gPLink entry '$Text' is not [<GPO path>;<options>]"
        throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
    }

    $path = [regex]::Match($found.Groups['path'].Value, $script:LinkOrderPathPattern)

    if (-not $path.Success) {
        $message = "gPLink entry '$Text' has a GPO path that is not "
        $message += 'LDAP://cn={<ID>},cn=policies,cn=system,<domain>'
        throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
    }

    $idText = $path.Groups['id'].Value
    $id = [guid]::Empty

    if (-not [guid]::TryParseExact($idText, 'B', [ref]$id)) {
        $message = "gPLink entry '$Text' has a GPO ID '$idText' that is not a braced GUID"
        throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
    }

    $domain = $path.Groups['domain'].Value

    if ($domain -notmatch $script:LinkOrderDomainPattern) {
        $message = "gPLink entry '$Text' names a domain '$domain' that is not a DC= distinguished name"
        throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
    }

    $optionText = $found.Groups['option'].Value

    if ($optionText -notmatch $script:LinkOrderOptionPattern -or $optionText.Length -gt 1 -or
        [int]$optionText -gt 3) {
        $message = "gPLink entry '$Text' has options '$optionText'; MS-GPOL defines 0 to 3"
        throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
    }

    $option = [int]$optionText

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.Link'
        Raw        = $Text
        GpoId      = $id
        Domain     = $domain
        Option     = $option
        Enabled    = ($option -band 1) -eq 0
        NoOverride = ($option -band 2) -ne 0
    }
}

# The gPLink and gPOptions parser, shared by both parameter sets of Get-LinkOrder and Set-LinkOrder.
$script:LinkOrderParse = {
    [CmdletBinding()]
    param ([string]$Text, [Nullable[int]]$Option)

    $entries = @()

    if ($Text -cne '' -and $Text -cne $script:LinkOrderNoLinks) {
        if ($Text -notmatch $script:LinkOrderTextPattern) {
            $message = "gPLink '$Text' is not a run of [<GPO path>;<options>] entries"
            throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
        }

        $entries = @([regex]::Matches($Text, $script:LinkOrderEntryPattern) | ForEach-Object -Process { $_.Value })
    }

    # gPLink holds link order 1 last, so the entries are read backwards.
    [array]::Reverse($entries)
    $links = @($entries | ForEach-Object -Process { & $script:LinkOrderLinkParse -Text $_ })
    $seen = [System.Collections.Generic.HashSet[guid]]::new()

    foreach ($link in $links) {
        if (-not $seen.Add($link.GpoId)) {
            $message = "gPLink has GPO {$($link.GpoId)} linked twice; no capture shows it, so it is refused"
            throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
        }
    }

    if ($null -ne $Option -and $Option -ne 0 -and $Option -ne 1) {
        $message = "gPOptions $Option is not 0 or 1, the only values MS-GPOL defines"
        throw [GpoHammerException]::new($message, 'Codec', $script:LinkOrderAdr)
    }

    [pscustomobject]@{
        PSTypeName       = 'GpoHammer.LinkOrder'
        Raw              = $Text
        Option           = $Option
        BlockInheritance = $Option -eq 1
        Link             = $links
    }
}

# Writes links, link order 1 first, as gPLink text: link order 1 last, empty (absent) for none.
$script:LinkOrderJoin = {
    [CmdletBinding()]
    param ([object[]]$Link)

    if ($Link.Count -eq 0) {
        ''
    } else {
        $reversed = @($Link)
        [array]::Reverse($reversed)
        -join ($reversed | ForEach-Object -Process { $_.Raw })
    }
}


function Get-Link {
    <#
        .SYNOPSIS
            Decodes one gPLink entry, or builds one from a GPO ID, its domain and the link's options.

        .DESCRIPTION
            Returns one GpoHammer.Link: the entry's exact text, the GPO ID, the domain's
            distinguished name as written, the options, and Enabled and NoOverride read from them.
            The Build set writes '[LDAP://cn={<ID>},cn=policies,cn=system,<domain>;<options>]', the
            form most of the domain's links have, then parses it, so both sets enforce the same rules.

            Refused with a GpoHammerException, Category Codec: text that is not one
            [<GPO path>;<options>] entry, a path that is not LDAP:// to cn={<ID>},cn=policies,
            cn=system in a domain, an ID that is not a braced GUID, a domain that is not a DC=
            distinguished name, and options that are not a plain decimal 0 to 3.

        .PARAMETER Text
            One gPLink entry, brackets included.

        .PARAMETER GpoId
            The linked GPO's ID, its binding GUID.

        .PARAMETER Domain
            The distinguished name of the GPO's domain, for example DC=contoso,DC=com.

        .PARAMETER Enabled
            Whether the link is enabled. A disabled link sets options bit 0.

        .PARAMETER NoOverride
            Whether the link is enforced (No Override). It sets options bit 1.

        .EXAMPLE
            $link = Get-Link -GpoId $binding.Id -Domain $domainDn -Enabled $true -NoOverride $false

            Builds the entry for a declared link.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    [OutputType('GpoHammer.Link')]
    param (
        # One gPLink entry.
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [AllowEmptyString()]
        [string]$Text,

        # The linked GPO's ID.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [guid]$GpoId,

        # The GPO's domain, as a distinguished name.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyString()]
        [string]$Domain,

        # Whether the link is enabled.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [bool]$Enabled,

        # Whether the link is enforced.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [bool]$NoOverride
    )

    process {
        $source = $Text

        if ($PSCmdlet.ParameterSetName -eq 'Build') {
            $option = ([int](-not $Enabled)) + 2 * [int]$NoOverride
            $id = $GpoId.ToString().ToUpperInvariant()
            $source = '[LDAP://cn={' + $id + '},cn=policies,cn=system,' + $Domain + ';' + $option + ']'
        }

        & $script:LinkOrderLinkParse -Text $source
    }
}


function Get-LinkOrder {
    <#
        .SYNOPSIS
            Decodes a scope's gPLink and gPOptions, or builds them from links in link order.

        .DESCRIPTION
            Returns one GpoHammer.LinkOrder: the exact gPLink text, gPOptions as stored, whether the
            scope blocks inheritance, and its links as GpoHammer.Link objects, link order 1 first.
            gPLink holds them the other way round: its last entry is link order 1.

            An absent gPLink is passed as empty or null, and a gPLink of a single space, as the domain
            holds after its last link is removed, both mean no links. An absent gPOptions is passed as
            null and means inheritance is not blocked.

            The Build set writes the links' entry text, link order 1 last, or an empty gPLink (to
            clear) when there are none, and gPOptions 1, or null (to clear) when not blocked
            (project decision 115 items 3 and 4). It then parses them, so both sets enforce the
            same rules. Compare BlockInheritance, not Option: the directory may hold 0 where a
            built link order holds null.

            Refused with a GpoHammerException, Category Codec: gPLink text that is not a run of
            [<GPO path>;<options>] entries, any entry Get-Link refuses, the same GPO linked twice
            (MS-GPOL allows it, the domain has none), and gPOptions other than 0 or 1.

        .PARAMETER Text
            The scope's gPLink value.

        .PARAMETER Option
            The scope's gPOptions value, or null when it is absent.

        .PARAMETER Link
            The links, as GpoHammer.Link objects from Get-Link, link order 1 first.

        .PARAMETER BlockInheritance
            Whether the scope blocks inheritance.

        .EXAMPLE
            $linkOrder = Get-LinkOrder -Text $scope.gPLink -Option $scope.gPOptions

            Returns the scope's links in link order.

        .EXAMPLE
            $linkOrder = Get-LinkOrder -Link $links -BlockInheritance $false

            Builds the values to write for a declared link order.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Text')]
    [OutputType('GpoHammer.LinkOrder')]
    param (
        # The scope's gPLink value.
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text,

        # The scope's gPOptions value.
        [Parameter(ParameterSetName = 'Text')]
        [Nullable[int]]$Option,

        # The links, link order 1 first.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.Link')]
        [pscustomobject[]]$Link,

        # Whether the scope blocks inheritance.
        [Parameter(Mandatory, ParameterSetName = 'Build')]
        [bool]$BlockInheritance
    )

    process {
        $source = $Text
        $sourceOption = $Option

        if ($PSCmdlet.ParameterSetName -eq 'Build') {
            $source = & $script:LinkOrderJoin -Link $Link
            $sourceOption = if ($BlockInheritance) { 1 } else { $null }
        }

        & $script:LinkOrderParse -Text $source -Option $sourceOption
    }
}


function Set-LinkOrder {
    <#
        .SYNOPSIS
            Encodes a link order as its gPLink and gPOptions values.

        .DESCRIPTION
            Returns one GpoHammer.LinkOrderText: Text, the gPLink value, and Option, the gPOptions
            value. Text is the links' entry text, link order 1 last, and Option is the link order's
            own. Both are parsed again through the same validator as Get-LinkOrder. For a decoded
            link order the result equals what was read, an empty Text and a null Option meaning
            absent; with no links, the decoded text, empty or a single space, is kept.

        .PARAMETER LinkOrder
            A GpoHammer.LinkOrder from Get-LinkOrder.

        .EXAMPLE
            $written = Set-LinkOrder -LinkOrder $linkOrder

            Returns the gPLink and gPOptions values to write.

        .LINK
            docs/adr/0003-declaration-model.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.LinkOrderText')]
    param (
        # The link order to encode.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.LinkOrder')]
        [pscustomobject]$LinkOrder
    )

    process {
        $text = $LinkOrder.Raw

        if ($LinkOrder.Link.Count -gt 0) {
            $text = & $script:LinkOrderJoin -Link $LinkOrder.Link
        }

        $checked = & $script:LinkOrderParse -Text $text -Option $LinkOrder.Option

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.LinkOrderText'
            Text       = $checked.Raw
            Option     = $checked.Option
        }
    }
}
