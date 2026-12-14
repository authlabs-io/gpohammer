# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Security descriptor codec - ADR-0010 rule 7, project decision 120.
#
# SDDL text (MS-DTYP 2.5.1) to a typed security descriptor and back: an owner, a group, a DACL and a
# SACL, each list its flags and entries. The grammar is MS-DTYP 2.5.1.1's, narrowed to what Windows
# writes for a GPO's two access lists and a service's (decision 120 item 2): sections in the order
# O, G, D, S, each at most once; list flags P, AR, AI; entry types A, D, OA, OD in a DACL and AU, OU
# in a SACL; entry flags and rights from security-descriptor.json, each at most once, or rights as
# 0x and 1 to 8 hex digits; object types on object entries only. Anything else is refused by name.
#
# Aliases are resolved here, never by Windows' parser, which resolves the domain aliases against the
# reading machine's domain (ADR-0010 rule 7): fixed ones always, domain ones against the SID given,
# the forest root's and the machine's never (Sid $null).
#
# Pure: text in, typed objects out. Raw and Form keep each entry as written; Set-SecurityDescriptor
# writes one canonical spelling (decision 120 item 4) and parses it back, so encode is as strict as
# decode, and two descriptors mean the same when their canonical texts are equal.

$script:SecurityDescriptorAdr = 'docs/adr/0010-gpo-permissions.md'
$script:SecurityDescriptorDataPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data'
$script:SecurityDescriptorData = Get-Content -Raw -LiteralPath (
    Join-Path -Path $script:SecurityDescriptorDataPath -ChildPath 'security-descriptor.json') | ConvertFrom-Json
$script:SecurityDescriptorSidPattern = '^S-1-\d+(-\d+)+$'
$script:SecurityDescriptorGuidPattern = '^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$'
$script:SecurityDescriptorSection = @('O', 'G', 'D', 'S')
# The canonical orders (decision 120 item 4).
$script:SecurityDescriptorListFlag = @('P', 'AR', 'AI')
$script:SecurityDescriptorEntryFlag = @('OI', 'CI', 'NP', 'IO', 'ID', 'SA', 'FA')
# The entry types each list takes, and the documented ones refused by name.
$script:SecurityDescriptorEntryType = @{
    D = @('A', 'D', 'OA', 'OD')
    S = @('AU', 'OU')
}
$script:SecurityDescriptorObjectType = @('OA', 'OD', 'OU')
$script:SecurityDescriptorRefusedType = @('ML', 'SP', 'XA', 'XD', 'XU', 'ZA', 'RA', 'AL', 'OL')

# A trustee as written to its SID: $null for a domain alias without a domain SID, and for the forest
# root's and the machine's aliases. DomainRid is the RID of a domain alias.
$script:SecurityDescriptorTrustee = {
    [CmdletBinding()]
    param ([string]$Text, [string]$DomainSid)

    $data = $script:SecurityDescriptorData
    $sid = $null
    $rid = $null

    if ($Text -cmatch $script:SecurityDescriptorSidPattern) {
        $sid = $Text
    } elseif ($data.aliases.PSObject.Properties.Name -ccontains $Text) {
        $sid = [string]$data.aliases.$Text
    } elseif ($data.domainAliases.PSObject.Properties.Name -ccontains $Text) {
        $rid = [string]$data.domainAliases.$Text

        if (-not [string]::IsNullOrEmpty($DomainSid)) {
            $sid = ($DomainSid + '-' + $rid).ToUpperInvariant()
        }
    } elseif (@($data.rootAliases) + @($data.machineAliases) -cnotcontains $Text) {
        $message = "Access list alias '$Text' is not one documented in MS-DTYP 2.5.1.1, nor a SID"
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
            'perm.sddl-trustee', $null)
    }

    [pscustomobject]@{ Trustee = $Text; Sid = $sid; DomainRid = $rid }
}

# Two-letter codes to their parts, each known and at most once.
$script:SecurityDescriptorCode = {
    [CmdletBinding()]
    param ([string]$Text, [string[]]$Known, [string]$What, [string]$Entry)

    if ($Text.Length % 2 -ne 0) {
        $message = "Access list entry '$Entry' has $What '$Text', which is not two-letter codes"
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
            'perm.sddl-letters', $null)
    }

    $seen = [System.Collections.Generic.List[string]]::new()

    for ($at = 0; $at -lt $Text.Length; $at += 2) {
        $code = $Text.Substring($at, 2)

        if ($Known -cnotcontains $code) {
            $message = "Access list entry '$Entry' has $What '$code', which is not one documented in MS-DTYP" +
            ' 2.5.1.1'
            throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                'perm.sddl-letters', $null)
        }

        if ($seen.Contains($code)) {
            $message = "Access list entry '$Entry' has $What '$code' twice"
            throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                'perm.sddl-letters', $null)
        }

        $seen.Add($code)
    }

    , $seen.ToArray()
}

# One entry's text, without its parentheses, in a DACL (D) or SACL (S).
$script:SecurityDescriptorEntry = {
    [CmdletBinding()]
    param ([string]$Text, [string]$List, [string]$DomainSid)

    $data = $script:SecurityDescriptorData
    $fields = $Text.Split(';')

    if ($fields.Count -ne 6) {
        $message = "Access list entry '$Text' does not have six fields"
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
            'perm.sddl-fields', $null)
    }

    $type = $fields[0]
    $other = if ($List -ceq 'D') { 'S' } else { 'D' }

    if ($script:SecurityDescriptorEntryType[$List] -cnotcontains $type) {
        $message = if ($script:SecurityDescriptorEntryType[$other] -ccontains $type) {
            $where = if ($other -ceq 'D') { 'a DACL (D:)' } else { 'a SACL (S:)' }
            "Access list entry '$Text' is of type '$type', which belongs in $where"
        } elseif ($script:SecurityDescriptorRefusedType -ccontains $type) {
            "Access list entry '$Text' is of type '$type', which is not supported: no GPO or service" +
            ' access list captured holds one'
        } else {
            "Access list entry '$Text' is of type '$type', which is not an SDDL entry type"
        }
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr, 'perm.entry-type', $null)
    }

    $flagNames = @($data.entryFlags.PSObject.Properties.Name)
    $flag = & $script:SecurityDescriptorCode -Text $fields[1] -Known $flagNames -What 'flag' -Entry $Text
    $flagValue = 0

    foreach ($code in $flag) {
        $flagValue = $flagValue -bor [int]$data.entryFlags.$code
    }

    $rights = $fields[2]
    [uint32]$mask = 0

    if ($rights -cmatch '^0x[0-9A-Fa-f]{1,8}$') {
        $mask = [Convert]::ToUInt32($rights.Substring(2), 16)
    } elseif ($rights -match '^[0-9]') {
        $message = "Access list entry '$Text' has rights '$rights'; only letter codes and 0x with 1 to 8 hex" +
        ' digits are supported'
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
            'perm.sddl-rights', $null)
    } elseif ($rights.Length -eq 0) {
        $message = "Access list entry '$Text' has no rights"
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
            'perm.sddl-rights', $null)
    } else {
        $rightNames = @($data.rights.PSObject.Properties.Name)

        $codeArgs = @{ Text = $rights; Known = $rightNames; What = 'right'; Entry = $Text }

        foreach ($code in (& $script:SecurityDescriptorCode @codeArgs)) {
            $mask = $mask -bor [Convert]::ToUInt32(([string]$data.rights.$code).Substring(2), 16)
        }
    }

    $objectTypes = foreach ($index in 3, 4) {
        $guid = $fields[$index]

        if ($guid.Length -eq 0) {
            , $null
        } elseif ($script:SecurityDescriptorObjectType -cnotcontains $type) {
            $message = "Access list entry '$Text' has an object type, which only OA, OD and OU entries carry"
            throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                'perm.sddl-object-type', $null)
        } elseif ($guid -notmatch $script:SecurityDescriptorGuidPattern) {
            $message = "Access list entry '$Text' has object type '$guid', which is not a GUID"
            throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                'perm.sddl-object-type', $null)
        } else {
            [guid]$guid
        }
    }

    if ($fields[5].Length -eq 0) {
        $message = "Access list entry '$Text' has no trustee"
        throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
            'perm.sddl-trustee', $null)
    }

    $trustee = & $script:SecurityDescriptorTrustee -Text $fields[5] -DomainSid $DomainSid

    [pscustomobject]@{
        PSTypeName          = 'GpoHammer.AccessListEntry'
        Raw                 = '(' + $Text + ')'
        Form                = $fields[0..4] -join ';'
        Type                = $type
        Flag                = $flag
        FlagValue           = [byte]$flagValue
        Mask                = $mask
        ObjectType          = $objectTypes[0]
        InheritedObjectType = $objectTypes[1]
        Trustee             = $trustee.Trustee
        Sid                 = $trustee.Sid
        DomainRid           = $trustee.DomainRid
    }
}

# The parser, shared by Get-SecurityDescriptor and Set-SecurityDescriptor.
$script:SecurityDescriptorParse = {
    [CmdletBinding()]
    param ([string]$Text, [string]$DomainSid)

    $found = @{ O = $null; G = $null; D = $null; S = $null }
    $last = -1
    $at = 0

    while ($at -lt $Text.Length) {
        $section = [regex]::Match($Text.Substring($at), '^([OGDS]):')

        if (-not $section.Success) {
            $message = "Security descriptor '$Text' has '$($Text.Substring($at))' where a section (O:, G:, D:" +
            ' or S:) or an entry must start'
            throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                'perm.sddl-section', $null)
        }

        $name = $section.Groups[1].Value
        $index = [array]::IndexOf($script:SecurityDescriptorSection, $name)

        if ($index -le $last) {
            $message = "Security descriptor '$Text' has section ${name}: repeated or out of order; the order is" +
            ' O:, G:, D:, S:'
            throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                'perm.sddl-section', $null)
        }

        $last = $index
        $at += 2
        $rest = $Text.Substring($at)

        if ($name -cin 'O', 'G') {
            $who = [regex]::Match($rest, '^(S-1-[0-9]+(?:-[0-9]+)*|[A-Z]{2})')

            if (-not $who.Success) {
                $message = "Security descriptor '$Text' has no trustee after ${name}:"
                throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                    'perm.sddl-trustee', $null)
            }

            $trustee = & $script:SecurityDescriptorTrustee -Text $who.Value -DomainSid $DomainSid
            $found[$name] = [pscustomobject]@{
                PSTypeName = 'GpoHammer.AccessListTrustee'
                Trustee    = $trustee.Trustee
                Sid        = $trustee.Sid
                DomainRid  = $trustee.DomainRid
            }
            $at += $who.Length
            continue
        }

        $flags = [regex]::Match($rest, '^(?:P|AR|AI)*')
        $flag = [System.Collections.Generic.List[string]]::new()

        foreach ($one in [regex]::Matches($flags.Value, 'P|AR|AI')) {
            if ($flag.Contains($one.Value)) {
                $message = "Security descriptor '$Text' has list flag '$($one.Value)' twice in ${name}:"
                throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                    'perm.sddl-flags', $null)
            }

            $flag.Add($one.Value)
        }

        $at += $flags.Length
        $entries = [System.Collections.Generic.List[object]]::new()

        while ($at -lt $Text.Length -and $Text[$at] -eq '(') {
            $entry = [regex]::Match($Text.Substring($at), '^\(([^()]*)\)')

            if (-not $entry.Success) {
                $message = "Security descriptor '$Text' has an entry at '$($Text.Substring($at))' that is not" +
                ' closed, or holds a parenthesis (a conditional or resource attribute entry, not supported)'
                throw [GpoHammerException]::new($message, 'Codec', $script:SecurityDescriptorAdr,
                    'perm.entry-unclosed', $null)
            }

            $entryArgs = @{ Text = $entry.Groups[1].Value; List = $name; DomainSid = $DomainSid }
            $entries.Add((& $script:SecurityDescriptorEntry @entryArgs))
            $at += $entry.Length
        }

        $found[$name] = [pscustomobject]@{
            PSTypeName = 'GpoHammer.AccessList'
            Flag       = $flag.ToArray()
            Entry      = $entries.ToArray()
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.SecurityDescriptor'
        Raw        = $Text
        Owner      = $found.O
        Group      = $found.G
        Dacl       = $found.D
        Sacl       = $found.S
    }
}

# One entry in the canonical spelling (decision 120 item 4).
$script:SecurityDescriptorEntryText = {
    [CmdletBinding()]
    param ([object]$Entry)

    $flag = -join @($script:SecurityDescriptorEntryFlag | Where-Object -FilterScript { $Entry.Flag -ccontains $_ })
    $guids = foreach ($guid in $Entry.ObjectType, $Entry.InheritedObjectType) {
        if ($null -eq $guid) { '' } else { ([guid]$guid).ToString('D') }
    }
    $who = if ($null -ne $Entry.Sid) { $Entry.Sid } else { $Entry.Trustee }

    '({0};{1};0x{2:x};{3};{4};{5})' -f $Entry.Type, $flag, [uint32]$Entry.Mask, $guids[0], $guids[1], $who
}


function Get-SecurityDescriptor {
    <#
        .SYNOPSIS
            Decodes SDDL text into a security descriptor.

        .DESCRIPTION
            Returns one GpoHammer.SecurityDescriptor: Raw (the text), Owner and Group (each a
            GpoHammer.AccessListTrustee, or null when absent), and Dacl and Sacl (each a
            GpoHammer.AccessList, or null when absent). An access list holds Flag (its flags as
            written: P, AR, AI) and Entry, its GpoHammer.AccessListEntry items in order. An entry
            holds Raw (the entry as written, parentheses included), Form (its first five fields as
            written, without the trustee), Type, Flag (as written), FlagValue (the AceFlags bits),
            Mask, ObjectType and InheritedObjectType (a GUID, or null), Trustee (as written), Sid and
            DomainRid.

            Sid is the trustee's SID, upper case: a SID as written, a fixed alias's SID, or a domain
            alias's against -DomainSid. It is null for a domain alias without -DomainSid, and for
            SA, EA, RO, LA and LG, which depend on the forest root or the machine (decision 101).
            DomainRid is a domain alias's RID, otherwise null. Empty text is a descriptor with
            nothing in it.

            Refused with a GpoHammerException, Category Codec, naming the text: a section out of
            order or repeated, text where a section or entry must start, an owner or group without
            a trustee, a list flag twice, an entry not closed or holding a parenthesis, an entry
            without six fields, an entry type that is unknown, in the wrong list or not supported
            (ML, SP, conditional, resource attribute, alarm), an entry flag or right that is unknown
            or given twice, rights empty, decimal or octal, an object type on an entry that is not an
            object entry or that is not a GUID, a missing trustee, and an alias not documented.

        .PARAMETER Text
            The SDDL text.

        .PARAMETER DomainSid
            The domain's SID, for the domain aliases (DA, DU, DG, DC, DD, CA, PA, CN, RS).

        .EXAMPLE
            $descriptor = Get-SecurityDescriptor -Text $gpc.AccessList -DomainSid $domainSid

            Returns the Group Policy container's DACL, each entry with its trustee's SID.

        .LINK
            docs/adr/0010-gpo-permissions.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.SecurityDescriptor')]
    param (
        # The SDDL text.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Text,

        # The domain's SID.
        [Parameter()]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string]$DomainSid
    )

    process {
        & $script:SecurityDescriptorParse -Text $Text -DomainSid $DomainSid
    }
}


function Set-SecurityDescriptor {
    <#
        .SYNOPSIS
            Encodes a security descriptor as SDDL text in the canonical spelling.

        .DESCRIPTION
            Writes the descriptor's sections in the order O, G, D, S, each only when present, in
            one spelling (decision 120 item 4): list flags in the order P, AR, AI; entry flags in
            the order OI, CI, NP, IO, ID, SA, FA; rights as 0x and lower-case hex; GUIDs in lower
            case; each trustee as its SID when it has one, otherwise as written. Entry order and
            duplicates are kept. The text is then parsed, so encode is exactly as strict as decode.

            Two descriptors read with the same -DomainSid mean the same when their encodings are
            equal: 'D:P(A;OICI;FA;;;BA)' and 'D:P(A;CIOI;0x1F01FF;;;S-1-5-32-544)' both encode as
            'D:P(A;OICI;0x1f01ff;;;S-1-5-32-544)'.

        .PARAMETER SecurityDescriptor
            A GpoHammer.SecurityDescriptor from Get-SecurityDescriptor.

        .EXAMPLE
            $one = Set-SecurityDescriptor -SecurityDescriptor $a
            $same = $one -ceq (Set-SecurityDescriptor -SecurityDescriptor $b)

            True when the two descriptors differ in spelling only.

        .LINK
            docs/adr/0010-gpo-permissions.md
    #>

    # No SupportsShouldProcess: a codec changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType([string])]
    param (
        # The descriptor to encode.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.SecurityDescriptor')]
        [pscustomobject]$SecurityDescriptor
    )

    process {
        $text = [System.Text.StringBuilder]::new()

        foreach ($name in 'Owner', 'Group') {
            $who = $SecurityDescriptor.$name

            if ($null -ne $who) {
                $trustee = if ($null -ne $who.Sid) { $who.Sid } else { $who.Trustee }
                $null = $text.Append($name.Substring(0, 1) + ':' + $trustee)
            }
        }

        foreach ($pair in @(@('D', $SecurityDescriptor.Dacl), @('S', $SecurityDescriptor.Sacl))) {
            $list = $pair[1]

            if ($null -ne $list) {
                $flag = -join @($script:SecurityDescriptorListFlag | Where-Object -FilterScript {
                        $list.Flag -ccontains $_
                    })
                $null = $text.Append($pair[0] + ':' + $flag)

                foreach ($entry in $list.Entry) {
                    $null = $text.Append((& $script:SecurityDescriptorEntryText -Entry $entry))
                }
            }
        }

        $encoded = $text.ToString()
        $null = & $script:SecurityDescriptorParse -Text $encoded
        $encoded
    }
}
