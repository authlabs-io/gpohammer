# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Making a GPO definition a GPO blueprint - project decision 119, PRD-0008, ADR-0003 rule 13.
#
# Export's engine: given a GPO definition's content and the domain's names, it builds the blueprint's
# content, so that it names no domain. Pure: the definition is read, and each principal's class looked
# up, by the export step. The blueprint's file format is read by src/adapters/GpoBlueprint.ps1.

$script:BlueprintAdr = 'docs/adr/0003-declaration-model.md'
$script:BlueprintCommented = 'GpoHammer.CommentedValue'

# The domain groups that have the same RID in every domain (decision 119 item 17); the blueprint
# schema's domainRid enum, held equal by a spec.
$script:BlueprintFixedRid = @(498, 500, 501, 502) + (512..522) + @(525, 526, 527, 553, 571, 572)
$script:BlueprintFixedRidText = @($script:BlueprintFixedRid | ForEach-Object -Process { [string]$_ })

# The built-in local names a security template may hold bare, which each client resolves and a blueprint
# keeps as they are (decision 119 item 25): the BUILTIN groups measured on a DC and a Windows 11
# client (2026-10-23), then the local accounts with fixed RIDs 500, 501, 503 and 504. The blueprint
# schema's enum, held equal by a spec.
$script:BlueprintLocalName = @(
    'Administrators', 'Users', 'Guests', 'Power Users', 'Account Operators', 'Server Operators',
    'Print Operators', 'Backup Operators', 'Replicator', 'Pre-Windows 2000 Compatible Access',
    'Remote Desktop Users', 'Network Configuration Operators', 'Incoming Forest Trust Builders',
    'Performance Monitor Users', 'Performance Log Users', 'Windows Authorization Access Group',
    'Terminal Server License Servers', 'Distributed COM Users', 'IIS_IUSRS', 'Cryptographic Operators',
    'Event Log Readers', 'Certificate Service DCOM Access', 'RDS Remote Access Servers',
    'RDS Endpoint Servers', 'RDS Management Servers', 'Hyper-V Administrators',
    'Access Control Assistance Operators', 'Remote Management Users', 'System Managed Accounts Group',
    'Storage Replica Administrators', 'Device Owners', 'User Mode Hardware Operators', 'OpenSSH Users',
    'Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount'
)

# Each fixed RID's group or account, by the name Windows gives it in a new domain (decision 419): what
# the settings report shows for a { domainRid }, which names no domain. A domain may rename one (a test
# domain's RID 500 is SID500). Its keys are BlueprintFixedRid's, held equal by a spec.
$script:BlueprintFixedRidName = @{
    498 = 'Enterprise Read-only Domain Controllers'; 500 = 'Administrator'; 501 = 'Guest'; 502 = 'krbtgt'
    512 = 'Domain Admins'; 513 = 'Domain Users'; 514 = 'Domain Guests'; 515 = 'Domain Computers'
    516 = 'Domain Controllers'; 517 = 'Cert Publishers'; 518 = 'Schema Admins'; 519 = 'Enterprise Admins'
    520 = 'Group Policy Creator Owners'; 521 = 'Read-only Domain Controllers'
    522 = 'Cloneable Domain Controllers'; 525 = 'Protected Users'; 526 = 'Key Admins'
    527 = 'Enterprise Key Admins'; 553 = 'RAS and IAS Servers'; 571 = 'Allowed RODC Password Replication Group'
    572 = 'Denied RODC Password Replication Group'
}

# A blueprint body's value in a GPO definition's shape, for the settings report (decision 419): a
# { placeholder } principal becomes { name: <placeholder> }, a { domainRid } { name: <its group> }, a
# { sid } { sid, name } where Account names the SID, a certificate's placeholder its file; text keeps
# each ${valueNN} as written.
$script:BlueprintReportValue = {
    [CmdletBinding()]
    param ([object]$Value, [System.Collections.IDictionary]$Account)

    if ($Value -is [System.Collections.IDictionary]) {
        $only = if ($Value.Count -eq 1) { [string]@($Value.Keys)[0] } else { '' }

        if ($only -ceq 'placeholder') {
            [ordered]@{ name = [string]$Value['placeholder'] }
        } elseif ($only -ceq 'domainRid') {
            [ordered]@{ name = $script:BlueprintFixedRidName[[int]$Value['domainRid']] }
        } elseif ($only -ceq 'sid' -and $Account.Contains([string]$Value['sid'])) {
            [ordered]@{ sid = $Value['sid']; name = $Account[[string]$Value['sid']] }
        } else {
            $shaped = [ordered]@{}

            foreach ($pair in $Value.GetEnumerator()) {
                # Only a certificate holds a placeholder beside other keys (the schema's
                # certificatePlaceholder); it shows as the certificate's file.
                $key = if ([string]$pair.Key -ceq 'placeholder') { 'file' } else { $pair.Key }
                $shaped[$key] = & $script:BlueprintReportValue -Value $pair.Value -Account $Account
            }

            $shaped
        }
    } elseif ($Value -is [System.Collections.IList]) {
        $list = [System.Collections.Generic.List[object]]::new()

        foreach ($item in $Value) {
            $list.Add((& $script:BlueprintReportValue -Value $item -Account $Account))
        }

        , $list
    } else {
        $Value
    }
}

# A blueprint's content as the GPO definition the settings report reads (decision 419): kind gpo, no
# header, its WMI filter by name, each value shaped by BlueprintReportValue with Account, the
# well-known SIDs' names.
$script:BlueprintReportContent = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [System.Collections.IDictionary]$Account)

    $shaped = [ordered]@{}

    foreach ($pair in $Content.GetEnumerator()) {
        if ($pair.Key -ceq 'kind') {
            $shaped['kind'] = 'gpo-blueprint'
        } elseif ($pair.Key -ceq 'wmiFilter') {
            $shaped['wmiFilter'] = [string]$pair.Value['name']
        } elseif ($pair.Key -cne 'placeholders') {
            $shaped[$pair.Key] = & $script:BlueprintReportValue -Value $pair.Value -Account $Account
        }
    }

    $shaped
}

# The order of the header: principals, then values, then certificates.
$script:BlueprintPrefix = @('group', 'user', 'computer', 'value', 'cert')
$script:BlueprintClass = @('group', 'user', 'computer')

# Where a definition holds a principal or a certificate entry, as its path with each list index
# written '#' and each key of a map below written '*': a user right's name, a preference type's key,
# a preference target's name on its item (decision 486), a redirected folder's key.
$script:BlueprintMapShape = @(
    'computer/securityTemplate/privilegeRights'
    'computer/preferences'
    'user/preferences'
    'computer/preferences/*/#/preferenceTargets'
    'user/preferences/*/#/preferenceTargets'
    'user/folderRedirection'
)
$script:BlueprintPrincipalShape = @(
    'permissions/securityFiltering/#'
    'permissions/denyApply/#'
    'permissions/delegation/#/principal'
    'computer/securityTemplate/privilegeRights/*/#'
    'computer/securityTemplate/groupMembership/#/group'
    'computer/securityTemplate/groupMembership/#/members/#'
    'computer/securityTemplate/groupMembership/#/memberOf/#'
    'computer/certificates/#/owner'
    # A global audit entry's principal; the words localAdministrator and localGuest stay as they are.
    'computer/advancedAuditPolicy/globalObjectAccess/fileSystem/#/principal'
    'computer/advancedAuditPolicy/globalObjectAccess/registry/#/principal'
    'user/folderRedirection/*/securityGroupMembership/#/group'
)
# A local group's member, and a security group or user preference target (decision 343).
$script:BlueprintPrincipalShape += [string[]]@(foreach ($side in 'computer', 'user') {
        "$side/preferences/*/#/group/members/#/principal"
        "$side/preferences/*/#/preferenceTargets/*/securityGroup/group"
        "$side/preferences/*/#/preferenceTargets/*/user"
    })
# A firewall rule's principals (PRD-0017; decision 254 item 11), on either list and tab.
$script:BlueprintPrincipalShape += [string[]]@(foreach ($list in 'inboundRules', 'outboundRules') {
        foreach ($tab in 'localPrincipals', 'remoteComputers', 'remoteUsers') {
            foreach ($part in 'authorized', 'exceptions') {
                "computer/firewall/$list/#/$tab/$part/#"
            }
        }
    })
# A firewall rule's owner (decision 623), one principal.
$script:BlueprintPrincipalShape += [string[]]@(foreach ($list in 'inboundRules', 'outboundRules') {
        "computer/firewall/$list/#/owner"
    })
# A tunnel authorization list's principals (PRD-0018), for computers and users.
$script:BlueprintPrincipalShape += [string[]]@(foreach ($tab in 'computers', 'users') {
        foreach ($part in 'authorized', 'exceptions') {
            "computer/firewall/ipsecSettings/tunnelAuthorization/$tab/$part/#"
        }
    })
# An AppLocker rule's user (PRD-0023), in each rule collection.
$script:BlueprintPrincipalShape += [string[]]@(foreach ($word in 'executable', 'windowsInstaller', 'script', 'dll',
        'packagedApp', 'managedInstaller') {
        "computer/applocker/$word/rules/#/user"
    })
$script:BlueprintCertificateShape = @('computer/certificates/#', 'user/certificates/#')
# What a certificate entry keeps beside its store and placeholder: an EFS agent's owner and key provider,
# and the settings of GPMC's Properties dialog (decision 608).
$script:BlueprintCertificateField = @('owner', 'keyProvider', 'friendlyName', 'description', 'purposes',
    'evPolicies', 'crossCertificateUrls', 'ocspUrls', 'disableCrl')
# A custom permission entry: its principal, and its entries written without their trustee (decision
# 120 item 10), since every entry is the principal's own (ADR-0010 rule 3).
$script:BlueprintCustomShape = 'permissions/custom/#'
$script:BlueprintCustomSide = @('directory', 'sysvol')

# Where a value that is refused is cut, so a long value (an AppLocker rule) is not quoted whole.
$script:BlueprintSnippet = 40

# The patterns that find the domain's names in a value (decision 119 item 3). Each match is the part
# a placeholder replaces: a host under the domain's DNS name whole, the NetBIOS name before a
# backslash (CONTOSO\svc_backup, \\CONTOSO\SYSVOL, not a registry key's Policies\CONTOSO\), a distinguished name
# ending in the domain's whole, and a domain SID with its RID.
$script:BlueprintPattern = {
    [CmdletBinding()]
    param ([object]$Domain)

    $options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
    $hostName = '(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]+\.)*' + [regex]::Escape($Domain.DnsName) +
    '(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])'
    $netBios = '(?<![A-Za-z0-9._$-])(?<!(?<!\\)\\)' + [regex]::Escape($Domain.NetBiosName) + '(?=\\)'
    $parts = foreach ($part in $Domain.DistinguishedName.Split(',')) {
        $pair = $part.Split('=', 2)
        [regex]::Escape($pair[0].Trim()) + '\s*=\s*' + [regex]::Escape($pair[1].Trim())
    }
    $distinguished = '(?:[A-Za-z][A-Za-z0-9-]*\s*=\s*(?:\\.|[^,=;"\\+])*?\s*,\s*)*' + ($parts -join '\s*,\s*') +
    '(?![A-Za-z0-9-])'
    $sid = [regex]::Escape($Domain.Sid) + '(?:-[0-9]+)?(?![0-9])'

    foreach ($pattern in $hostName, $netBios, $distinguished, $sid) {
        [regex]::new($pattern, $options)
    }
}

# The reserved placeholder for a match that is one of the domain's own names alone (decision 349), or
# $null: the NetBIOS name (its pattern matches it alone), the DNS name with no host before it, and
# the distinguished name with no RDN before it (a leading RDN adds a comma, escaped ones more).
$script:BlueprintDomainName = {
    [CmdletBinding()]
    param ([string]$Found, [object]$Domain)

    if ($Found -ieq $Domain.NetBiosName) {
        'domainNetBios'
    } elseif ($Found -ieq $Domain.DnsName) {
        'domainDns'
    } elseif ($Found.Contains('=') -and
        $Found.Split(',').Count -eq $Domain.DistinguishedName.Split(',').Count) {
        'domainDn'
    }
}

# The placeholder for a thing seen before; else a kept placeholder's name when its value is the same
# (decision 418); else the next number of its prefix, in order of first appearance (decision 119
# item 2), above every kept one.
$script:BlueprintPlaceholder = {
    [CmdletBinding()]
    param ([object]$State, [string]$Prefix, [string]$Key, [object]$Value)

    $seen = $State.Seen[$Prefix]

    if (-not $seen.ContainsKey($Key)) {
        $name = & $script:BlueprintKeptName -State $State -Prefix $Prefix -Value $Value

        if ($null -eq $name) {
            $State.Next[$Prefix]++
            $name = '{0}{1:D2}' -f $Prefix, $State.Next[$Prefix]
        }

        $State.Taken[$Prefix].Add([pscustomobject]@{ Name = $name; Value = $Value })
        $seen[$Key] = $name
    }

    $seen[$Key]
}

# The name of a kept placeholder not yet taken whose value is this one (decision 418), or nothing:
# an account name and a thumbprint ignore case, value text does not.
$script:BlueprintKeptName = {
    [CmdletBinding()]
    param ([object]$State, [string]$Prefix, [object]$Value)

    $compare = [StringComparison]::OrdinalIgnoreCase

    if ($Prefix -ceq 'value') {
        $compare = [StringComparison]::Ordinal
    }

    $text = $Value

    if ($Prefix -ceq 'cert') {
        $text = $Value['thumbprint']
    }

    $found = $null

    foreach ($keptOne in $State.Kept[$Prefix]) {
        if ($null -eq $found -and -not $keptOne.Taken -and $null -ne $keptOne.Text -and $null -ne $text -and
            [string]::Equals([string]$keptOne.Text, [string]$text, $compare)) {
            $keptOne.Taken = $true
            $found = $keptOne.Name
        }
    }

    $found
}

# A string with each part that names the domain replaced by ${valueNN}, or by a reserved placeholder
# for the domain's own name (decision 349). A string that already holds '${' is refused (decision
# 119 item 10).
$script:BlueprintText = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Location, [bool]$Key, [object]$State)

    if ($Text.Contains('${')) {
        $shown = $Text

        if ($shown.Length -gt $script:BlueprintSnippet) {
            $shown = $shown.Substring(0, $script:BlueprintSnippet) + '...'
        }

        $what = 'value'

        if ($Key) {
            $what = 'key'
        }

        $message = "${Location}: the $what '$shown' holds '`${', which a GPO blueprint reads as a placeholder"
        $State.Errors.Add($message)
        $Text
    } else {
        & $script:BlueprintReplace -Text $Text -State $State
    }
}

# Text with each part that names the domain replaced by its placeholder; nothing else changes.
$script:BlueprintReplace = {
    [CmdletBinding()]
    param ([string]$Text, [object]$State)

    $found = [List[System.Text.RegularExpressions.Match]]::new()

    foreach ($pattern in $State.Pattern) {
        foreach ($match in $pattern.Matches($Text)) {
            $found.Add($match)
        }
    }

    # No two patterns match at one place, so the first match wins an overlap.
    $ordered = @($found | Sort-Object -Property Index)
    $built = [System.Text.StringBuilder]::new()
    $at = 0

    foreach ($match in $ordered) {
        if ($match.Index -ge $at) {
            $name = & $script:BlueprintDomainName -Found $match.Value -Domain $State.Domain

            if ($null -eq $name) {
                $part = $match.Value
                $name = & $script:BlueprintPlaceholder -State $State -Prefix 'value' -Key $part -Value $part
            }

            [void]$built.Append($Text, $at, $match.Index - $at).Append('${').Append($name).Append('}')
            $at = $match.Index + $match.Length
        }
    }

    [void]$built.Append($Text, $at, $Text.Length - $at)
    $built.ToString()
}

# Each script entry naming a stored script's file (decision 202), in the order written:
# <side>.scripts.<event>.<list>[] with file:, in a GPO definition or a blueprint alike.
$script:BlueprintScriptEntry = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($side in 'computer', 'user') {
        if ($Content.Contains($side) -and $Content[$side].Contains('scripts')) {
            foreach ($scriptEvent in $Content[$side]['scripts'].Values) {
                foreach ($list in $scriptEvent.Values) {
                    if ($list -is [System.Collections.IList]) {
                        foreach ($entry in $list) {
                            if ($entry.Contains('file')) {
                                , $entry
                            }
                        }
                    }
                }
            }
        }
    }
}

# Each script entry naming a script folder (decision 616), in the order written; a blueprint carries
# the folder as a plain tree beside it.
$script:BlueprintScriptFolderEntry = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    foreach ($side in 'computer', 'user') {
        if ($Content.Contains($side) -and $Content[$side].Contains('scripts')) {
            foreach ($scriptEvent in $Content[$side]['scripts'].Values) {
                foreach ($list in $scriptEvent.Values) {
                    if ($list -is [System.Collections.IList]) {
                        foreach ($entry in $list) {
                            if ($entry.Contains('folder')) {
                                , $entry
                            }
                        }
                    }
                }
            }
        }
    }
}

# Each stored script's file name the content names, once each, ignoring case, in the order written.
$script:BlueprintScriptName = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $named = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($entry in @(& $script:BlueprintScriptEntry -Content $Content)) {
        if ($named.Add([string]$entry['file'])) {
            [string]$entry['file']
        }
    }
}

# A script file's bytes as Text (decision 350 item 2): UTF-16 when a UTF-16 BOM begins it and the
# rest is exact UTF-16, else byte for byte (ISO-8859-1), which keeps ANSI and UTF-8 exact since the
# domain's names are ASCII. Encoding and Preamble turn it back ($script:BlueprintScriptByte).
$script:BlueprintScriptText = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $read = [pscustomobject]@{
        Text     = [System.Text.Encoding]::Latin1.GetString($Byte)
        Encoding = [System.Text.Encoding]::Latin1
        Preamble = [byte[]]@()
    }
    $littleEndian = $Byte.Length -ge 2 -and $Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE
    $bigEndian = $Byte.Length -ge 2 -and $Byte[0] -eq 0xFE -and $Byte[1] -eq 0xFF

    if ($littleEndian -or $bigEndian) {
        $encoding = [System.Text.UnicodeEncoding]::new($bigEndian, $false)
        $rest = [byte[]]::new($Byte.Length - 2)
        [System.Array]::Copy($Byte, 2, $rest, 0, $rest.Length)
        $text = $encoding.GetString($rest)

        # A lone surrogate decodes to U+FFFD, which would not give the bytes back.
        if ([System.Linq.Enumerable]::SequenceEqual($encoding.GetBytes($text), $rest)) {
            $read.Text = $text
            $read.Encoding = $encoding
            $read.Preamble = [byte[]]@($Byte[0], $Byte[1])
        }
    }

    $read
}

# A script file's bytes from its text, as $script:BlueprintScriptText read them.
$script:BlueprintScriptByte = {
    [CmdletBinding()]
    param ([object]$Read, [string]$Text)

    , [byte[]]($Read.Preamble + $Read.Encoding.GetBytes($Text))
}

# Whether a file's bytes are binary: they hold a NUL and do not begin with a UTF-16 BOM (a UTF-16
# text file holds NULs). A binary is copied byte for byte and never searched for placeholders.
$script:BlueprintScriptBinary = {
    [CmdletBinding()]
    param ([byte[]]$Byte)

    $bom = $Byte.Length -ge 2 -and (($Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE) -or
        ($Byte[0] -eq 0xFE -and $Byte[1] -eq 0xFF))

    (-not $bom) -and [System.Array]::IndexOf($Byte, [byte]0) -ge 0
}

# The line a position of a text is on, counted from 1.
$script:BlueprintLine = {
    [CmdletBinding()]
    param ([string]$Text, [int]$Index)

    $line = 1

    for ($at = $Text.IndexOf("`n"); $at -ge 0 -and $at -lt $Index; $at = $Text.IndexOf("`n", $at + 1)) {
        $line++
    }

    $line
}

# Each script file rewritten with the domain's names as placeholders (decision 350), sharing the
# body's header; a script that already holds a placeholder's own text is an error.
$script:BlueprintScriptRewrite = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$ScriptFile,
        [object]$State,
        # Text before each file's key in an error: a script folder's name and a backslash.
        [string]$Prefix = '',
        # A binary file is copied unchanged (a script folder's).
        [switch]$SkipBinary
    )

    $rewritten = [ordered]@{}

    foreach ($pair in $ScriptFile.GetEnumerator()) {
        if ($SkipBinary -and (& $script:BlueprintScriptBinary -Byte ([byte[]]$pair.Value))) {
            $rewritten[[string]$pair.Key] = [byte[]]$pair.Value
            continue
        }

        $read = & $script:BlueprintScriptText -Byte ([byte[]]$pair.Value)
        $held = [regex]::Match($read.Text, $script:BlueprintReferencePattern)

        if ($held.Success) {
            $line = & $script:BlueprintLine -Text $read.Text -Index $held.Index
            $State.Errors.Add("script $Prefix$($pair.Key) line ${line}: holds '$($held.Value)', which a GPO" +
                ' blueprint reads as a placeholder')
        } else {
            $text = & $script:BlueprintReplace -Text $read.Text -State $State
            $rewritten[[string]$pair.Key] = & $script:BlueprintScriptByte -Read $read -Text $text
        }
    }

    $rewritten
}

# A value carrying a comment, as Set-DeclarationText writes it.
$script:BlueprintComment = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Comment)

    [pscustomobject]@{ PSTypeName = $script:BlueprintCommented; Value = $Value; Comment = $Comment }
}

# An account name without the domain's own NetBIOS name, as the target domain will spell it.
$script:BlueprintAccount = {
    [CmdletBinding()]
    param ([string]$Name, [object]$State)

    $own = $State.Domain.NetBiosName + '\'

    if ($Name.StartsWith($own, [StringComparison]::OrdinalIgnoreCase)) {
        $Name.Substring($own.Length)
    } else {
        $Name
    }
}

# A principal as a blueprint writes it (decision 119 items 2, 9, 11, 20 and 25): a fixed-RID group of
# the domain as { domainRid }, a well-known SID as { sid }, each with its name as a comment; a built-in
# local name held bare as { name }; any other as { placeholder } named by its class; a bare name with
# no class as { name: '${valueNN}' } (decision 351).
$script:BlueprintPrincipal = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Principal, [string]$Location, [object]$State)

    $sid = $null

    if ($Principal.Contains('sid')) {
        $sid = [string]$Principal['sid']
    }

    $name = [string]$Principal['name']
    $value = & $script:BlueprintAccount -Name $name -State $State
    $result = $null

    if ([string]::IsNullOrEmpty($sid)) {
        $key = $name

        # Windows matches names in any case; the blueprint writes the list's spelling, which the
        # schema's enum takes.
        foreach ($local in $script:BlueprintLocalName) {
            if ($local -ieq $name) {
                $result = [ordered]@{ name = $local }
            }
        }
    } else {
        $key = $sid
        $own = $State.Domain.Sid + '-'

        if (-not $key.StartsWith('S-1-5-21-', [StringComparison]::OrdinalIgnoreCase)) {
            $result = [ordered]@{ sid = (& $script:BlueprintComment -Value $sid -Comment $value) }
        } elseif ($key.StartsWith($own, [StringComparison]::OrdinalIgnoreCase)) {
            $rid = $key.Substring($own.Length)

            if ($rid -cin $script:BlueprintFixedRidText) {
                $result = [ordered]@{ domainRid = (& $script:BlueprintComment -Value ([int]$rid) -Comment $value) }
            }
        } elseif ($null -ne $State.Domain.PSObject.Properties['RootRid']) {
            # Decision 437: a fixed RID of the forest root the domain does not hold, as export found.
            $root = [string]$State.Domain.ForestRootSid + '-'

            if ($key.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
                $rid = $key.Substring($root.Length)

                if ($rid -cin @($State.Domain.RootRid)) {
                    $commented = & $script:BlueprintComment -Value ([int]$rid) -Comment $value
                    $result = [ordered]@{ domainRid = $commented }
                }
            }
        }
    }

    if ($null -eq $result) {
        $class = $State.Class[$key]

        if ($null -eq $class -and [string]::IsNullOrEmpty($sid)) {
            # A bare name with no class, which the domain does not hold as a group, user or computer,
            # is text the client resolves: a value placeholder (decision 351).
            $placeholder = & $script:BlueprintPlaceholder -State $State -Prefix 'value' -Key $name -Value $name
            $result = [ordered]@{ name = '${' + $placeholder + '}' }
        } elseif ($null -eq $class) {
            $held = $name

            if (-not [string]::IsNullOrEmpty($sid)) {
                $held = "$name ($sid)"
            }

            $message = "${Location}: principal '$held' has no class given; its placeholder is named group, user" +
            ' or computer by the class of its account'
            $State.Errors.Add($message)
            $result = $Principal
        } else {
            $placeholder = & $script:BlueprintPlaceholder -State $State -Prefix $class -Key $key -Value $value
            $result = [ordered]@{ placeholder = $placeholder }
        }
    }

    , $result
}

# A certificate entry as a blueprint writes it (decision 119 items 4 and 21): its file and thumbprint
# become a cert placeholder, one per thumbprint; its store, owner and key provider stay.
$script:BlueprintCertificate = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [string]$Shape, [string]$Location, [object]$State)

    $thumbprint = [string]$Entry['thumbprint']
    $header = [ordered]@{ file = $Entry['file']; thumbprint = $Entry['thumbprint'] }
    $name = & $script:BlueprintPlaceholder -State $State -Prefix 'cert' -Key $thumbprint -Value $header
    $result = [ordered]@{ store = $Entry['store']; placeholder = $name }

    foreach ($field in $script:BlueprintCertificateField) {
        if ($Entry.Contains($field)) {
            $nodeArgs = @{
                Value    = $Entry[$field]
                Shape    = "$Shape/$field"
                Location = "$Location.$field"
                State    = $State
            }
            $result[$field] = & $script:BlueprintNode @nodeArgs
        }
    }

    , $result
}

# Whether a later entry repeats an allow entry exactly, with no deny between them. The later copy
# grants the same, so the blueprint leaves this one out, as AD stores the list (decision 271).
$script:BlueprintCustomRepeated = {
    [CmdletBinding()]
    param ([object[]]$Entry, [int]$At)

    $first = $Entry[$At]
    $found = $false
    # A repeated deny never counts: the loop stops at the first deny after it.
    $blocked = $false

    for ($next = $At + 1; $next -lt $Entry.Count -and -not $found -and -not $blocked; $next++) {
        $later = $Entry[$next]
        $blocked = $later.Type -cin 'D', 'OD'
        $found = -not $blocked -and $later.Type -ceq $first.Type -and $later.FlagValue -eq $first.FlagValue -and
        $later.Mask -eq $first.Mask -and [string]$later.ObjectType -eq [string]$first.ObjectType -and
        [string]$later.InheritedObjectType -eq [string]$first.InheritedObjectType
    }

    $found
}

# A custom permission entry as the blueprint writes it: its principal as any other, and each entry
# with an empty last field, once its trustee is checked to be the principal. A repeated allow entry is
# left out (decision 271).
$script:BlueprintCustom = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [string]$Location, [object]$State)

    $where = "$Location.principal"
    $sid = ([string]$Entry['principal']['sid']).ToUpperInvariant()
    $result = [ordered]@{
        principal = & $script:BlueprintPrincipal -Principal $Entry['principal'] -Location $where -State $State
    }

    foreach ($side in $script:BlueprintCustomSide) {
        $all = @((Get-SecurityDescriptor -Text ('D:' + [string]$Entry[$side])).Dacl.Entry)

        $entries = for ($at = 0; $at -lt $all.Count; $at++) {
            $one = $all[$at]
            $own = if ($null -ne $one.Sid) {
                $one.Sid -eq $sid
            } elseif ($null -ne $one.DomainRid) {
                $sid.EndsWith('-' + $one.DomainRid)
            } else {
                $false
            }

            if (-not $own) {
                $State.Errors.Add("${Location}.${side}: the entry $($one.Raw) names '$($one.Trustee)', not $sid")
            }

            if (-not (& $script:BlueprintCustomRepeated -Entry $all -At $at)) {
                '(' + $one.Form + ';)'
            }
        }

        $result[$side] = -join @($entries)
    }

    , $result
}

# One value of the definition as the blueprint writes it.
$script:BlueprintNode = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Shape, [string]$Location, [object]$State)

    if ($Shape -ceq $script:BlueprintCustomShape) {
        , (& $script:BlueprintCustom -Entry $Value -Location $Location -State $State)
    } elseif ($Shape -cin $script:BlueprintPrincipalShape -and $Value -is [System.Collections.IDictionary]) {
        , (& $script:BlueprintPrincipal -Principal $Value -Location $Location -State $State)
    } elseif ($Shape -cin $script:BlueprintCertificateShape) {
        , (& $script:BlueprintCertificate -Entry $Value -Shape $Shape -Location $Location -State $State)
    } elseif ($Value -is [System.Collections.IDictionary]) {
        $map = [ordered]@{}

        foreach ($pair in $Value.GetEnumerator()) {
            $key = [string]$pair.Key
            $childShape = "$Shape/$key"

            if ($Shape -cin $script:BlueprintMapShape) {
                $childShape = "$Shape/*"
            }

            $where = "$Location.$key".TrimStart('.')
            $written = & $script:BlueprintText -Text $key -Location $where -Key $true -State $State
            $nodeArgs = @{ Value = $pair.Value; Shape = $childShape; Location = $where; State = $State }
            $map[$written] = & $script:BlueprintNode @nodeArgs
        }

        , $map
    } elseif ($Value -is [System.Collections.IList]) {
        $list = [List[object]]::new()

        for ($index = 0; $index -lt $Value.Count; $index++) {
            $where = "$Location[$($index + 1)]"
            $nodeArgs = @{ Value = $Value[$index]; Shape = "$Shape/#"; Location = $where; State = $State }
            $list.Add((& $script:BlueprintNode @nodeArgs))
        }

        , $list.ToArray()
    } elseif ($Value -is [string]) {
        & $script:BlueprintText -Text $Value -Location $Location -Key $false -State $State
    } else {
        $Value
    }
}


function ConvertTo-GpoBlueprint {
    <#
        .SYNOPSIS
            Makes a GPO definition's content a GPO blueprint's, naming no domain.

        .DESCRIPTION
            Emits one GpoHammer.GpoBlueprint, as Get-GpoBlueprint reads one, with Path $null (it is
            not yet written): Name (the blueprint's name: field), Placeholders (the header, each
            placeholder to its value) and Content (kind: gpo-blueprint, then the definition's keys in
            its order, the header after status), ready for Set-DeclarationText. Project decision
            119:
              - a principal of the domain with a fixed RID becomes { domainRid: 512 }, as does one
                of the forest root whose RID is in the Domain's RootRid (decision 437), a well-known
                SID { sid: S-1-5-32-544 }, each with the definition's name as a comment, the
                domain's NetBIOS name left off;
              - a bare name on the built-in list (Power Users, Administrator), which each client
                resolves, stays { name: Power Users }, in the list's spelling;
              - any other principal, of the domain, of another domain or held as a bare name,
                becomes { placeholder: group01 }, user01 or computer01 by its class; the header
                holds its account name, without the domain's own NetBIOS name;
              - in every other string, map keys included, each part that names the domain becomes
                ${value01}: a host under its DNS name, its NetBIOS name before a backslash, a
                distinguished name ending in its own, and a SID of the domain with its RID; the
                header holds the part;
              - a certificate entry's file and thumbprint become placeholder: cert01, the header
                holding { file, thumbprint }; its store, owner and key provider stay;
              - the WMI filter's definition name becomes the filter itself, { name, description,
                queries: [{ namespace, query }] }, its strings scanned as values are;
              - a custom permission entry keeps its principal, written as above, and each of its
                entries with an empty last field, its trustee (decision 120 item 10).
            Each placeholder is numbered within its prefix in order of first appearance, so the
            same definition makes the same blueprint; the same principal (by SID, or by name when
            bare), value text or thumbprint is one placeholder. The header lists groups, users,
            computers, values, then certificates.

            Refused with one GpoHammerException, Category Precondition, listing every one by
            location: a custom entry whose trustee is not its principal (decision 120 item 10); a
            string that already holds '${' (item 10); a principal whose class is not given. An entry
            the security descriptor codec refuses is its refusal, at once. Refused at once: content that is
            not a GPO definition, a WMI filter given for a definition without one or missing for
            one with one, a domain name missing, a class other than group, user or computer, a
            script file the definition names that is not given.

            ScriptFile holds each stored script file the definition names (decision 350), keyed
            by its file name, its bytes with each part that names the domain replaced as in a
            string, sharing the header; every other byte is kept. A script that already holds a
            placeholder's own text, such as ${value01}, is refused with the rest.

            ScriptFolder holds each script folder a definition entry names (folder:), by folder
            name, then by path inside it. Each file holding no NUL byte, or beginning with a
            UTF-16 BOM, is rewritten as a script file is; any other is binary and kept byte for
            byte. A folder an entry names that is not given is refused at once.

        .PARAMETER Content
            The GPO definition's content, as Get-Declaration reads it or ConvertTo-GpoDefinition
            builds it.

        .PARAMETER ScriptFile
            Each stored script file's bytes, by file name, as Get-DeclarationSet reads them; at
            least each one the definition names.

        .PARAMETER ScriptFolder
            Each script folder's files, by folder name, then by path inside it with backslashes,
            as Get-GpoBlueprint reads them; at least each folder the definition names.

        .PARAMETER Kept
            An earlier blueprint's header, as Get-GpoBlueprint reads it (decision 418): a
            placeholder whose value is one of its entries' (an account name or thumbprint ignoring
            case, value text exactly) keeps that entry's name, each name once; any other is
            numbered above the highest kept number of its prefix. The header is in number order
            within each prefix.

        .PARAMETER WmiFilter
            The content of the WMI filter definition the GPO definition names, if it names one.

        .PARAMETER Domain
            The domain's names: DnsName, NetBiosName, DistinguishedName and Sid (the domain SID).

        .PARAMETER PrincipalClass
            Each principal's class, group, user or computer, keyed by its SID, or by its name for a
            principal held as a bare name. A principal that becomes { domainRid }, { sid } or a
            built-in { name } needs none.

        .EXAMPLE
            $domain = [pscustomobject]@{
                DnsName = 'contoso.com'; NetBiosName = 'CONTOSO'; DistinguishedName = 'DC=contoso,DC=com'
                Sid = 'S-1-5-21-1-2-3'
            }
            $blueprint = ConvertTo-GpoBlueprint -Content $definition.Content -Domain $domain -PrincipalClass @{}

            Returns the blueprint of a definition holding only built-in principals.

        .LINK
            docs/prd/0008-gpo-blueprints.md
    #>

    # No SupportsShouldProcess: the engine is pure (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoBlueprint')]
    param (
        # The GPO definition's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # The WMI filter definition's content, when the GPO definition names one.
        [System.Collections.IDictionary]$WmiFilter,

        # The domain's names.
        [Parameter(Mandatory)]
        [object]$Domain,

        # Each principal's class, by SID or bare name.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$PrincipalClass,

        # Each stored script file's bytes, by file name.
        [System.Collections.IDictionary]$ScriptFile = @{},

        # Each script folder's files, by folder name, then by path inside it.
        [System.Collections.IDictionary]$ScriptFolder = @{},

        # An earlier blueprint's header, whose names are kept for the same values.
        [System.Collections.IDictionary]$Kept = @{}
    )

    process {
        if ($Content['kind'] -cne 'gpo') {
            $text = "Content of kind '$($Content['kind'])' is not a GPO definition; only one becomes a GPO" +
            ' blueprint'
            throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
        }

        $gpoName = $Content['name']

        foreach ($field in 'DnsName', 'NetBiosName', 'DistinguishedName', 'Sid') {
            if ($null -eq $Domain.PSObject.Properties[$field] -or [string]::IsNullOrEmpty($Domain.$field)) {
                $text = "The domain's $field is not given; export finds the domain by its names"
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
            }
        }

        if ($Content.Contains('wmiFilter') -and $null -eq $WmiFilter) {
            $text = "GPO definition '$gpoName' names WMI filter '$($Content['wmiFilter'])', and its" +
            ' definition is not given'
            throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
        }

        if (-not $Content.Contains('wmiFilter') -and $null -ne $WmiFilter) {
            $text = "GPO definition '$gpoName' names no WMI filter, and a WMI filter definition is given"
            throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
        }

        $class = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($pair in $PrincipalClass.GetEnumerator()) {
            if ([string]$pair.Value -cnotin $script:BlueprintClass) {
                $text = "Principal '$($pair.Key)' is given the class '$($pair.Value)'; a class is group, user or" +
                ' computer'
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
            }

            $class[[string]$pair.Key] = [string]$pair.Value
        }

        $givenFolder = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($pair in $ScriptFolder.GetEnumerator()) {
            $givenFolder[[string]$pair.Key] = $pair.Value
        }

        $folders = [ordered]@{}

        foreach ($entry in @(& $script:BlueprintScriptFolderEntry -Content $Content)) {
            $folderName = [string]$entry['folder']

            if (-not $givenFolder.ContainsKey($folderName)) {
                $text = "GPO definition '$gpoName' names script folder '$folderName', and its files are not given"
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
            }

            $folders[$folderName] = $givenFolder[$folderName]
        }

        $given = [Dictionary[string, byte[]]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($pair in $ScriptFile.GetEnumerator()) {
            $given[[string]$pair.Key] = [byte[]]$pair.Value
        }

        $scripts = [ordered]@{}

        foreach ($name in @(& $script:BlueprintScriptName -Content $Content)) {
            if (-not $given.ContainsKey($name)) {
                $text = "GPO definition '$gpoName' names script file '$name', and its bytes are not given"
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
            }

            $scripts[$name] = $given[$name]
        }

        $state = [pscustomobject]@{
            Domain  = $Domain
            Pattern = @(& $script:BlueprintPattern -Domain $Domain)
            Class   = $class
            Seen    = @{}
            Taken   = @{}
            Kept    = @{}
            Next    = @{}
            Errors  = [List[string]]::new()
        }

        # A value is kept as written, so two spellings are two placeholders; an account name, a SID and
        # a thumbprint ignore case.
        foreach ($prefix in $script:BlueprintPrefix) {
            $compare = [StringComparer]::OrdinalIgnoreCase

            if ($prefix -ceq 'value') {
                $compare = [StringComparer]::Ordinal
            }

            $state.Seen[$prefix] = [Dictionary[string, string]]::new($compare)
            $state.Taken[$prefix] = [List[object]]::new()
            $state.Kept[$prefix] = [List[object]]::new()
            $state.Next[$prefix] = 0
        }

        # Decision 418: each kept placeholder, its value as compared (a cert's thumbprint), and the
        # highest number of its prefix, which a new one goes above.
        foreach ($pair in $Kept.GetEnumerator()) {
            $keptName = [string]$pair.Key

            if ($keptName -cmatch '^(group|user|computer|value|cert)([0-9]{2,})$') {
                $prefix = $Matches[1]
                $number = [int]$Matches[2]
                $text = $pair.Value

                if ($prefix -ceq 'cert') {
                    $text = if ($pair.Value -is [System.Collections.IDictionary]) { $pair.Value['thumbprint'] }
                }

                $state.Kept[$prefix].Add([pscustomobject]@{ Name = $keptName; Text = $text; Taken = $false })
                $state.Next[$prefix] = [System.Math]::Max($state.Next[$prefix], $number)
            }
        }

        $header = [ordered]@{}
        $body = [ordered]@{ kind = 'gpo-blueprint' }

        foreach ($pair in $Content.GetEnumerator()) {
            $key = [string]$pair.Key
            $value = $pair.Value

            if ($key -ceq 'kind') {
                continue
            }

            if ($key -ceq 'wmiFilter') {
                $value = [ordered]@{}

                $value['name'] = $WmiFilter['name']
                $value['description'] = $WmiFilter['description']
                $value['queries'] = [object[]]@(foreach ($one in $WmiFilter['queries']) {
                        [ordered]@{ namespace = $one['namespace']; query = $one['query'] }
                    })
            }

            # The header goes after name and status.
            if ($key -cnotin 'name', 'status' -and -not $body.Contains('placeholders')) {
                $body['placeholders'] = $header
            }

            $body[$key] = & $script:BlueprintNode -Value $value -Shape $key -Location $key -State $state
        }

        # Nothing after them: export's -NoPermission left a GPO with no settings (decision 353).
        if (-not $body.Contains('placeholders')) {
            $body['placeholders'] = $header
        }

        # After the body, so a value the body and a script share keeps the body's number.
        $rewritten = & $script:BlueprintScriptRewrite -ScriptFile $scripts -State $state
        $rewrittenFolder = [ordered]@{}

        foreach ($folderPair in $folders.GetEnumerator()) {
            $rewriteArgs = @{
                ScriptFile = $folderPair.Value
                State      = $state
                Prefix     = "$($folderPair.Key)\"
            }
            $rewrittenFolder[[string]$folderPair.Key] = & $script:BlueprintScriptRewrite @rewriteArgs -SkipBinary
        }

        if ($state.Errors.Count -gt 0) {
            $text = "GPO definition '$gpoName' cannot be made a GPO blueprint ($($state.Errors.Count) errors):"

            foreach ($message in $state.Errors) {
                $text += "`n  " + $message
            }

            throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
        }

        # By number within each prefix: first appearance, unless kept names came first (decision 418).
        foreach ($prefix in $script:BlueprintPrefix) {
            $byNumber = @($state.Taken[$prefix] | Sort-Object -Property { [int]($_.Name -creplace '^[a-z]+', '') })

            foreach ($taken in $byNumber) {
                $header[$taken.Name] = $taken.Value
            }
        }

        [pscustomobject]@{
            PSTypeName   = 'GpoHammer.GpoBlueprint'
            Path         = $null
            Name         = $body['name']
            Placeholders = $header
            Content      = $body
            ScriptFile   = $rewritten
            ScriptFolder = $rewrittenFolder
        }
    }
}


# Each reserved placeholder (decision 349), to the property of the target domain that fills it.
# The reader keeps the same names (a spec holds the two equal).
$script:BlueprintReservedName = [ordered]@{
    domainNetBios = 'NetBiosName'
    domainDns     = 'DnsName'
    domainDn      = 'DistinguishedName'
}

# Import's engine (decision 119 item 27.13): a placeholder inside text, ${value01} or a reserved one.
$script:BlueprintReferencePattern = '\$\{(value[0-9]{2,}|' + (@($script:BlueprintReservedName.Keys) -join '|') +
')\}'

# The permissions New-GPO gives a GPO, as blueprint principals (decision 353): what export wrote for
# a GPO left at them (2026-11-05). CREATOR OWNER is never declared.
$script:BlueprintNewGpoPermission = {
    [CmdletBinding()]
    param ()
    $full = 'EditDeleteModifySecurity'

    [ordered]@{
        securityFiltering = @([ordered]@{ sid = 'S-1-5-11' })
        delegation        = @(
            [ordered]@{ principal = [ordered]@{ sid = 'S-1-5-18' }; level = $full }
            [ordered]@{ principal = [ordered]@{ domainRid = 512 }; level = $full }
            [ordered]@{ principal = [ordered]@{ domainRid = 519 }; level = $full }
            [ordered]@{ principal = [ordered]@{ sid = 'S-1-5-9' }; level = 'Read' }
        )
        denyApply         = @()
    }
}

# A blueprint's content as it is, or, when export's -NoPermission left it without permissions,
# with New-GPO's where a GPO definition holds them: before its settings (decision 353). A
# blueprint's own permissions replace the stand-in in place.
$script:BlueprintWithNewGpoPermission = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $with = [ordered]@{}

    foreach ($pair in $Content.GetEnumerator()) {
        if ($pair.Key -cin 'computer', 'user' -and -not $with.Contains('permissions')) {
            $with['permissions'] = & $script:BlueprintNewGpoPermission
        }

        $with[$pair.Key] = $pair.Value
    }

    if (-not $with.Contains('permissions')) {
        $with['permissions'] = & $script:BlueprintNewGpoPermission
    }

    $with
}

# A string with each ${valueNN} replaced by its header text (item 27.8), and each reserved
# placeholder by the target domain's name. A reference with no text given is an error, and stays as
# written.
$script:BlueprintFill = {
    [CmdletBinding()]
    param ([string]$Text, [System.Collections.IDictionary]$Placeholder, [object]$State)

    $filled = [System.Text.StringBuilder]::new()
    $at = 0

    foreach ($match in [regex]::Matches($Text, $script:BlueprintReferencePattern)) {
        $name = $match.Groups[1].Value
        $part = $match.Value

        if ($script:BlueprintReservedName.Contains($name)) {
            $part = [string]$State.Domain.($script:BlueprintReservedName[$name])
        } elseif ($Placeholder.Contains($name)) {
            $part = [string]$Placeholder[$name]
        } else {
            $State.Errors.Add("placeholder '$name' is not resolved")
        }

        $null = $filled.Append($Text, $at, $match.Index - $at).Append($part)
        $at = $match.Index + $match.Length
    }

    $filled.Append($Text, $at, $Text.Length - $at).ToString()
}

# A resolution the caller gave, or an error naming what is missing.
$script:BlueprintResolved = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Map, [string]$Key, [string]$What, [object]$State)

    if ($Map.Contains($Key)) {
        $Map[$Key]
    } else {
        $State.Errors.Add("$What is not resolved")
        $null
    }
}

# A blueprint principal as the definition writes it (items 27.4 to 27.7): a placeholder, a fixed RID
# and a well-known SID become { sid, name } as resolved; a built-in { name } is copied.
$script:BlueprintDefinitionPrincipal = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Principal, [object]$State)

    $resolved = $null

    if ($Principal.Contains('placeholder')) {
        $key = [string]$Principal['placeholder']
        $what = "placeholder '$key'"
        $resolved = & $script:BlueprintResolved -Map $State.Placeholder -Key $key -What $what -State $State
    } elseif ($Principal.Contains('domainRid')) {
        $key = [string]$Principal['domainRid']
        $what = "domainRid $key"
        $resolved = & $script:BlueprintResolved -Map $State.DomainRid -Key $key -What $what -State $State
    } elseif ($Principal.Contains('sid')) {
        $key = [string]$Principal['sid']
        $nameArgs = @{ Map = $State.WellKnownName; Key = $key; What = "SID $key"; State = $State }
        $name = & $script:BlueprintResolved @nameArgs
        $resolved = [ordered]@{ sid = $key; name = $name }
    } else {
        # A built-in local name as written, or a bare name held as a value placeholder (decision 351).
        $written = [string]$Principal['name']
        $filled = & $script:BlueprintFill -Text $written -Placeholder $State.Placeholder -State $State
        $resolved = [ordered]@{ name = $filled }
    }

    $result = [ordered]@{}

    if ($null -ne $resolved) {
        foreach ($field in 'sid', 'name') {
            if ($resolved.Contains($field)) {
                $result[$field] = [string]$resolved[$field]
            }
        }
    }

    , $result
}

# A blueprint certificate entry as the definition writes it (item 27.10): its placeholder becomes the
# file and thumbprint resolved; its store, owner and key provider stay.
$script:BlueprintDefinitionCertificate = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [string]$Shape, [object]$State)

    $key = [string]$Entry['placeholder']
    $resolvedArgs = @{ Map = $State.Placeholder; Key = $key; What = "placeholder '$key'"; State = $State }
    $resolved = & $script:BlueprintResolved @resolvedArgs
    $result = [ordered]@{ store = $Entry['store'] }

    if ($null -ne $resolved) {
        $result['file'] = [string]$resolved['file']
        $result['thumbprint'] = [string]$resolved['thumbprint']
    }

    foreach ($field in $script:BlueprintCertificateField) {
        if ($Entry.Contains($field)) {
            $nodeArgs = @{ Value = $Entry[$field]; Shape = "$Shape/$field"; State = $State }
            $result[$field] = & $script:BlueprintDefinitionNode @nodeArgs
        }
    }

    , $result
}

# A blueprint custom entry as the definition writes it: its principal resolved, and the principal's
# SID as each entry's trustee.
$script:BlueprintDefinitionCustom = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Entry, [object]$State)

    $principal = & $script:BlueprintDefinitionPrincipal -Principal $Entry['principal'] -State $State
    $result = [ordered]@{ principal = $principal }

    foreach ($side in $script:BlueprintCustomSide) {
        $text = [string]$Entry[$side]

        if ($principal.Contains('sid')) {
            $text = [regex]::Replace($text, ';\)', ';' + $principal['sid'] + ')')
        }

        $result[$side] = $text
    }

    , $result
}

# One value of the blueprint as the definition writes it.
$script:BlueprintDefinitionNode = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Shape, [object]$State)

    if ($Shape -ceq $script:BlueprintCustomShape) {
        , (& $script:BlueprintDefinitionCustom -Entry $Value -State $State)
    } elseif ($Shape -cin $script:BlueprintPrincipalShape -and $Value -is [System.Collections.IDictionary]) {
        , (& $script:BlueprintDefinitionPrincipal -Principal $Value -State $State)
    } elseif ($Shape -cin $script:BlueprintCertificateShape) {
        , (& $script:BlueprintDefinitionCertificate -Entry $Value -Shape $Shape -State $State)
    } elseif ($Value -is [System.Collections.IDictionary]) {
        $map = [ordered]@{}

        foreach ($pair in $Value.GetEnumerator()) {
            $key = [string]$pair.Key
            $childShape = "$Shape/$key"

            if ($Shape -cin $script:BlueprintMapShape) {
                $childShape = "$Shape/*"
            }

            $written = & $script:BlueprintFill -Text $key -Placeholder $State.Placeholder -State $State
            $nodeArgs = @{ Value = $pair.Value; Shape = $childShape; State = $State }
            $map[$written] = & $script:BlueprintDefinitionNode @nodeArgs
        }

        , $map
    } elseif ($Value -is [System.Collections.IList]) {
        $list = [List[object]]::new()

        foreach ($item in $Value) {
            $list.Add((& $script:BlueprintDefinitionNode -Value $item -Shape "$Shape/#" -State $State))
        }

        , $list.ToArray()
    } elseif ($Value -is [string]) {
        & $script:BlueprintFill -Text $Value -Placeholder $State.Placeholder -State $State
    } else {
        $Value
    }
}


function ConvertFrom-GpoBlueprint {
    <#
        .SYNOPSIS
            Makes a GPO blueprint's content a GPO definition's, as its placeholders resolved.

        .DESCRIPTION
            Emits one GpoHammer.GpoBlueprintDefinition (project decision 119 item 27.13): Name, the
            GPO definition's name (New-DefinitionName of the GPO's name); Gpo, the definition's
            content (kind: gpo, then the blueprint's keys in its order, without the header);
            WmiFilterName, the WMI filter definition's name, or $null; and WmiFilter, that
            definition's content (kind: wmi-filter, name, description, queries), or $null.
              - a { placeholder } principal becomes the { sid, name } given for it; a
                { domainRid } the one given for its RID; a { sid } that SID with the name given for
                it; a built-in { name } stays as it is;
              - a certificate entry's placeholder becomes the file and thumbprint given for it,
                after its store; an owner and key provider stay, the owner resolved as a principal;
              - each ${valueNN} in any string, map keys, the name and the WMI filter included,
                becomes the text given for it, and each ${domainNetBios}, ${domainDns} and
                ${domainDn} the target domain's own name (decision 349);
              - an embedded WMI filter becomes a definition of its own, which the GPO's wmiFilter:
                names;
              - a custom permission entry's principal is resolved as above, and its SID becomes
                each entry's trustee (decision 120 item 10).
            ScriptFile holds each script file given, its placeholders filled as in a string and
            every other byte kept, any other '${' included (decision 350). ScriptFolder holds each
            script folder's files, by folder name, then by path inside it: each text file filled
            the same way, each binary (a NUL byte, no UTF-16 BOM) kept byte for byte.
            Pure: the import step looks everything up and checks it first (items 27.4 to 27.12).

            Refused with one GpoHammerException, Category Precondition, listing each placeholder,
            RID and SID the blueprint uses that is not resolved. Refused at once: content that is
            not a GPO blueprint's. What New-DefinitionName refuses passes through.

        .PARAMETER Content
            The GPO blueprint's content, as Get-GpoBlueprint reads it.

        .PARAMETER Placeholder
            Each placeholder resolved, by name: a principal's { sid, name }, a value's text, a
            certificate's { file, thumbprint }.

        .PARAMETER DomainRid
            Each fixed RID the blueprint uses, as text, to its { sid, name } in the target domain.

        .PARAMETER WellKnownName
            Each well-known SID the blueprint uses to its name in the target domain's spelling.

        .PARAMETER Domain
            The target domain's names: NetBiosName, DnsName and DistinguishedName.

        .PARAMETER ScriptFile
            Each script file's bytes as the blueprint holds them, by file name, as Get-GpoBlueprint
            reads them.

        .PARAMETER ScriptFolder
            Each script folder's files, by folder name, then by path inside it, as Get-GpoBlueprint
            reads them.

        .EXAMPLE
            $fromArgs = @{ Content = $blueprint.Content; Placeholder = $resolved; DomainRid = $rids }
            $made = ConvertFrom-GpoBlueprint @fromArgs -WellKnownName $names -Domain $target

            Returns the GPO definition (and any WMI filter definition) to write.

        .LINK
            docs/prd/0008-gpo-blueprints.md
    #>

    # No SupportsShouldProcess: the engine is pure (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.GpoBlueprintDefinition')]
    param (
        # The GPO blueprint's content.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$Content,

        # Each placeholder resolved.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$Placeholder,

        # Each fixed RID resolved.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$DomainRid,

        # Each well-known SID named.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$WellKnownName,

        # The target domain's names.
        [Parameter(Mandatory)]
        [object]$Domain,

        # Each script file's bytes as the blueprint holds them, by file name.
        [System.Collections.IDictionary]$ScriptFile = @{},

        # Each script folder's files, by folder name, then by path inside it.
        [System.Collections.IDictionary]$ScriptFolder = @{}
    )

    process {
        if ($Content['kind'] -cne 'gpo-blueprint') {
            $text = "Content of kind '$($Content['kind'])' is not a GPO blueprint; only one becomes a GPO" +
            ' definition this way'
            throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
        }

        foreach ($field in $script:BlueprintReservedName.Values) {
            if ($null -eq $Domain.PSObject.Properties[$field] -or [string]::IsNullOrEmpty($Domain.$field)) {
                $text = "The target domain's $field is not given; import fills the domain's own names from it"
                throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
            }
        }

        $state = [pscustomobject]@{
            Domain        = $Domain
            Placeholder   = $Placeholder
            DomainRid     = $DomainRid
            WellKnownName = $WellKnownName
            Errors        = [List[string]]::new()
        }

        $gpo = [ordered]@{ kind = 'gpo' }
        $filter = $null

        foreach ($pair in $Content.GetEnumerator()) {
            $key = [string]$pair.Key

            if ($key -cin 'kind', 'placeholders') {
                continue
            }

            if ($key -ceq 'wmiFilter') {
                $filter = [ordered]@{ kind = 'wmi-filter' }

                foreach ($field in 'name', 'description') {
                    $fillArgs = @{ Text = $pair.Value[$field]; Placeholder = $Placeholder; State = $state }
                    $filter[$field] = & $script:BlueprintFill @fillArgs
                }

                $filter['queries'] = [object[]]@(foreach ($one in $pair.Value['queries']) {
                        $filledQuery = [ordered]@{}

                        foreach ($field in 'namespace', 'query') {
                            $fillArgs = @{ Text = $one[$field]; Placeholder = $Placeholder; State = $state }
                            $filledQuery[$field] = & $script:BlueprintFill @fillArgs
                        }

                        $filledQuery
                    })

                $gpo[$key] = $null
            } else {
                $gpo[$key] = & $script:BlueprintDefinitionNode -Value $pair.Value -Shape $key -State $state
            }
        }

        $filled = [ordered]@{}

        foreach ($pair in $ScriptFile.GetEnumerator()) {
            $read = & $script:BlueprintScriptText -Byte ([byte[]]$pair.Value)
            $text = & $script:BlueprintFill -Text $read.Text -Placeholder $Placeholder -State $state
            $filled[[string]$pair.Key] = & $script:BlueprintScriptByte -Read $read -Text $text
        }

        $filledFolder = [ordered]@{}

        foreach ($folderPair in $ScriptFolder.GetEnumerator()) {
            $inside = [ordered]@{}

            foreach ($pair in $folderPair.Value.GetEnumerator()) {
                if (& $script:BlueprintScriptBinary -Byte ([byte[]]$pair.Value)) {
                    $inside[[string]$pair.Key] = [byte[]]$pair.Value
                } else {
                    $read = & $script:BlueprintScriptText -Byte ([byte[]]$pair.Value)
                    $text = & $script:BlueprintFill -Text $read.Text -Placeholder $Placeholder -State $state
                    $inside[[string]$pair.Key] = & $script:BlueprintScriptByte -Read $read -Text $text
                }
            }

            $filledFolder[[string]$folderPair.Key] = $inside
        }

        $unresolved = [List[string]]::new()
        $seen = [HashSet[string]]::new([StringComparer]::Ordinal)

        foreach ($message in $state.Errors) {
            if ($seen.Add($message)) {
                $unresolved.Add($message)
            }
        }

        if ($unresolved.Count -gt 0) {
            $text = "GPO blueprint '$($gpo['name'])' cannot be made a GPO definition ($($unresolved.Count) not" +
            ' resolved):'

            foreach ($message in $unresolved) {
                $text += "`n  " + $message
            }

            throw [GpoHammerException]::new($text, 'Precondition', $script:BlueprintAdr)
        }

        $filterName = $null

        if ($null -ne $filter) {
            $filterName = New-DefinitionName -Name $filter['name']
            $gpo['wmiFilter'] = $filterName
        }

        [pscustomobject]@{
            PSTypeName    = 'GpoHammer.GpoBlueprintDefinition'
            Name          = New-DefinitionName -Name ([string]$gpo['name'])
            Gpo           = $gpo
            WmiFilterName = $filterName
            WmiFilter     = $filter
            ScriptFile    = $filled
            ScriptFolder  = $filledFolder
        }
    }
}
