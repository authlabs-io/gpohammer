# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Security template value layer - PRD-0005, ADR-0009.
#
# Reads the lines the security template codec (src/codecs/SecurityTemplate.ps1) keeps as text into
# typed settings, compares settings by meaning, and merges declared settings back into a template.
# Pure: name lookups are passed in as a SID-to-name map, never made here (ADR-0009 rule 8).
#
#   Import: Get-Principal (the SIDs to look up) -> Get-SecurityTemplateSetting
#   Plan:   Compare-SecurityTemplateSetting (drift items) -> Test-SecurityTemplateSetting (same meaning?)
#   Apply:  New-SecurityTemplate (changed lines rewritten in place, new ones appended) -> codec
#
# Spelling of a new line (PRD-0005 decision 4): 'Key = value', except 'Key=value' in Registry
# Values; SID lists in declaration order with no empty items; an empty list 'Key ='. Every line the
# layer writes is read back through the same parser, so writing cannot produce what reading refuses.

$script:SettingAdr = 'docs/adr/0009-security-template-settings.md'
$script:SettingCompare = [StringComparer]::OrdinalIgnoreCase
$script:SettingDataPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data'
$script:SettingKeyPath = Join-Path -Path $script:SettingDataPath -ChildPath 'security-template-keys.json'
$script:SettingKeys = Get-Content -LiteralPath $script:SettingKeyPath -Raw | ConvertFrom-Json
$script:SettingSidPattern = '^S-1-\d+(-\d+)+$'
$script:SettingGroupPattern = '^(?<group>.+)__(?<relation>Members|Memberof)$'
$script:SettingServicePattern = '^"(?<name>[^"]+)",(?<mode>\d+),"(?<sddl>[^"]*)"$'
# The sections whose lines are '"path",mode,"SDDL"': a protected object (decision 232). GPMC writes
# Do not allow replacing as 1 and Replace as 2, the reverse of MS-GPSB 2.2.7 and 2.2.9's prose
# (probe-sec-05 and -06, checked in GPMC's Properties).
$script:SettingObjectSections = @('Registry Keys', 'File Security')
# The registry roots GPMC writes a key under, spelled as it writes them (probe-sec-06).
$script:SettingKeyRoots = @('MACHINE\', 'USERS\', 'CLASSES_ROOT\')

# A service's access list in the security descriptor codec's canonical spelling, so two spellings of
# one access list compare equal (decision 120 item 7, closing PRD-0005 decision 5's note). No domain
# SID: the list applies on the client, and a domain alias compares as written.
$script:SettingSddlKey = {
    [CmdletBinding()]
    param ([string]$Sddl)

    Set-SecurityDescriptor -SecurityDescriptor (Get-SecurityDescriptor -Text $Sddl)
}
$script:SettingPreamble = @('Unicode', 'Version')
$script:SettingSections = @(
    'System Access'
    'Kerberos Policy'
    'Event Audit'
    'Registry Values'
    'Privilege Rights'
    'Group Membership'
    'Service General Setting'
    'Application Log'
    'Security Log'
    'System Log'
    'Registry Keys'
    'File Security'
)
# The schema's section order, in which import lists sections (project decision 44) and plan its drift.
# The event logs come before services and the two protected-object sections after, as GPMC's tree
# lists them (decision 232).
$script:SettingDriftOrder = @(
    'System Access'
    'Kerberos Policy'
    'Event Audit'
    'Privilege Rights'
    'Group Membership'
    'Registry Values'
    'Application Log'
    'Security Log'
    'System Log'
    'Service General Setting'
    'Registry Keys'
    'File Security'
)

# Import's reason for a dead SID, which plan's drift item carries as well (project decision 49).
$script:SettingDeadSidReason = {
    [CmdletBinding()]
    param ([string]$Sid)

    "$Sid resolves to no account; apply removes it"
}

# One principal: a SID with its name, or a bare name with no SID.
$script:SettingPrincipal = {
    [CmdletBinding()]
    param ([object]$Sid, [object]$Name)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.Principal'
        Sid        = $Sid
        Name       = $Name
    }
}

# What a principal is compared by: its SID, or its bare name ignoring case.
$script:SettingPrincipalId = {
    [CmdletBinding()]
    param ([object]$Principal)

    if ([string]::IsNullOrEmpty($Principal.Sid)) {
        'name:' + $Principal.Name.ToLowerInvariant()
    } else {
        'sid:' + $Principal.Sid.ToUpperInvariant()
    }
}

# How a principal is written in the file: '*SID', or the bare name.
$script:SettingPrincipalText = {
    [CmdletBinding()]
    param ([object]$Principal)

    if ([string]::IsNullOrEmpty($Principal.Sid)) {
        $Principal.Name
    } else {
        '*' + $Principal.Sid
    }
}

# The section name as this layer spells it, or $null when the section is not supported.
$script:SettingSectionName = {
    [CmdletBinding()]
    param ([string]$Name)

    $found = $null

    foreach ($known in $script:SettingSections) {
        if ($script:SettingCompare.Equals($known, $Name)) {
            $found = $known
        }
    }

    $found
}

# Every principal a setting names, its group included.
$script:SettingPrincipals = {
    [CmdletBinding()]
    param ([object]$Setting)

    if ($Setting.Kind -in 'PrincipalList', 'GroupMembership') {
        $Setting.Value
    }

    if ($null -ne $Setting.Group) {
        $Setting.Group
    }
}

# Every SID a GPO definition's security template declares as a principal, for plan's lookup (ADR-0009
# rules 4 and 8): a user right's holders, and each restricted group with its members and memberOf
# entries, the sections $script:SettingPrincipals reads. Read leniently and each SID once, since
# load refuses what is malformed.
$script:SecurityTemplateDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $computer = $Content['computer']
    $template = if ($computer -is $map) { $computer['securityTemplate'] } else { $null }
    $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $items = [List[object]]::new()

    if ($template -is $map) {
        $rights = $template['privilegeRights']

        if ($rights -is $map) {
            foreach ($holders in @($rights.get_Values())) {
                $items.AddRange([object[]]@($holders))
            }
        }

        foreach ($entry in @($template['groupMembership'])) {
            if ($entry -is $map) {
                $items.Add($entry['group'])
                $items.AddRange([object[]]@($entry['members']))
                $items.AddRange([object[]]@($entry['memberOf']))
            }
        }
    }

    foreach ($item in $items) {
        $sid = if ($item -is $map) { $item['sid'] } else { $null }

        if ($sid -is [string] -and $sid -match $script:SettingSidPattern -and $seen.Add($sid)) {
            $sid.ToUpperInvariant()
        }
    }
}

# A Registry Values type 7 list: bare commas separate items, and a quoted '","' is a literal comma
# (probe-sec-03). Quotes are syntax only; an odd number of them is not a list.
$script:SettingMultiString = {
    [CmdletBinding()]
    param ([string]$Text, [string]$Key, [string]$Category)

    $items = [List[string]]::new()
    $current = [System.Text.StringBuilder]::new()
    $quoted = $false

    foreach ($character in $Text.ToCharArray()) {
        if ($character -eq '"') {
            $quoted = -not $quoted
        } elseif ($character -eq ',' -and -not $quoted) {
            $items.Add($current.ToString())
            $null = $current.Clear()
        } else {
            $null = $current.Append($character)
        }
    }

    if ($quoted) {
        $errorText = "Registry Values '$Key' type 7 data has an unclosed double quote"
        throw [GpoHammerException]::new($errorText, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
    }

    if ($Text.Length -gt 0) {
        $items.Add($current.ToString())
    }

    Write-Output -InputObject ([string[]]$items.ToArray()) -NoEnumerate
}

# The caller's SID-to-name map as one case-insensitive dictionary. A generic Dictionary passed as an
# IDictionary offers no callable Contains() in PowerShell, so lookups go through this copy only.
$script:SettingNameMap = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Names)

    $map = [Dictionary[string, object]]::new($script:SettingCompare)

    foreach ($entry in $Names.GetEnumerator()) {
        $map[[string]$entry.Key] = $entry.Value
    }

    Write-Output -InputObject $map -NoEnumerate
}

# A list's principals with their names from the map. A SID the map names $null or '' is dead: left
# out and reported (ADR-0009 rule 7). A SID missing from the map is a refusal.
$script:SettingResolve = {
    [CmdletBinding()]
    param ([string]$Text, [System.Collections.IDictionary]$Names, [string]$Category)

    $alive = [List[object]]::new()
    $dead = [List[string]]::new()

    foreach ($principal in Get-Principal -Text $Text -Category $Category) {
        if ([string]::IsNullOrEmpty($principal.Sid)) {
            $alive.Add($principal)
        } elseif (-not $Names.ContainsKey($principal.Sid)) {
            $errorText = "No name lookup result for $($principal.Sid)"
            throw [GpoHammerException]::new(
                $errorText, 'Precondition', $script:SettingAdr, 'sec.name-lookup', $null)
        } elseif ([string]::IsNullOrEmpty($Names[$principal.Sid])) {
            $dead.Add($principal.Sid)
        } else {
            $alive.Add((& $script:SettingPrincipal -Sid $principal.Sid -Name $Names[$principal.Sid]))
        }
    }

    [pscustomobject]@{
        Principal = @($alive.ToArray())
        DeadSid   = [string[]]$dead.ToArray()
    }
}

# One typed setting. Identity is what two settings are matched by: section and key, or section,
# group and relation, compared ignoring case.
$script:SettingNew = {
    [CmdletBinding()]
    param ([hashtable]$Part)

    $setting = [ordered]@{
        PSTypeName   = 'GpoHammer.SecurityTemplateSetting'
        Section      = $Part.Section
        Kind         = $Part.Kind
        Key          = $Part.Key
        Identity     = $null
        Group        = $Part['Group']
        Relation     = $Part['Relation']
        RegistryType = $Part['RegistryType']
        Value        = $Part.Value
        DeadSid      = [string[]]@()
        DeadGroup    = [bool]$Part['DeadGroup']
        Line         = $Part.Line
    }

    if ($Part.ContainsKey('DeadSid')) {
        $setting.DeadSid = [string[]]@($Part.DeadSid)
    }

    $setting.Identity = if ($Part.Kind -eq 'GroupMembership') {
        ($Part.Section + '|' + (& $script:SettingPrincipalId -Principal $Part.Group) + '|' + $Part.Relation)
    } else {
        $Part.Section + '|' + $Part.Key
    }

    $setting.Identity = $setting.Identity.ToLowerInvariant()
    [pscustomobject]$setting
}

# One line of one section as a typed setting (Get-SecurityTemplateSetting's Line set).
$script:SettingRead = {
    [CmdletBinding()]
    param ([string]$Section, [object]$Line, [System.Collections.IDictionary]$Names, [string]$Category)

    $name = & $script:SettingSectionName -Name $Section

    if ($null -eq $name) {
        $text = "Security template section '$Section' is not supported: only these sections are: " +
        "$($script:SettingSections -join ', ')"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.section', $null)
    }

    if ($name -in $script:SettingObjectSections) {
        & $script:SettingObject -Section $name -Line $Line -Category $Category
    } elseif ($name -eq 'Service General Setting') {
        if ($Line.Kind -ne 'Entry' -or $Line.Value -notmatch $script:SettingServicePattern) {
            $text = "Service entry '$($Line.Raw)' is not the captured shape '`"Name`",mode,`"SDDL`"'"
            throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
        }

        $service = $Matches['name']
        $mode = [int]$Matches['mode']
        $sddl = $Matches['sddl']

        if ($mode -lt 2 -or $mode -gt 4) {
            $text = "Service '$service' start mode $mode is not 2, 3 or 4 (MS-GPSB 2.2.8)"
            throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.value-range', $null)
        }

        # The codec refuses an access list outside its grammar (decision 120 item 7).
        $null = Get-SecurityDescriptor -Text $sddl

        & $script:SettingNew -Part @{
            Section = $name
            Kind    = 'Service'
            Key     = $service
            Value   = [pscustomobject]@{ StartMode = $mode; Sddl = $sddl }
            Line    = $Line
        }
    } elseif ($Line.Kind -ne 'Setting') {
        $text = "Line '$($Line.Raw)' in [$name] is not 'key = value'"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
    } elseif ($name -eq 'Registry Values') {
        & $script:SettingRegistry -Line $Line -Category $Category
    } elseif ($name -eq 'Privilege Rights') {
        if ($script:SettingKeys.privilegeRights -notcontains $Line.Key) {
            $text = "User right '$($Line.Key)' is not one of the 45 GPMC offers"
            throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.user-right', $null)
        }

        $resolved = & $script:SettingResolve -Text $Line.Value -Names $Names -Category $Category

        & $script:SettingNew -Part @{
            Section = $name
            Kind    = 'PrincipalList'
            Key     = $Line.Key
            Value   = $resolved.Principal
            DeadSid = $resolved.DeadSid
            Line    = $Line
        }
    } elseif ($name -eq 'Group Membership') {
        if ($Line.Key -notmatch $script:SettingGroupPattern) {
            $text = "Group Membership key '$($Line.Key)' is not '<group>__Members' or '<group>__Memberof'"
            throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
        }

        $relation = if ($Matches['relation'] -eq 'Members') { 'Members' } else { 'Memberof' }
        $group = & $script:SettingResolve -Text $Matches['group'] -Names $Names -Category $Category
        $groupDead = @($group.Principal).Count -eq 0 -and @($group.DeadSid).Count -eq 1

        if (-not $groupDead -and (@($group.Principal).Count -ne 1 -or @($group.DeadSid).Count -ne 0)) {
            $text = "Group Membership key '$($Line.Key)' does not name exactly one group"
            throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
        }

        $resolved = & $script:SettingResolve -Text $Line.Value -Names $Names -Category $Category
        $part = @{
            Section  = $name
            Kind     = 'GroupMembership'
            Key      = $Line.Key
            Group    = $null
            Relation = $relation
            Value    = $resolved.Principal
            DeadSid  = $resolved.DeadSid
            Line     = $Line
        }

        # A dead group: the whole line goes, so its own SID is the one cleanup (project decision 57).
        if ($groupDead) {
            $part.Group = & $script:SettingPrincipal -Sid $group.DeadSid[0] -Name $null
            $part.DeadSid = $group.DeadSid
            $part.DeadGroup = $true
        } else {
            $part.Group = @($group.Principal)[0]
        }

        & $script:SettingNew -Part $part
    } elseif ($script:SettingKeys.string.PSObject.Properties.Name -contains $name -and
        @($script:SettingKeys.string.$name) -contains $Line.Key) {
        & $script:SettingText -Section $name -Line $Line -Category $Category
    } else {
        & $script:SettingInteger -Section $name -Line $Line -Category $Category
    }
}

# A Registry Values line: 'MACHINE\...=type,data' with type 1, 3 (captured shape), 4 or 7.
$script:SettingRegistry = {
    [CmdletBinding()]
    param ([object]$Line, [string]$Category)

    $key = $Line.Key
    $value = $Line.Value

    if (-not $key.StartsWith('MACHINE\', [StringComparison]::OrdinalIgnoreCase)) {
        $text = "Registry Values key '$key' is not under MACHINE\"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.registry-path', $null)
    }

    $comma = $value.IndexOf(',')

    if ($comma -lt 1 -or $value.Substring(0, $comma) -notmatch '^\d+$') {
        $text = "Registry Values '$key' value '$value' is not 'type,data'"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
    }

    $type = [int]$value.Substring(0, $comma)
    $data = $value.Substring($comma + 1)
    $number = [uint64]0

    $typed = switch ($type) {
        1 {
            if ($data -notmatch '^"(?<text>[^"]*)"$') {
                $text = "Registry Values '$key' type 1 data $data is not one quoted string"
                throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
            }

            $Matches['text']
        }
        3 {
            if ($data -notmatch '^\d+$') {
                $text = "Registry Values '$key' type 3 data '$data' is not the captured shape (digits)"
                throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
            }

            $data
        }
        4 {
            if ($data -notmatch '^\d+$' -or -not [uint64]::TryParse($data, [ref]$number) -or
                $number -gt [uint32]::MaxValue) {
                $text = "Registry Values '$key' type 4 data '$data' is not a 32-bit number"
                throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.value-range', $null)
            }

            [uint32]$number
        }
        7 {
            , (& $script:SettingMultiString -Text $data -Key $key -Category $Category)
        }
        default {
            $text = "Registry Values '$key' type $type is not supported: no GPMC capture shows it"
            throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.registry-type', $null)
        }
    }

    & $script:SettingNew -Part @{
        Section      = 'Registry Values'
        Kind         = 'RegistryValue'
        Key          = $key
        RegistryType = $type
        Value        = $typed
        Line         = $Line
    }
}

# A Registry Keys or File Security line: '"path",mode,"SDDL"', quoted throughout as GPMC writes it
# (probe-sec-05, -06). Mode 0 propagate, 1 do not allow replacing, 2 replace. A key is under one of
# the roots GPMC writes; the access list must be one the security descriptor codec reads.
$script:SettingObject = {
    [CmdletBinding()]
    param ([string]$Section, [object]$Line, [string]$Category)

    if ($Line.Kind -ne 'Entry' -or $Line.Value -notmatch $script:SettingServicePattern) {
        $text = "[$Section] entry '$($Line.Raw)' is not the captured shape '`"path`",mode,`"SDDL`"'"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
    }

    $objectPath = $Matches['name']
    $propagation = [int]$Matches['mode']
    $objectSddl = $Matches['sddl']

    if ($propagation -gt 2) {
        $text = "[$Section] '$objectPath' mode $propagation is not 0, 1 or 2 (MS-GPSB 2.2.7, 2.2.9)"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.value-range', $null)
    }

    $rooted = @($script:SettingKeyRoots | Where-Object -FilterScript {
            $objectPath.StartsWith($_, [StringComparison]::Ordinal) -or
            $objectPath -ceq $_.TrimEnd('\')
        })

    if ($Section -eq 'Registry Keys' -and $rooted.Count -eq 0) {
        $text = "Registry Keys '$objectPath' is not under MACHINE\, USERS\ or CLASSES_ROOT\"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.registry-path', $null)
    }

    if ($objectSddl.Length -eq 0) {
        $text = "[$Section] '$objectPath' has no access list: no capture shows one empty"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.empty-access-list', $null)
    }

    # The codec refuses an access list outside its grammar (decision 120 item 7).
    $null = Get-SecurityDescriptor -Text $objectSddl

    & $script:SettingNew -Part @{
        Section = $Section
        Kind    = 'ObjectSecurity'
        Key     = $objectPath
        Value   = [pscustomobject]@{ Propagation = $propagation; Sddl = $objectSddl }
        Line    = $Line
    }
}

# A text key's line in an integer section (System Access's two local account names): GPMC writes the
# value in double quotes (probe-sec-08), so an unquoted, empty or numeric value is refused.
$script:SettingText = {
    [CmdletBinding()]
    param ([string]$Section, [object]$Line, [string]$Category)

    if ($Line.Value -notmatch '^"([^"]+)"$') {
        $text = "[$Section] key '$($Line.Key)' value '$($Line.Value)' is not text in double quotes"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
    }

    & $script:SettingNew -Part @{
        Section = $Section
        Kind    = 'Text'
        Key     = $Line.Key
        Value   = $Matches[1]
        Line    = $Line
    }
}

# An integer section line: System Access, Kerberos Policy, Event Audit or an event log, keys from
# MS-GPSB 2.2.
$script:SettingInteger = {
    [CmdletBinding()]
    param ([string]$Section, [object]$Line, [string]$Category)

    $key = $Line.Key
    $value = $Line.Value
    if (@($script:SettingKeys.integer.$Section) -notcontains $key) {
        $text = "[$Section] key '$key' is not one MS-GPSB 2.2 lists"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.integer-key', $null)
    }

    $number = [long]0

    if ($value -notmatch '^-?\d+$' -or -not [long]::TryParse($value, [ref]$number)) {
        $text = "[$Section] key '$key' value '$value' is not an integer"
        throw [GpoHammerException]::new($text, $Category, $script:SettingAdr, 'sec.value-range', $null)
    }

    & $script:SettingNew -Part @{
        Section = $Section
        Kind    = 'Integer'
        Key     = $key
        Value   = $number
        Line    = $Line
    }
}

# The declared settings of one section the template does not hold yet, in declaration order, each
# marked used. A restricted group's Memberof comes before its Members (PRD-0005 decision 4).
$script:SettingAppend = {
    [CmdletBinding()]
    param ([object[]]$Order, [string]$Section, [HashSet[string]]$Used)

    $groups = [List[string]]::new()
    $pending = @($Order | Where-Object -FilterScript {
            $script:SettingCompare.Equals($_.Section, $Section) -and -not $Used.Contains($_.Identity)
        })

    foreach ($item in $pending) {
        $null = $Used.Add($item.Identity)

        if ($item.Kind -eq 'GroupMembership') {
            $groupId = & $script:SettingPrincipalId -Principal $item.Group

            if (-not $groups.Contains($groupId)) {
                $groups.Add($groupId)
            }
        }
    }

    $groupRank = {
        if ($_.Kind -eq 'GroupMembership') {
            $groups.IndexOf((& $script:SettingPrincipalId -Principal $_.Group))
        } else {
            0
        }
    }
    $relationRank = { if ($_.Relation -eq 'Memberof') { 0 } else { 1 } }

    $pending | Sort-Object -Stable -Property @(
        @{ Expression = $groupRank }
        @{ Expression = $relationRank }
    )
}


function Get-Principal {
    <#
        .SYNOPSIS
            Lists the principals a security template, or one principal list, names.

        .DESCRIPTION
            Template set: every distinct SID named by the template's Privilege Rights values and
            Group Membership keys and values, each as a GpoHammer.Principal with no name. These are
            the SIDs an adapter must look up before Get-SecurityTemplateSetting can read the
            template (ADR-0009 rule 8).

            Text set: one principal per item of a list as the file writes it. '*S-1-...' is a SID;
            any other item is a bare name, kept verbatim (ADR-0009 rule 5). Empty items carry
            nothing and are skipped (rule 1). An item that starts with '*' but is not a SID is a
            refusal.

        .PARAMETER SecurityTemplate
            A decoded security template.

        .PARAMETER Text
            One list as the file writes it, for example ',,*S-1-5-114,*S-1-5-32-546'.

        .PARAMETER Category
            The refusal category: Precondition when reading a file, Schema for a declaration.

        .EXAMPLE
            $sids = @(Get-Principal -SecurityTemplate $template | ForEach-Object -MemberName Sid)

            Returns the SIDs to look up.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Template')]
    [OutputType('GpoHammer.Principal')]
    param (
        # A decoded security template.
        [Parameter(Mandatory, ParameterSetName = 'Template')]
        [PSTypeName('GpoHammer.SecurityTemplate')]
        [object]$SecurityTemplate,

        # One list as the file writes it.
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [AllowEmptyString()]
        [string]$Text,

        # The refusal category.
        [Parameter(ParameterSetName = 'Text')]
        [ValidateSet('Precondition', 'Schema')]
        [string]$Category = 'Precondition'
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Text') {
            foreach ($item in $Text.Split(',')) {
                $token = $item.Trim()

                if ($token.StartsWith('*')) {
                    $sid = $token.Substring(1)

                    if ($sid -notmatch $script:SettingSidPattern) {
                        $failure = "'$token' starts with '*' but is not a SID"
                        throw [GpoHammerException]::new(
                            $failure, $Category, $script:SettingAdr, 'sec.entry-shape', $null)
                    }

                    & $script:SettingPrincipal -Sid $sid.ToUpperInvariant() -Name $null
                } elseif ($token.Length -gt 0) {
                    & $script:SettingPrincipal -Sid $null -Name $token
                }
            }
        } else {
            $seen = [HashSet[string]]::new($script:SettingCompare)

            foreach ($section in $SecurityTemplate.Section) {
                $name = & $script:SettingSectionName -Name $section.Name

                if ($name -in 'Privilege Rights', 'Group Membership') {
                    foreach ($line in @($section.Line | Where-Object -FilterScript { $_.Kind -eq 'Setting' })) {
                        $texts = @($line.Value)

                        if ($name -eq 'Group Membership' -and $line.Key -match $script:SettingGroupPattern) {
                            $texts += $Matches['group']
                        }

                        foreach ($listText in $texts) {
                            foreach ($principal in Get-Principal -Text $listText) {
                                if (-not [string]::IsNullOrEmpty($principal.Sid) -and $seen.Add($principal.Sid)) {
                                    $principal
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}


function New-Principal {
    <#
        .SYNOPSIS
            Builds a declared principal: a SID with its name, or a bare name.

        .DESCRIPTION
            A declared SID always carries its name, in the spelling GPMC shows
            ('CONTOSO\Domain Admins'), because the name is what review reads and what plan checks against
            the directory (ADR-0009 rule 4). A bare name ('Administrator') is written to the file
            verbatim and resolved by each client (rule 5). It cannot start with '*', contain a comma
            or have surrounding spaces, all of which the file would read differently.

        .PARAMETER Sid
            The principal's SID, or nothing for a bare name.

        .PARAMETER Name
            The name: checked against the directory for a SID, written verbatim for a bare name.

        .EXAMPLE
            $admins = New-Principal -Sid 'S-1-5-32-544' -Name 'BUILTIN\Administrators'

            Returns the principal.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.Principal')]
    param (
        # The principal's SID.
        [Parameter()]
        [AllowEmptyString()]
        [string]$Sid = '',

        # The principal's name.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Name
    )

    process {
        if ($Sid.Length -gt 0) {
            if ($Sid -notmatch $script:SettingSidPattern) {
                $text = "Principal '$Sid' is not a SID"
                throw [GpoHammerException]::new($text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
            }

            if ($Name.Trim().Length -eq 0) {
                $text = "Principal $Sid has no name; a declared SID carries the name GPMC shows for it"
                throw [GpoHammerException]::new($text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
            }

            & $script:SettingPrincipal -Sid $Sid.ToUpperInvariant() -Name $Name
        } elseif ($Name.Length -eq 0 -or $Name.StartsWith('*') -or $Name.Contains(',') -or
            $Name -ne $Name.Trim()) {
            $text = "Bare principal name '$Name' cannot be written: it is empty, starts with '*', contains " +
            'a comma or has surrounding spaces'
            throw [GpoHammerException]::new($text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
        } else {
            & $script:SettingPrincipal -Sid $null -Name $Name
        }
    }
}


function Get-SecurityTemplateSetting {
    <#
        .SYNOPSIS
            Reads security template lines as typed settings.

        .DESCRIPTION
            Template set: one GpoHammer.SecurityTemplateSetting per non-blank line of every
            supported section, in file order. The [Unicode] and [Version] preamble is skipped. The
            caller passes the name of every SID the template names (Get-Principal lists them); a
            SID missing from the map is a refusal listing all of them. The same setting twice is a
            refusal.

            Line set: one line of one section. New-SecurityTemplateSetting reads every line it
            writes through here.

            Kinds and values (ADR-0009, PRD-0005 decisions 3 and 5):
              Integer         System Access, Kerberos Policy, Event Audit and the three event logs;
                              keys on MS-GPSB's lists.
              PrincipalList   Privilege Rights; a right on MS-GPSB's list; Value is its principals.
              GroupMembership '<group>__Members' / '__Memberof'; Group, Relation, Value principals.
              RegistryValue   'MACHINE\...=type,data'. RegistryType 1 (a quoted string), 3 (digits,
                              the captured shape), 4 (a 32-bit number) or 7 (a list).
              Service         '"Name",mode,"SDDL"'; Value has StartMode (2, 3, 4) and Sddl (text).
              ObjectSecurity  Registry Keys and File Security, '"path",mode,"SDDL"'; Value has
                              Propagation (0 propagate, 1 do not allow replacing, 2 replace) and
                              Sddl (text, never empty).

            Keys and section names match ignoring case. A SID the map names $null or '' is a dead
            SID: left out of Value and listed in DeadSid (ADR-0009 rule 7). A dead SID as a
            restricted group's own key makes the whole line a cleanup (project decision 57):
            DeadGroup is set, Group is the SID with no name, and DeadSid holds that SID alone.

        .PARAMETER SecurityTemplate
            A decoded security template.

        .PARAMETER Section
            The section the line belongs to.

        .PARAMETER Line
            One GpoHammer.SecurityTemplateLine.

        .PARAMETER NtAccountName
            SID to name, from the adapter: the name GPMC shows, or $null for a dead SID.

        .PARAMETER Category
            The refusal category: Precondition when reading a file, Schema for a declaration.

        .EXAMPLE
            $names = @{ 'S-1-5-32-544' = 'BUILTIN\Administrators' }
            $settings = Get-SecurityTemplateSetting -SecurityTemplate $template -NtAccountName $names

            Returns the template's settings.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Template')]
    [OutputType('GpoHammer.SecurityTemplateSetting')]
    param (
        # A decoded security template.
        [Parameter(Mandatory, ParameterSetName = 'Template')]
        [PSTypeName('GpoHammer.SecurityTemplate')]
        [object]$SecurityTemplate,

        # The section the line belongs to.
        [Parameter(Mandatory, ParameterSetName = 'Line')]
        [ValidateNotNullOrEmpty()]
        [string]$Section,

        # One line.
        [Parameter(Mandatory, ParameterSetName = 'Line')]
        [PSTypeName('GpoHammer.SecurityTemplateLine')]
        [object]$Line,

        # SID to name, from the adapter.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName,

        # The refusal category.
        [Parameter(ParameterSetName = 'Line')]
        [ValidateSet('Precondition', 'Schema')]
        [string]$Category = 'Precondition'
    )

    process {
        $names = & $script:SettingNameMap -Names $NtAccountName

        if ($PSCmdlet.ParameterSetName -eq 'Line') {
            & $script:SettingRead -Section $Section -Line $Line -Names $names -Category $Category
        } else {
            $missing = @(Get-Principal -SecurityTemplate $SecurityTemplate | Where-Object -FilterScript {
                    -not $names.ContainsKey($_.Sid)
                } | ForEach-Object -MemberName Sid)

            if ($missing.Count -gt 0) {
                $text = "No name lookup result for $($missing -join ', ')"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:SettingAdr, 'sec.name-lookup', $null)
            }

            $seen = [HashSet[string]]::new($script:SettingCompare)

            foreach ($item in $SecurityTemplate.Section) {
                if ($item.Name -notin $script:SettingPreamble) {
                    foreach ($itemLine in @($item.Line | Where-Object -FilterScript { $_.Kind -ne 'Blank' })) {
                        $readArgs = @{
                            Section  = $item.Name
                            Line     = $itemLine
                            Names    = $names
                            Category = 'Precondition'
                        }
                        $setting = & $script:SettingRead @readArgs

                        if (-not $seen.Add($setting.Identity)) {
                            $text = "Security template setting '$($setting.Key)' appears twice in " +
                            "[$($setting.Section)]"
                            throw [GpoHammerException]::new(
                                $text, 'Precondition', $script:SettingAdr, 'sec.duplicate', $null)
                        }

                        $setting
                    }
                }
            }
        }
    }
}


function New-SecurityTemplateSetting {
    <#
        .SYNOPSIS
            Builds a security template setting from declared values, in this layer's spelling.

        .DESCRIPTION
            Writes the line the setting would have (PRD-0005 decision 4), then reads it back through
            Get-SecurityTemplateSetting, so a declared setting is judged by exactly the rules a file
            is. Refusals carry Category Schema: they are declaration errors.

            Spelling: 'Key = value' ('Key =' for an empty list); 'Key=type,data' in Registry Values,
            type 1 quoted, type 7 items joined by commas with a literal comma written '","'. A value
            the file cannot hold (a double quote in a type 1 or 7 value, a service name or an SDDL)
            is refused. A principal is '*SID', or its bare name.

            Setting set: rewrites an existing setting in this spelling, for example a line read
            from a file that held a dead SID or empty items.

        .PARAMETER Section
            System Access, Kerberos Policy, Event Audit, Application Log, Security Log or System Log.

        .PARAMETER Key
            The integer setting's key.

        .PARAMETER Integer
            The integer setting's value.

        .PARAMETER TextValue
            The text setting's value (System Access's NewAdministratorName or NewGuestName), written in
            double quotes as GPMC writes it; a double quote in it is refused.

        .PARAMETER Right
            The user right, for example SeBackupPrivilege.

        .PARAMETER Group
            The restricted group, a GpoHammer.Principal.

        .PARAMETER Relation
            Members (the group's members) or Memberof (the groups it belongs to).

        .PARAMETER Principal
            The right's or relation's principals, from New-Principal, in the order to write them.

        .PARAMETER RegistryKey
            The full value name, starting MACHINE\.

        .PARAMETER RegistryType
            1, 3, 4 or 7.

        .PARAMETER RegistryData
            A string (1), a digit string (3), a number (4) or a list of strings (7).

        .PARAMETER Service
            The service name, for example Spooler.

        .PARAMETER StartMode
            2 automatic, 3 manual, 4 disabled.

        .PARAMETER Sddl
            The service's access list as SDDL text, or empty; a protected file's or key's, never
            empty.

        .PARAMETER FileSecurity
            The protected file or folder, as GPMC writes it, for example %SystemRoot%\Temp.

        .PARAMETER RegistryKeySecurity
            The protected registry key, under MACHINE\, USERS\ or CLASSES_ROOT\.

        .PARAMETER Propagation
            0 propagate, 1 do not allow replacing, 2 replace (as GPMC writes them).

        .PARAMETER Setting
            An existing GpoHammer.SecurityTemplateSetting to rewrite.

        .EXAMPLE
            $right = New-SecurityTemplateSetting -Right 'SeBackupPrivilege' -Principal @($admins)

            Returns the setting, whose Line.Raw is 'SeBackupPrivilege = *S-1-5-32-544'.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'Integer')]
    [OutputType('GpoHammer.SecurityTemplateSetting')]
    param (
        # An integer section.
        [Parameter(Mandatory, ParameterSetName = 'Integer')]
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [ValidateSet('System Access', 'Kerberos Policy', 'Event Audit',
            'Application Log', 'Security Log', 'System Log')]
        [string]$Section,

        # The integer setting's key.
        [Parameter(Mandatory, ParameterSetName = 'Integer')]
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [ValidateNotNullOrEmpty()]
        [string]$Key,

        # The integer setting's value.
        [Parameter(Mandatory, ParameterSetName = 'Integer')]
        [long]$Integer,

        # The text setting's value, written in double quotes.
        [Parameter(Mandatory, ParameterSetName = 'Text')]
        [ValidateNotNullOrEmpty()]
        [string]$TextValue,

        # The user right.
        [Parameter(Mandatory, ParameterSetName = 'Right')]
        [ValidateNotNullOrEmpty()]
        [string]$Right,

        # The restricted group.
        [Parameter(Mandatory, ParameterSetName = 'Group')]
        [PSTypeName('GpoHammer.Principal')]
        [object]$Group,

        # Members or Memberof.
        [Parameter(Mandatory, ParameterSetName = 'Group')]
        [ValidateSet('Members', 'Memberof')]
        [string]$Relation,

        # The principals, in the order to write them.
        [Parameter(Mandatory, ParameterSetName = 'Right')]
        [Parameter(Mandatory, ParameterSetName = 'Group')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.Principal')]
        [object[]]$Principal,

        # The full value name, starting MACHINE\.
        [Parameter(Mandatory, ParameterSetName = 'Registry')]
        [ValidateNotNullOrEmpty()]
        [string]$RegistryKey,

        # 1, 3, 4 or 7.
        [Parameter(Mandatory, ParameterSetName = 'Registry')]
        [int]$RegistryType,

        # The value's data.
        [Parameter(Mandatory, ParameterSetName = 'Registry')]
        [AllowNull()]
        [AllowEmptyString()]
        [AllowEmptyCollection()]
        [object]$RegistryData,

        # The service name.
        [Parameter(Mandatory, ParameterSetName = 'Service')]
        [ValidateNotNullOrEmpty()]
        [string]$Service,

        # 2 automatic, 3 manual, 4 disabled.
        [Parameter(Mandatory, ParameterSetName = 'Service')]
        [int]$StartMode,

        # The access list as SDDL text.
        [Parameter(Mandatory, ParameterSetName = 'Service')]
        [Parameter(Mandatory, ParameterSetName = 'File')]
        [Parameter(Mandatory, ParameterSetName = 'Key')]
        [AllowEmptyString()]
        [string]$Sddl,

        # The protected file or folder.
        [Parameter(Mandatory, ParameterSetName = 'File')]
        [ValidateNotNullOrEmpty()]
        [string]$FileSecurity,

        # The protected registry key.
        [Parameter(Mandatory, ParameterSetName = 'Key')]
        [ValidateNotNullOrEmpty()]
        [string]$RegistryKeySecurity,

        # 0 propagate, 1 do not allow replacing, 2 replace.
        [Parameter(Mandatory, ParameterSetName = 'File')]
        [Parameter(Mandatory, ParameterSetName = 'Key')]
        [int]$Propagation,

        # An existing setting to rewrite.
        [Parameter(Mandatory, ParameterSetName = 'Setting')]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object]$Setting
    )

    process {
        $named = [List[object]]::new()
        $raw = $null
        $lineSection = $null
        $rebuild = $null

        switch ($PSCmdlet.ParameterSetName) {
            'Setting' {
                $rebuild = switch ($Setting.Kind) {
                    'Integer' {
                        @{ Section = $Setting.Section; Key = $Setting.Key; Integer = $Setting.Value }
                    }
                    'Text' {
                        @{ Section = $Setting.Section; Key = $Setting.Key; TextValue = $Setting.Value }
                    }
                    'PrincipalList' {
                        @{ Right = $Setting.Key; Principal = @($Setting.Value) }
                    }
                    'GroupMembership' {
                        @{ Group = $Setting.Group; Relation = $Setting.Relation; Principal = @($Setting.Value) }
                    }
                    'RegistryValue' {
                        @{
                            RegistryKey  = $Setting.Key
                            RegistryType = $Setting.RegistryType
                            RegistryData = $Setting.Value
                        }
                    }
                    'ObjectSecurity' {
                        $objectKey = if ($Setting.Section -eq 'File Security') {
                            'FileSecurity'
                        } else {
                            'RegistryKeySecurity'
                        }
                        @{
                            $objectKey  = $Setting.Key
                            Propagation = $Setting.Value.Propagation
                            Sddl        = $Setting.Value.Sddl
                        }
                    }
                    default {
                        @{
                            Service   = $Setting.Key
                            StartMode = $Setting.Value.StartMode
                            Sddl      = $Setting.Value.Sddl
                        }
                    }
                }
            }
            { $_ -in 'File', 'Key' } {
                $objectPath = $RegistryKeySecurity
                $lineSection = 'Registry Keys'

                if ($PSCmdlet.ParameterSetName -eq 'File') {
                    $objectPath = $FileSecurity
                    $lineSection = 'File Security'
                }

                if ($objectPath.Contains('"') -or $Sddl.Contains('"')) {
                    $text = "[$lineSection] '$objectPath' cannot be written: its path or SDDL contains a " +
                    'double quote'
                    throw [GpoHammerException]::new(
                        $text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
                }

                $raw = '"' + $objectPath + '",' + $Propagation + ',"' + $Sddl + '"'
            }
            'Integer' {
                $lineSection = $Section
                $raw = "$Key = $Integer"
            }
            'Text' {
                if ($TextValue.Contains('"')) {
                    $message = "[$Section] key '$Key' cannot be written: its value contains a double quote"
                    throw [GpoHammerException]::new(
                        $message, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
                }

                $lineSection = $Section
                $raw = "$Key = " + '"' + $TextValue + '"'
            }
            'Service' {
                if ($Service.Contains('"') -or $Sddl.Contains('"')) {
                    $text = "Service '$Service' cannot be written: its name or SDDL contains a double quote"
                    throw [GpoHammerException]::new(
                        $text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
                }

                $lineSection = 'Service General Setting'
                $raw = '"' + $Service + '",' + $StartMode + ',"' + $Sddl + '"'
            }
            'Registry' {
                $items = @(if ($RegistryType -eq 7) { $RegistryData } else { , $RegistryData }) |
                    ForEach-Object -Process { [string]$_ }

                $quoted = @($items | Where-Object -FilterScript { $_.Contains('"') })

                if ($RegistryType -in 1, 7 -and $quoted.Count -gt 0) {
                    $text = "Registry Values '$RegistryKey' cannot be written: a value contains a double quote"
                    throw [GpoHammerException]::new(
                        $text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
                }

                $data = switch ($RegistryType) {
                    1 { '"' + [string]$RegistryData + '"' }
                    7 { @($items | ForEach-Object -Process { $_.Replace(',', '","') }) -join ',' }
                    default { [string]$RegistryData }
                }

                $lineSection = 'Registry Values'
                $raw = "$RegistryKey=$RegistryType,$data"
            }
            default {
                $keyText = $Right
                $lineSection = 'Privilege Rights'

                if ($PSCmdlet.ParameterSetName -eq 'Group') {
                    $keyText = (& $script:SettingPrincipalText -Principal $Group) + '__' + $Relation
                    $lineSection = 'Group Membership'
                    $named.Add($Group)
                }

                $list = @($Principal | ForEach-Object -Process {
                        $named.Add($_)
                        & $script:SettingPrincipalText -Principal $_
                    }) -join ','
                $raw = if ($list.Length -eq 0) { "$keyText =" } else { "$keyText = $list" }
            }
        }

        if ($null -ne $rebuild) {
            New-SecurityTemplateSetting @rebuild
        } else {
            $names = [Dictionary[string, object]]::new($script:SettingCompare)

            foreach ($item in $named) {
                if (-not [string]::IsNullOrEmpty($item.Sid)) {
                    $names[$item.Sid] = $item.Name
                }
            }

            $built = Get-SecurityTemplateLine -Position 1 -Raw $raw
            & $script:SettingRead -Section $lineSection -Line $built -Names $names -Category 'Schema'
        }
    }
}


function Test-SecurityTemplateSetting {
    <#
        .SYNOPSIS
            Tells whether two settings mean the same thing.

        .DESCRIPTION
            ADR-0009 rule 1: principal lists compare as sets, by SID or by bare name ignoring case.
            Integers compare as numbers; registry values by type and data, a type 7 list in order;
            services by start mode and access list, and protected files and keys by mode and access
            list, an access list by meaning (the security descriptor codec's canonical spelling,
            decision 120 item 7).

            Where both settings name the same SID with different names, the declaration's name is
            out of date: a refusal naming both (rule 4). The settings must be the same setting
            (same Identity).

        .PARAMETER Current
            The setting as the template holds it, with directory names.

        .PARAMETER Desired
            The setting as declared.

        .EXAMPLE
            $same = Test-SecurityTemplateSetting -Current $fromFile -Desired $declared

            Returns $true when nothing needs to change.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        # The setting as the template holds it.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object]$Current,

        # The setting as declared.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object]$Desired
    )

    process {
        if ($Current.Identity -ne $Desired.Identity) {
            $text = "Cannot compare '$($Current.Key)' with '$($Desired.Key)': they are different settings"
            throw [GpoHammerException]::new($text, 'Precondition', $script:SettingAdr, 'sec.guard-compare', $null)
        }

        $directory = [Dictionary[string, string]]::new($script:SettingCompare)

        foreach ($principal in @(& $script:SettingPrincipals -Setting $Current)) {
            if (-not [string]::IsNullOrEmpty($principal.Sid)) {
                $directory[$principal.Sid] = $principal.Name
            }
        }

        foreach ($principal in @(& $script:SettingPrincipals -Setting $Desired)) {
            $known = $null

            $hasSid = -not [string]::IsNullOrEmpty($principal.Sid)

            if ($hasSid -and $directory.TryGetValue($principal.Sid, [ref]$known) -and
                -not $script:SettingCompare.Equals($known, $principal.Name)) {
                $text = "Principal $($principal.Sid) is named '$known', the declaration says '$($principal.Name)'"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:SettingAdr, 'sec.guard-compare', $null)
            }
        }

        switch ($Current.Kind) {
            'RegistryValue' {
                $Current.RegistryType -eq $Desired.RegistryType -and
                (@($Current.Value) -join "`0") -ceq (@($Desired.Value) -join "`0") -and
                @($Current.Value).Count -eq @($Desired.Value).Count
            }
            'Service' {
                $heldKey = & $script:SettingSddlKey -Sddl $Current.Value.Sddl
                $Current.Value.StartMode -eq $Desired.Value.StartMode -and
                $heldKey -ceq (& $script:SettingSddlKey -Sddl $Desired.Value.Sddl)
            }
            'ObjectSecurity' {
                $heldAcl = & $script:SettingSddlKey -Sddl $Current.Value.Sddl
                $Current.Value.Propagation -eq $Desired.Value.Propagation -and
                $heldAcl -ceq (& $script:SettingSddlKey -Sddl $Desired.Value.Sddl)
            }
            'Integer' {
                $Current.Value -eq $Desired.Value
            }
            'Text' {
                [string]::Equals($Current.Value, $Desired.Value, [StringComparison]::Ordinal)
            }
            default {
                $want = [HashSet[string]]::new([string[]]@($Desired.Value | ForEach-Object -Process {
                            & $script:SettingPrincipalId -Principal $_
                        }))
                $have = [string[]]@($Current.Value | ForEach-Object -Process {
                        & $script:SettingPrincipalId -Principal $_
                    })
                $want.SetEquals($have)
            }
        }
    }
}


function New-SecurityTemplate {
    <#
        .SYNOPSIS
            Merges declared settings into a security template.

        .DESCRIPTION
            Returns a GpoHammer.SecurityTemplate for Set-SecurityTemplate. The declared settings
            are the whole of the template's supported content:
              - a line whose setting is declared with the same meaning, and holds no dead SID, keeps
                its exact text (ADR-0009 rule 2);
              - a line whose setting changed is rewritten in place in this layer's spelling;
              - a line whose setting is not declared is removed, and a section left with no
                setting is removed;
              - a declared setting the template lacks is appended to its section, and a section the
                template lacks is appended to the file. A new restricted group writes Memberof
                before Members, as every GPMC file does (PRD-0005 decision 4).
            With no template, the file starts with the [Unicode] and [Version] preamble GPMC writes.

            Every declared SID is checked against the lookup first: missing, dead or renamed is a
            refusal (ADR-0009 rules 4 and 7). The same setting declared twice is a refusal.

        .PARAMETER SecurityTemplate
            The current template, or $null when the GPO has none.

        .PARAMETER Setting
            The declared settings, in declaration order.

        .PARAMETER NtAccountName
            SID to name, from the adapter, for every SID in the template and the declaration.

        .EXAMPLE
            $next = New-SecurityTemplate -SecurityTemplate $current -Setting $declared -NtAccountName $names
            $bytes = Set-SecurityTemplate -Section $next.Section

            Builds the file to write.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.SecurityTemplate')]
    param (
        # The current template, or $null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$SecurityTemplate,

        # The declared settings.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object[]]$Setting,

        # SID to name, from the adapter.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $names = & $script:SettingNameMap -Names $NtAccountName
        $desired = [Dictionary[string, object]]::new($script:SettingCompare)
        $order = [List[object]]::new()

        foreach ($item in $Setting) {
            if ($desired.ContainsKey($item.Identity)) {
                $text = "Security template setting '$($item.Key)' in [$($item.Section)] is declared twice"
                throw [GpoHammerException]::new($text, 'Schema', $script:SettingAdr, 'sec.guard-declare', $null)
            }

            $desired[$item.Identity] = $item
            $order.Add($item)

            foreach ($principal in @(& $script:SettingPrincipals -Setting $item)) {
                if (-not [string]::IsNullOrEmpty($principal.Sid)) {
                    if (-not $names.ContainsKey($principal.Sid)) {
                        $text = "No name lookup result for $($principal.Sid)"
                        throw [GpoHammerException]::new(
                            $text, 'Precondition', $script:SettingAdr, 'sec.name-lookup', $null)
                    }

                    $known = $names[$principal.Sid]

                    if ([string]::IsNullOrEmpty($known)) {
                        $text = "Principal $($principal.Sid) resolves to no account; the declaration " +
                        "still names it '$($principal.Name)'"
                        throw [GpoHammerException]::new(
                            $text, 'Precondition', $script:SettingAdr, 'sec.guard-compare', $null)
                    }

                    if (-not $script:SettingCompare.Equals($known, $principal.Name)) {
                        $text = "Principal $($principal.Sid) is named '$known', the declaration says " +
                        "'$($principal.Name)'"
                        throw [GpoHammerException]::new(
                            $text, 'Precondition', $script:SettingAdr, 'sec.guard-compare', $null)
                    }
                }
            }
        }

        $sections = [List[object]]::new()
        $used = [HashSet[string]]::new($script:SettingCompare)

        if ($null -eq $SecurityTemplate) {
            $sections.Add([pscustomobject]@{ Name = 'Unicode'; Line = @('Unicode=yes') })
            $sections.Add([pscustomobject]@{ Name = 'Version'; Line = @('signature="$CHICAGO$"', 'Revision=1') })
        } else {
            # Read whole first: refuses missing lookups and duplicates before anything is merged.
            $null = @(Get-SecurityTemplateSetting -SecurityTemplate $SecurityTemplate -NtAccountName $names)

            foreach ($section in $SecurityTemplate.Section) {
                if ($section.Name -in $script:SettingPreamble) {
                    $sections.Add([pscustomobject]@{ Name = $section.Name; Line = @($section.Line.Raw) })
                } else {
                    $name = & $script:SettingSectionName -Name $section.Name
                    $lines = [List[string]]::new()
                    $hadSetting = $false

                    foreach ($line in $section.Line) {
                        if ($line.Kind -eq 'Blank') {
                            $lines.Add($line.Raw)
                        } else {
                            $hadSetting = $true
                            $readArgs = @{
                                Section  = $section.Name
                                Line     = $line
                                Names    = $names
                                Category = 'Precondition'
                            }
                            $current = & $script:SettingRead @readArgs
                            $want = $null

                            if ($desired.TryGetValue($current.Identity, [ref]$want)) {
                                $null = $used.Add($current.Identity)
                                $same = Test-SecurityTemplateSetting -Current $current -Desired $want

                                if ($same -and $current.DeadSid.Count -eq 0) {
                                    $lines.Add($line.Raw)
                                } else {
                                    $lines.Add((New-SecurityTemplateSetting -Setting $want).Line.Raw)
                                }
                            }
                        }
                    }

                    $appendArgs = @{ Order = $order.ToArray(); Section = $name; Used = $used }

                    foreach ($added in @(& $script:SettingAppend @appendArgs)) {
                        $lines.Add((New-SecurityTemplateSetting -Setting $added).Line.Raw)
                    }

                    $kept = @($lines | Where-Object -FilterScript { $_.Trim().Length -gt 0 })

                    if (-not $hadSetting -or $kept.Count -gt 0) {
                        $sections.Add([pscustomobject]@{ Name = $section.Name; Line = $lines.ToArray() })
                    }
                }
            }
        }

        $remaining = @($order | Where-Object -FilterScript { -not $used.Contains($_.Identity) })
        $newSections = @($remaining | ForEach-Object -MemberName Section | Select-Object -Unique)

        foreach ($name in $newSections) {
            $appendArgs = @{ Order = $order.ToArray(); Section = $name; Used = $used }
            $lines = @(& $script:SettingAppend @appendArgs | ForEach-Object -Process {
                    (New-SecurityTemplateSetting -Setting $_).Line.Raw
                })
            $sections.Add([pscustomobject]@{ Name = $name; Line = $lines })
        }

        $position = 0
        $built = foreach ($section in $sections) {
            $position++
            $lineNumber = 0
            $sectionLines = @($section.Line | ForEach-Object -Process {
                    $lineNumber++
                    Get-SecurityTemplateLine -Position $lineNumber -Raw $_
                })
            Get-SecurityTemplateSection -Position $position -Name $section.Name -Line $sectionLines
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.SecurityTemplate'
            Path       = ''
            Section    = @($built)
        }
    }
}


function Compare-SecurityTemplateSetting {
    <#
        .SYNOPSIS
            Compares a GPO's security template settings with the declared ones, as drift items.

        .DESCRIPTION
            Emits one GpoHammer.DriftItem (project decision 49), Part computer.securityTemplate (its
            YAML path, decision 54) and Subject '[Section] Key', as import's cleanups name a
            setting, for each setting that differs:
              - Add: declared, but the template does not hold it;
              - Remove: held, but not declared (a definition is total, ADR-0003 rule 11);
              - Change: both, with a different meaning (Test-SecurityTemplateSetting). Current and
                Desired are the two GpoHammer.SecurityTemplateSetting values.
            A held setting with a dead SID is a Change carrying import's reason, one item per dead
            SID in file order, as import lists one cleanup per SID, even at the meaning declared:
            apply rewrites the line without them (ADR-0009 rule 7). A different meaning as well
            shows in those items' Current and Desired, not as one more item. Undeclared, it is a
            plain Remove, with no reason. A restricted group whose own SID is dead (DeadGroup) is a
            Remove carrying the group's dead-SID reason, as import lists it (project decision 57).

            Items come in the schema's section order, then by setting identity (ordinal), so their
            order does not depend on the file's. Settings pair by identity, ignoring case. The same
            setting twice on one side is refused (Category Precondition), as is a declared name
            that is out of date (ADR-0009 rule 4, from Test-SecurityTemplateSetting).

            An empty file is not seen here: settings alone cannot tell it from no file (project
            decision 52).

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The template's settings, from Get-SecurityTemplateSetting.

        .PARAMETER Desired
            The declared settings, from ConvertFrom-GpoDefinition.

        .EXAMPLE
            $compareArgs = @{
                Gpo     = 'prd_comp_example'
                Current = $read
                Desired = $desired.SecurityTemplateSetting
            }
            $drift = Compare-SecurityTemplateSetting @compareArgs

            Returns the GPO's security template drift; nothing when the settings match.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The template's settings.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object[]]$Current,

        # The declared settings.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.SecurityTemplateSetting')]
        [object[]]$Desired
    )

    process {
        $sides = [ordered]@{ current = $Current; desired = $Desired }
        $found = @{}
        # The section's rank, then the identity: both ordinal, the rank two digits.
        $keys = [SortedSet[string]]::new([StringComparer]::Ordinal)

        foreach ($side in $sides.Keys) {
            # Ordinal: an identity is already lower case.
            $found[$side] = [Dictionary[string, object]]::new([StringComparer]::Ordinal)

            foreach ($item in $sides[$side]) {
                if ($found[$side].ContainsKey($item.Identity)) {
                    $text = "Security template setting '$($item.Key)' in [$($item.Section)] appears twice " +
                    "in the $side settings"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:SettingAdr, 'sec.guard-compare', $null)
                }

                $found[$side][$item.Identity] = $item
                $rank = [array]::IndexOf($script:SettingDriftOrder, $item.Section)
                $null = $keys.Add(('{0:D2}' -f $rank) + "|$($item.Identity)")
            }
        }

        foreach ($key in $keys) {
            $identity = $key.Substring($key.IndexOf('|') + 1)
            $held = $null
            $declared = $null
            $null = $found.current.TryGetValue($identity, [ref]$held)
            $null = $found.desired.TryGetValue($identity, [ref]$declared)
            $either = if ($null -eq $held) { $declared } else { $held }
            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = 'computer.securityTemplate'
                Subject    = "[$($either.Section)] $($either.Key)"
                Current    = $held
                Desired    = $declared
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action 'Add'
            } elseif ($null -eq $declared) {
                # A dead restricted group is import's cleanup, so its removal carries the reason.
                $deadArgs = if ($held.DeadGroup) {
                    @{ Cleanup = & $script:SettingDeadSidReason -Sid $held.Group.Sid }
                } else {
                    @{}
                }
                New-DriftItem @itemArgs @deadArgs -Action 'Remove'
            } else {
                $same = Test-SecurityTemplateSetting -Current $held -Desired $declared

                foreach ($sid in $held.DeadSid) {
                    $reason = & $script:SettingDeadSidReason -Sid $sid
                    New-DriftItem @itemArgs -Action 'Change' -Cleanup $reason
                }

                if (-not $same -and $held.DeadSid.Count -eq 0) {
                    New-DriftItem @itemArgs -Action 'Change'
                }
            }
        }
    }
}
