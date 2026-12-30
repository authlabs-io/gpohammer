# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Firewall profiles and the WindowsFirewall key - PRD-0017, decisions 239, 240, 248 and 254.
#
# The firewall owns the whole SOFTWARE\Policies\Microsoft\WindowsFirewall key of a Machine
# Registry.pol (decision 254 item 10): PolicyVersion, the three profiles with their logging, and the
# rules (src/engine/FirewallRule.ps1), the IPsec settings (src/engine/IpsecSettings.ps1) and the
# connection security rules (src/engine/ConnectionSecurityRule.ps1). Anything else there is refused
# by name. The XP-era template's keys below a profile key (except Logging) and StandardProfile are
# not the firewall's: they are read as WindowsFirewall.admx's policies (decision 557).
#
# A profile's words are its declaration, as a definition holds it: an ordered dictionary of the
# settings GPMC's Properties dialog shows, keys in $script:FirewallProfileData.profileSettings order,
# then logging. Each setting is one registry value, except inboundConnections, whose
# blockAllConnections also writes DoNotAllowExceptions (probe-fw-02).

$script:FirewallProfileAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:FirewallProfileData = $script:FirewallRuleStringData
$script:FirewallProfileRoot = 'SOFTWARE\Policies\Microsoft\WindowsFirewall'
$script:FirewallProfileVersionValue = 'PolicyVersion'
$script:FirewallProfileVersion = [int]$script:FirewallProfileData.policyVersion
$script:FirewallProfileRules = 'FirewallRules'
$script:FirewallProfileLogging = 'Logging'
$script:FirewallProfileSizeLimit = 32767
$script:FirewallProfileSwitch = @{ on = 1; off = 0 }
# The one WindowsFirewall.admx policy outside the XP-era profiles (decision 239), under Windows\IPSec.
$script:FirewallIpsecBypass = 'WindowsFirewall:WF_AuthenticatedBypass_Name'

$script:FirewallProfileVersionReason = "is below $($script:FirewallProfileVersion), the version GPMC " +
'writes now; apply raises it'
$script:FirewallProfileMissingReason = "is missing beside firewall settings; apply writes $(
    $script:FirewallProfileVersion)"
$script:FirewallProfileAloneReason = 'is held with no firewall profile or rule; apply removes it'
$script:FirewallProfileBlockAllReason = 'holds DefaultInboundAction 0 beside DoNotAllowExceptions 1, which GPMC ' +
'shows as Block all connections; apply writes DefaultInboundAction 1'
$script:FirewallProfileBlockZeroReason = 'holds DoNotAllowExceptions 0, which GPMC never writes; it overrides ' +
'Block all connections set by a GPO of lower precedence, which wins once apply removes it'
$script:FirewallRuleKeySubject = 'FirewallRules key'
$script:FirewallRuleKeyOnlyReason = 'is a key-only record, which GPMC leaves when the last rule is deleted; ' +
'apply removes it'

# Throws a firewall profile refusal.
$script:FirewallProfileRefuse = {
    [CmdletBinding()]
    param ([Parameter(Mandatory)][string]$Code, [string]$Text, [string]$Category)

    throw [GpoHammerException]::new($Text, $Category, $script:FirewallProfileAdr, $Code, $null)
}

# True for a key of the XP-era template the modern editor never writes (decision 557 item 1): any key
# below a profile key except its Logging subkey, and StandardProfile with every key below it. Its
# policies are ADMX policies; the values directly on a profile key and its Logging are the firewall's.
$script:FirewallXpKey = {
    [CmdletBinding()]
    param ([string]$Key)

    $ignoreCase = [StringComparison]::OrdinalIgnoreCase
    $prefix = $script:FirewallProfileRoot + '\'
    $isXp = $false

    if ($Key.StartsWith($prefix, $ignoreCase)) {
        $parts = $Key.Substring($prefix.Length).Split('\')
        $profileKeys = @($script:FirewallProfileData.profiles.key)
        $isXp = $parts[0] -ieq 'StandardProfile' -or ($profileKeys -contains $parts[0] -and
            $parts.Count -gt 1 -and -not ($parts.Count -eq 2 -and $parts[1] -ieq $script:FirewallProfileLogging))
    }

    $isXp
}

# The records of a Machine Registry.pol the firewall owns (decision 254 item 10): Claimed, under the
# WindowsFirewall key, keys ignoring case, except the XP-era template's (decision 557); Other, the
# rest; both in file order.
$script:FirewallClaim = {
    [CmdletBinding()]
    param ([object[]]$Record)

    $claimed = [List[object]]::new()
    $other = [List[object]]::new()
    $prefix = $script:FirewallProfileRoot + '\'

    foreach ($item in $Record) {
        $ignoreCase = [StringComparison]::OrdinalIgnoreCase
        $owned = ([string]::Equals($item.Key, $script:FirewallProfileRoot, $ignoreCase) -or
            $item.Key.StartsWith($prefix, $ignoreCase)) -and -not (& $script:FirewallXpKey -Key $item.Key)

        if ($owned) {
            $claimed.Add($item)
        } else {
            $other.Add($item)
        }
    }

    [pscustomobject]@{ Claimed = $claimed.ToArray(); Other = $other.ToArray() }
}

# One DWORD value's number, or $null when the data is not four bytes.
$script:FirewallProfileNumber = {
    [CmdletBinding()]
    param ([object]$Record)

    $data = [byte[]]$Record.Data

    if ($Record.Type -eq 4 -and $data.Length -eq 4) {
        [System.BitConverter]::ToUInt32($data, 0)
    }
}

# The firewall records of a Machine Registry.pol, sorted by what reads them: Version (PolicyVersion,
# or $null), VersionRecord, ProfileRecord, RuleRecord, RuleKeyOnly (the key-only FirewallRules
# record GPMC leaves after the last rule, decision 304), IpsecRecord (the root IPsec values and the
# set keys, src/engine/IpsecSettings.ps1), ConsecRecord (ConSecRules) and MainModeRecord
# (MainModeRules, decision 568), in file order. Refused,
# Category Precondition, naming the key and value: a value no probe captured; a Registry.pol
# instruction, or a key alone outside a set key and FirewallRules (decision 276 item 5, decision
# 304); a PolicyVersion that is not a DWORD, or above the newest
# captured (decision 240).
$script:FirewallRead = {
    [CmdletBinding()]
    param ([object[]]$Record)

    $version = $null
    $versionRecord = $null
    $profileRecords = [List[object]]::new()
    $ruleRecords = [List[object]]::new()
    $ruleKeyOnly = [List[object]]::new()
    $ipsecRecords = [List[object]]::new()
    $consecRecords = [List[object]]::new()
    $mainModeRecords = [List[object]]::new()
    $profileKeys = @($script:FirewallProfileData.profiles.key)
    $ipsec = $script:FirewallProfileData.ipsec
    $ipsecRoot = @($ipsec.crlValue) + @($ipsec.globals.value) + @($ipsec.tunnelLists.value)
    $setKeys = @('firstAuthentication', 'secondAuthentication', 'keyExchange', 'dataProtection' |
            ForEach-Object -Process { $ipsec.keys.$_ })

    foreach ($item in $Record) {
        $rest = $item.Key.Substring($script:FirewallProfileRoot.Length).TrimStart('\')
        $parts = @(if ($rest.Length -gt 0) { $rest.Split('\') })
        $named = "Firewall setting '$($item.Key)\$($item.Value)'"
        $first = if ($parts.Count -gt 0) { $parts[0] } else { '' }
        $isSet = $setKeys -contains $first

        $setKeyAlone = $isSet -and $parts.Count -eq 1
        # GPMC's shape (probe-raw-01): no value name, type 0, no data.
        $ruleKeyAlone = $parts.Count -eq 1 -and $first -ieq $script:FirewallProfileRules -and
        $item.Value.Length -eq 0 -and $item.Type -eq 0 -and ([byte[]]$item.Data).Length -eq 0
        $keyAlone = $setKeyAlone -or $ruleKeyAlone

        if ($item.Value.StartsWith('**') -or ($item.Value.Length -eq 0 -and -not $keyAlone)) {
            $text = "$named is a Registry.pol instruction or a key alone, which no firewall probe captured"
            & $script:FirewallProfileRefuse -Code 'fw.instruction' -Text $text -Category 'Precondition'
        }

        if ($parts.Count -eq 0 -and $item.Value -ieq $script:FirewallProfileVersionValue) {
            $version = & $script:FirewallProfileNumber -Record $item

            if ($null -eq $version -or $null -ne $versionRecord) {
                $text = "$named is not one DWORD"
                & $script:FirewallProfileRefuse -Code 'fw.not-dword' -Text $text -Category 'Precondition'
            }

            if ($version -gt $script:FirewallProfileVersion) {
                $text = "$named is $version, above $($script:FirewallProfileVersion), the newest a probe " +
                'captured'
                & $script:FirewallProfileRefuse -Code 'fw.version-newer' -Text $text -Category 'Precondition'
            }

            $versionRecord = $item
        } elseif ($ruleKeyAlone) {
            $ruleKeyOnly.Add($item)
        } elseif ($parts.Count -eq 1 -and $first -ieq $script:FirewallProfileRules) {
            $ruleRecords.Add($item)
        } elseif ($profileKeys -contains $first -and ($parts.Count -eq 1 -or
                ($parts.Count -eq 2 -and $parts[1] -ieq $script:FirewallProfileLogging))) {
            $profileRecords.Add($item)
        } elseif ($parts.Count -eq 1 -and $first -ieq $ipsec.keys.rules) {
            $consecRecords.Add($item)
        } elseif ($parts.Count -eq 1 -and $first -ieq $ipsec.keys.mainModeRules) {
            $mainModeRecords.Add($item)
        } elseif ($isSet -or ($parts.Count -eq 0 -and $ipsecRoot -contains $item.Value)) {
            $ipsecRecords.Add($item)
        } else {
            $text = "$named is a firewall setting no probe captured"
            & $script:FirewallProfileRefuse -Code 'fw.setting-unknown' -Text $text -Category 'Precondition'
        }
    }

    [pscustomobject]@{
        Version        = $version
        VersionRecord  = $versionRecord
        ProfileRecord  = $profileRecords.ToArray()
        RuleRecord     = $ruleRecords.ToArray()
        RuleKeyOnly    = $ruleKeyOnly.ToArray()
        IpsecRecord    = $ipsecRecords.ToArray()
        ConsecRecord   = $consecRecords.ToArray()
        MainModeRecord = $mainModeRecords.ToArray()
    }
}

# One profile's words as the values GPMC writes: Key ('DomainProfile' or 'DomainProfile\Logging'),
# Value, Type (4 DWORD, 1 REG_SZ) and Data (a number or text), in GPMC's order (probe-fw-02).
$script:FirewallProfileValue = {
    [CmdletBinding()]
    param ([string]$KeyName, [System.Collections.IDictionary]$Setting)

    $values = [List[object]]::new()
    $add = {
        param ([string]$Key, [string]$Name, [int]$Type, [object]$Data)
        $values.Add([pscustomobject]@{ Key = $Key; Value = $Name; Type = $Type; Data = $Data })
    }
    $numbers = @{}

    foreach ($row in $script:FirewallProfileData.profileSettings) {
        if (-not $Setting.Contains($row.word)) {
            continue
        }

        $given = $Setting[$row.word]

        if ($null -ne $row.PSObject.Properties['choices']) {
            $numbers[$row.value] = [int]$row.choices.($given)
        } elseif ($null -ne $row.PSObject.Properties['invert']) {
            $numbers[$row.value] = if ($given) { 0 } else { 1 }
        } elseif ($row.word -ceq 'firewallState') {
            $numbers[$row.value] = $script:FirewallProfileSwitch[$given]
        } else {
            $numbers[$row.value] = if ($given) { 1 } else { 0 }
        }
    }

    if ($Setting['inboundConnections'] -ceq 'blockAllConnections') {
        $numbers[$script:FirewallProfileData.blockAllValue] = 1
    }

    foreach ($name in $script:FirewallProfileData.profileWriteOrder) {
        if ($numbers.ContainsKey($name)) {
            & $add -Key $KeyName -Name $name -Type 4 -Data $numbers[$name]
        }
    }

    if ($Setting.Contains('logging')) {
        foreach ($row in $script:FirewallProfileData.loggingSettings) {
            if ($Setting.logging.Contains($row.word)) {
                $given = $Setting.logging[$row.word]
                $loggingKey = "$KeyName\$($script:FirewallProfileLogging)"

                switch ($row.type) {
                    'REG_SZ' { & $add -Key $loggingKey -Name $row.value -Type 1 -Data $given }
                    'REG_DWORD' { & $add -Key $loggingKey -Name $row.value -Type 4 -Data ([int]$given) }
                    default {
                        & $add -Key $loggingKey -Name $row.value -Type 4 -Data $(if ($given) { 1 } else { 0 })
                    }
                }
            }
        }
    }

    $values.ToArray()
}

# One profile's settings as plan compares them: Subject ('firewallState', 'logging.name') to word.
$script:FirewallProfileFlat = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Setting)

    $flat = [ordered]@{}

    foreach ($pair in $Setting.GetEnumerator()) {
        if ($pair.Key -ceq 'logging') {
            foreach ($inner in $pair.Value.GetEnumerator()) {
                $flat["logging.$($inner.Key)"] = $inner.Value
            }
        } else {
            $flat[$pair.Key] = $pair.Value
        }
    }

    $flat
}


function New-FirewallProfile {
    <#
        .SYNOPSIS
            Builds one firewall profile from its declaration, in GPMC's Properties dialog words.

        .DESCRIPTION
            Returns one GpoHammer.FirewallProfile: Profile (domain, private or public), Setting (the
            declaration, its keys in the dialog's order, logging last), Flat (each setting by its
            subject, 'firewallState' or 'logging.name', as plan compares them) and Value (the
            registry values it writes, in GPMC's order, probe-fw-02).

            Refused, Category Schema, naming the profile and setting (PRD-0017, decision 254): a
            profile outside the three; an empty profile or logging; a setting the dialog does not
            have; firewallState other than on or off; a choice outside the dialog's; a switch other
            than true or false; a log file name that is not text; a size limit outside 1-32767 KB.

        .PARAMETER Name
            The profile: domain, private or public.

        .PARAMETER Declaration
            The profile's declaration, a dictionary.

        .EXAMPLE
            $domain = New-FirewallProfile -Name domain -Declaration $content.computer.firewall.profiles.domain

            Returns the declared Domain profile.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.FirewallProfile')]
    param (
        # domain, private or public.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The profile's declaration.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $profileWhere = "computer.firewall.profiles.$Name"
        $refuseNew = {
            param ([string]$Problem)
            & $script:FirewallProfileRefuse -Code 'fw.declared' -Text "$profileWhere $Problem" -Category 'Schema'
        }
        $row = @($script:FirewallProfileData.profiles | Where-Object -Property word -CEQ -Value $Name)

        if ($row.Count -ne 1) {
            $words = @($script:FirewallProfileData.profiles.word) -join ', '
            $text = "computer.firewall.profiles has '$Name', not $words"
            & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        $map = [System.Collections.IDictionary]

        if ($Declaration -isnot $map -or $Declaration.Count -eq 0) {
            & $refuseNew 'is not a mapping of settings; leave out a profile with none'
        }

        $known = @($script:FirewallProfileData.profileSettings.word) + 'logging'

        foreach ($key in @($Declaration.Keys)) {
            if ($known -cnotcontains [string]$key) {
                & $refuseNew "has '$key', which the profile's Properties tab does not have"
            }
        }

        $setting = [ordered]@{}

        foreach ($settingRow in $script:FirewallProfileData.profileSettings) {
            if (-not $Declaration.Contains($settingRow.word)) {
                continue
            }

            $given = $Declaration[$settingRow.word]
            $choices = if ($null -ne $settingRow.PSObject.Properties['choices']) {
                @($settingRow.choices.PSObject.Properties.Name)
            } elseif ($settingRow.word -ceq 'firewallState') {
                @('on', 'off')
            }

            if ($null -ne $choices -and ($given -isnot [string] -or $choices -cnotcontains $given)) {
                & $refuseNew "has $($settingRow.word) '$given', not $($choices -join ', ')"
            }

            if ($null -eq $choices -and $given -isnot [bool]) {
                & $refuseNew "has $($settingRow.word) other than true or false"
            }

            $setting[$settingRow.word] = $given
        }

        if ($Declaration.Contains('logging')) {
            $logging = $Declaration['logging']
            $loggingWords = @($script:FirewallProfileData.loggingSettings.word)

            if ($logging -isnot $map -or $logging.Count -eq 0 -or
                @($logging.Keys | Where-Object -FilterScript { $loggingWords -cnotcontains $_ }).Count -gt 0) {
                & $refuseNew "has logging other than a mapping of $($loggingWords -join ', ')"
            }

            $setting.logging = [ordered]@{}

            foreach ($loggingRow in $script:FirewallProfileData.loggingSettings) {
                if (-not $logging.Contains($loggingRow.word)) {
                    continue
                }

                $given = $logging[$loggingRow.word]
                $fine = switch ($loggingRow.type) {
                    'REG_SZ' {
                        $given -is [string] -and $given.Length -gt 0 -and $given.IndexOf([char]0) -lt 0
                    }
                    'REG_DWORD' {
                        ($given -is [int] -or $given -is [long]) -and $given -ge 1 -and
                        $given -le $script:FirewallProfileSizeLimit
                    }
                    default { $given -is [bool] }
                }

                if (-not $fine) {
                    $what = switch ($loggingRow.type) {
                        'REG_SZ' { 'a file name' }
                        'REG_DWORD' { "a size from 1 to $($script:FirewallProfileSizeLimit) KB" }
                        default { 'true or false' }
                    }
                    & $refuseNew "has logging.$($loggingRow.word) '$given', not $what"
                }

                $setting.logging[$loggingRow.word] = $given
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.FirewallProfile'
            Profile    = $Name
            Setting    = $setting
            Flat       = & $script:FirewallProfileFlat -Setting $setting
            Value      = @(& $script:FirewallProfileValue -KeyName $row[0].key -Setting $setting)
        }
    }
}


function Get-FirewallProfile {
    <#
        .SYNOPSIS
            Reads the firewall profiles a GPO's Machine Registry.pol holds, in GPMC's dialog words.

        .DESCRIPTION
            Emits one GpoHammer.FirewallProfile (see New-FirewallProfile) per profile that holds a
            value, Domain, Private then Public, built from the words its values read as, whichever
            editor wrote them (decision 239).

            Refused, Category Precondition, naming the value: a value the profile's Properties tab
            does not write; one held twice; a value of another type, or a number outside its
            setting's; DoNotAllowExceptions 0 beside DefaultInboundAction 0, or DoNotAllowExceptions
            above 1, which no probe captured. DoNotAllowExceptions 1 beside DefaultInboundAction 0
            reads as blockAllConnections and 0 beside 1 as block, each with a Cleanup text on the
            profile (decision 621).

        .PARAMETER Record
            The records under the three profile keys and their Logging keys.

        .EXAMPLE
            $profiles = Get-FirewallProfile -Record $read.ProfileRecord

            Returns the GPO's firewall profiles.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.FirewallProfile')]
    param (
        # The profile records.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [object[]]$Record
    )

    process {
        foreach ($profileRow in $script:FirewallProfileData.profiles) {
            $numbers = [Dictionary[string, uint32]]::new([StringComparer]::OrdinalIgnoreCase)
            $texts = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
            $mine = @($Record | Where-Object -FilterScript {
                    $_.Key.Substring($script:FirewallProfileRoot.Length + 1).Split('\')[0] -ieq $profileRow.key
                })

            foreach ($item in $mine) {
                $readWhere = "Firewall setting '$($item.Key)\$($item.Value)'"
                $loggingEnd = '\' + $script:FirewallProfileLogging
                $logging = $item.Key.EndsWith($loggingEnd, [StringComparison]::OrdinalIgnoreCase)
                $table = if ($logging) {
                    $script:FirewallProfileData.loggingSettings
                } else {
                    $script:FirewallProfileData.profileSettings
                }
                $rows = @($table | Where-Object -Property value -EQ -Value $item.Value)
                $isBlockAll = -not $logging -and $item.Value -ieq $script:FirewallProfileData.blockAllValue
                $isText = $rows.Count -eq 1 -and $logging -and $rows[0].type -ceq 'REG_SZ'
                $name = "$(if ($logging) { 'logging.' })$($item.Value)"

                if ($rows.Count -ne 1 -and -not $isBlockAll) {
                    $text = "$readWhere is not a setting of the profile's Properties tab that a probe captured"
                    & $script:FirewallProfileRefuse -Code 'fw.profile-setting' -Text $text -Category 'Precondition'
                }

                if ($numbers.ContainsKey($name) -or $texts.ContainsKey($name)) {
                    $text = "$readWhere is held twice"
                    & $script:FirewallProfileRefuse -Code 'fw.held-twice' -Text $text -Category 'Precondition'
                }

                if ($isText) {
                    $text = & $script:AdmxDataString -Data ([byte[]]$item.Data)

                    if ($item.Type -ne 1 -or [string]::IsNullOrEmpty($text)) {
                        $text = "$readWhere is not one REG_SZ string"
                        & $script:FirewallProfileRefuse -Code 'fw.not-reg-sz' -Text $text -Category 'Precondition'
                    }

                    $texts[$name] = $text
                } else {
                    $number = & $script:FirewallProfileNumber -Record $item

                    if ($null -eq $number) {
                        $text = "$readWhere is not one DWORD"
                        & $script:FirewallProfileRefuse -Code 'fw.not-dword' -Text $text -Category 'Precondition'
                    }

                    $numbers[$name] = $number
                }
            }

            if ($mine.Count -eq 0) {
                continue
            }

            $words = [ordered]@{}
            $profileWhere = "Firewall profile $($profileRow.key)"
            $refuseNumber = {
                param ([string]$Value, [uint32]$Number)
                $text = "$profileWhere holds $Value $Number, which no probe captured"
                & $script:FirewallProfileRefuse -Code 'fw.number-value' -Text $text -Category 'Precondition'
            }

            foreach ($settingRow in $script:FirewallProfileData.profileSettings) {
                $number = [uint32]0

                if (-not $numbers.TryGetValue($settingRow.value, [ref]$number)) {
                    continue
                }

                if ($number -gt 1) {
                    & $refuseNumber -Value $settingRow.value -Number $number
                }

                $words[$settingRow.word] = if ($null -ne $settingRow.PSObject.Properties['choices']) {
                    @($settingRow.choices.PSObject.Properties | Where-Object -FilterScript {
                            $_.Value -eq $number -and $_.Name -cne 'blockAllConnections'
                        })[0].Name
                } elseif ($null -ne $settingRow.PSObject.Properties['invert']) {
                    $number -eq 0
                } elseif ($settingRow.word -ceq 'firewallState') {
                    if ($number -eq 1) { 'on' } else { 'off' }
                } else {
                    $number -eq 1
                }
            }

            $blockAll = [uint32]0
            $profileCleanup = $null

            if ($numbers.TryGetValue($script:FirewallProfileData.blockAllValue, [ref]$blockAll)) {
                $inbound = if ($words.Contains('inboundConnections')) { $words['inboundConnections'] }

                if ($blockAll -gt 1 -or ($inbound -cne 'block' -and $inbound -cne 'allow') -or
                    ($inbound -ceq 'allow' -and $blockAll -eq 0)) {
                    $text = "$profileWhere holds $($script:FirewallProfileData.blockAllValue) $blockAll beside " +
                    "inbound connections '$inbound', which no probe captured"
                    & $script:FirewallProfileRefuse -Code 'fw.number-value' -Text $text -Category 'Precondition'
                }

                # Decision 621: the two forms GPMC never writes are read as it shows them.
                if ($inbound -ceq 'allow') {
                    $profileCleanup = $script:FirewallProfileBlockAllReason
                } elseif ($blockAll -eq 0) {
                    $profileCleanup = $script:FirewallProfileBlockZeroReason
                }

                if ($blockAll -eq 1) {
                    $words.inboundConnections = 'blockAllConnections'
                }
            }

            $logged = [ordered]@{}

            foreach ($loggingRow in $script:FirewallProfileData.loggingSettings) {
                $name = "logging.$($loggingRow.value)"
                $number = [uint32]0

                if ($texts.ContainsKey($name)) {
                    $logged[$loggingRow.word] = $texts[$name]
                } elseif ($numbers.TryGetValue($name, [ref]$number)) {
                    if ($loggingRow.type -ceq 'REG_DWORD') {
                        if ($number -lt 1 -or $number -gt $script:FirewallProfileSizeLimit) {
                            & $refuseNumber -Value $loggingRow.value -Number $number
                        }

                        $logged[$loggingRow.word] = [int]$number
                    } elseif ($number -gt 1) {
                        & $refuseNumber -Value $loggingRow.value -Number $number
                    } else {
                        $logged[$loggingRow.word] = $number -eq 1
                    }
                }
            }

            if ($logged.Count -gt 0) {
                $words.logging = $logged
            }

            $built = New-FirewallProfile -Name $profileRow.word -Declaration $words
            $built | Add-Member -NotePropertyName Cleanup -NotePropertyValue $profileCleanup
            $built
        }
    }
}


function Compare-FirewallProfile {
    <#
        .SYNOPSIS
            Compares a GPO's firewall profiles with its definition's, setting by setting.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.firewall.profiles, Subject the profile
            and setting ('domain.firewallState', 'domain.logging.sizeLimitKb'), Current and Desired
            the words: Add, Change or Remove, Domain, Private then Public, each in the dialog's
            order. The order GPMC wrote the values in is never drift (decision 254 item 7).

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's firewall profiles, from Get-FirewallProfile.

        .PARAMETER Desired
            The definition's firewall profiles, from New-FirewallProfile.

        .EXAMPLE
            $drift = Compare-FirewallProfile -Gpo 'tier0-dc' -Current $held -Desired $declared

            Returns one item per setting that differs.

        .LINK
            docs/prd/0017-firewall-rules-and-profiles.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's firewall profiles.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.FirewallProfile')]
        [object[]]$Current,

        # The definition's firewall profiles.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.FirewallProfile')]
        [object[]]$Desired
    )

    process {
        $subjects = @(foreach ($settingRow in $script:FirewallProfileData.profileSettings) { $settingRow.word }) +
        @(foreach ($loggingRow in $script:FirewallProfileData.loggingSettings) { "logging.$($loggingRow.word)" })

        foreach ($profileRow in $script:FirewallProfileData.profiles) {
            $held = @($Current | Where-Object -Property Profile -CEQ -Value $profileRow.word)
            $wanted = @($Desired | Where-Object -Property Profile -CEQ -Value $profileRow.word)
            $heldFlat = if ($held.Count -gt 0) { $held[0].Flat } else { [ordered]@{} }
            $wantedFlat = if ($wanted.Count -gt 0) { $wanted[0].Flat } else { [ordered]@{} }

            foreach ($subject in $subjects) {
                $has = $heldFlat.Contains($subject)
                $wants = $wantedFlat.Contains($subject)
                $itemArgs = @{
                    Kind       = 'gpo'
                    Definition = $Gpo
                    Part       = 'computer.firewall.profiles'
                    Subject    = "$($profileRow.word).$subject"
                    Current    = if ($has) { $heldFlat[$subject] } else { $null }
                    Desired    = if ($wants) { $wantedFlat[$subject] } else { $null }
                }

                # Decision 621: a profile read off GPMC's form carries a cleanup on its inbound setting.
                $cleanupProperty = if ($held.Count -gt 0 -and $subject -ceq 'inboundConnections') {
                    $held[0].PSObject.Properties['Cleanup']
                }
                $cleanup = if ($null -ne $cleanupProperty) { $cleanupProperty.Value }

                if ($wants -and -not $has) {
                    New-DriftItem @itemArgs -Action Add
                } elseif ($has -and -not $wants) {
                    New-DriftItem @itemArgs -Action Remove -Cleanup $cleanup
                } elseif ($has -and ([string]$heldFlat[$subject] -cne [string]$wantedFlat[$subject] -or
                        -not [string]::IsNullOrEmpty($cleanup))) {
                    New-DriftItem @itemArgs -Action Change -Cleanup $cleanup
                }
            }
        }
    }
}


function Compare-FirewallPolicyVersion {
    <#
        .SYNOPSIS
            Compares a GPO's firewall policy version with the one apply writes.

        .DESCRIPTION
            Emits at most one GpoHammer.DriftItem, Part computer.firewall, Subject PolicyVersion
            (decision 240): Add when firewall settings are declared and none is held, a cleanup when
            the GPO already holds firewall settings without it; Change, a cleanup, when it is below
            545; Remove, a cleanup, when no firewall setting is declared. Never declared: apply
            derives it.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift item.

        .PARAMETER Current
            The GPO's PolicyVersion, or $null when it holds none.

        .PARAMETER HeldContent
            Whether the GPO holds a firewall profile or rule.

        .PARAMETER Declared
            Whether the definition declares a firewall profile or rule.

        .EXAMPLE
            Compare-FirewallPolicyVersion -Gpo 'tier0-dc' -Current 534 -HeldContent $true -Declared $true

            Returns the cleanup that raises 534 to 545.

        .LINK
            docs/decisions/0240-firewall-policy-version-is-derived.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The held PolicyVersion, or $null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Current,

        # Whether the GPO holds firewall settings.
        [Parameter(Mandatory)]
        [bool]$HeldContent,

        # Whether the definition declares firewall settings.
        [Parameter(Mandatory)]
        [bool]$Declared
    )

    process {
        $itemArgs = @{
            Kind       = 'gpo'
            Definition = $Gpo
            Part       = 'computer.firewall'
            Subject    = $script:FirewallProfileVersionValue
            Current    = $Current
            Desired    = if ($Declared) { $script:FirewallProfileVersion } else { $null }
        }

        if ($Declared -and $null -eq $Current) {
            $reason = if ($HeldContent) { $script:FirewallProfileMissingReason } else { $null }
            New-DriftItem @itemArgs -Action Add -Cleanup $reason
        } elseif ($Declared -and $Current -lt $script:FirewallProfileVersion) {
            New-DriftItem @itemArgs -Action Change -Cleanup $script:FirewallProfileVersionReason
        } elseif (-not $Declared -and $null -ne $Current) {
            New-DriftItem @itemArgs -Action Remove -Cleanup $script:FirewallProfileAloneReason
        }
    }
}


# One Registry.pol record of the firewall block, numbered later.
$script:FirewallKeptRecord = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Value, [int]$Type, [object]$Data)

    $bytes = if ($Data -is [byte[]]) {
        $Data
    } elseif ($Type -eq 1) {
        & $script:AdmxStringData -Text ([string]$Data)
    } else {
        [System.BitConverter]::GetBytes([uint32]$Data)
    }

    [pscustomobject]@{ Key = $Key; Value = $Value; Type = $Type; Data = [byte[]]$bytes }
}

# A Machine Registry.pol's records with the firewall's replaced by the declared profiles and rules
# (decision 254 item 7). Keys in registry-tree order, the block where the WindowsFirewall key sorts
# among the other records; within a key, the values the GPO holds keep their place and new ones
# follow. A rule plan keeps is written as held, byte for byte; one rewritten keeps its ID (and its
# version, for a cleanup); a new one gets NewId's ID, or its predefined ID. The IPsec settings,
# connection security rules and main mode rules are written as $script:IpsecKept builds them, its
# new records in built order. Key spelling follows the GPO's. No firewall record at all when nothing
# is declared. Positions run from 1.
$script:FirewallKept = {
    [CmdletBinding()]
    param ([object[]]$Record, [object[]]$Held, [object[]]$FirewallProfile, [object[]]$Rule,
        [object]$IpsecSettings, [object[]]$ConnectionSecurityRule = @(), [object[]]$MainModeRule = @(),
        [System.Collections.IDictionary]$NtAccountName, [string]$DomainSid, [scriptblock]$NewId)

    $others = (& $script:FirewallClaim -Record $Record).Other
    $heldClaim = (& $script:FirewallClaim -Record $Held).Claimed
    $read = & $script:FirewallRead -Record $heldClaim
    $block = [List[object]]::new()
    $declaredCount = @($FirewallProfile).Count + @($Rule).Count + @($ConnectionSecurityRule).Count +
    @($MainModeRule).Count

    if ($declaredCount -gt 0 -or $null -ne $IpsecSettings) {
        $root = $script:FirewallProfileRoot

        if ($heldClaim.Count -gt 0) {
            $root = $heldClaim[0].Key.Substring(0, $script:FirewallProfileRoot.Length)
        }

        $spelling = [Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($item in $heldClaim) {
            $spelling[$item.Key] = $item.Key
        }

        $keyOf = {
            param ([string]$Rest)
            $wanted = if ($Rest.Length -gt 0) { "$root\$Rest" } else { $root }
            $found = $null
            if ($spelling.TryGetValue($wanted, [ref]$found)) { $found } else { $wanted }
        }

        # Each key's values, held order first: Key to an ordered map of value name to record.
        $byKey = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
        $place = {
            param ([object]$One)
            $tree = $One.Key.ToUpperInvariant()

            if (-not $byKey.ContainsKey($tree)) {
                $byKey[$tree] = [pscustomobject]@{ Key = $One.Key; Value = [List[object]]::new() }
            }

            $byKey[$tree].Value.Add($One)
        }
        $heldOrder = [Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)
        $index = 0

        foreach ($item in $heldClaim) {
            $heldOrder["$($item.Key)`n$($item.Value)"] = $index
            $index++
        }

        $wanted = [List[object]]::new()
        $versionArgs = @{
            Value = $script:FirewallProfileVersionValue
            Type  = 4
            Data  = $script:FirewallProfileVersion
        }
        $wanted.Add((& $script:FirewallKeptRecord -Key (& $keyOf -Rest '') @versionArgs))

        foreach ($one in $FirewallProfile) {
            foreach ($value in $one.Value) {
                $valueArgs = @{ Value = $value.Value; Type = $value.Type; Data = $value.Data }
                $wanted.Add((& $script:FirewallKeptRecord -Key (& $keyOf -Rest $value.Key) @valueArgs))
            }
        }

        $ruleKey = & $keyOf -Rest $script:FirewallProfileRules
        $ruleArgs = @{ Record = $read.RuleRecord; NtAccountName = $NtAccountName; AppContainerMapping = @{} }
        $heldRules = @(Get-FirewallRule @ruleArgs)

        foreach ($entry in & $script:FirewallRulePairing -Held $heldRules -Declared @($Rule)) {
            switch ($entry.Action) {
                'Keep' {
                    $keepArgs = @{ Type = $entry.Held.Record.Type; Data = [byte[]]$entry.Held.Record.Data }
                    $keepArgs.Key = $entry.Held.Record.Key
                    $wanted.Add((& $script:FirewallKeptRecord -Value $entry.Held.Id @keepArgs))
                }
                'Rewrite' {
                    $version = if ($null -ne $entry.Reason) { $entry.Held.Version } else {
                        $script:FirewallProfileData.ruleVersion
                    }
                    $string = [pscustomobject]@{
                        PSTypeName = 'GpoHammer.FirewallRuleString'
                        Version    = $version
                        Field      = $entry.Declared.Field
                    }
                    $rewriteArgs = @{ Type = 1; Data = Set-FirewallRuleString -FirewallRuleString $string }
                    $rewriteArgs.Key = $entry.Held.Record.Key
                    $wanted.Add((& $script:FirewallKeptRecord -Value $entry.Held.Id @rewriteArgs))
                }
                'Add' {
                    $id = if ($null -ne $entry.Declared.Id) { $entry.Declared.Id } else { & $NewId }
                    $string = [pscustomobject]@{
                        PSTypeName = 'GpoHammer.FirewallRuleString'
                        Version    = $script:FirewallProfileData.ruleVersion
                        Field      = $entry.Declared.Field
                    }
                    $addArgs = @{ Type = 1; Data = Set-FirewallRuleString -FirewallRuleString $string }
                    $wanted.Add((& $script:FirewallKeptRecord -Key $ruleKey -Value $id @addArgs))
                }
            }
        }

        $ipsecArgs = @{ Record = $read.IpsecRecord; NtAccountName = $NtAccountName; DomainSid = $DomainSid }
        $mainModeRecords = @($read.MainModeRecord)
        $heldSettings = Get-IpsecSettings @ipsecArgs
        $heldConsec = @(Get-ConnectionSecurityRule -Record $read.ConsecRecord -IpsecSettings $heldSettings)
        $heldMainMode = @(if ($mainModeRecords.Count -gt 0) {
                Get-MainModeRule -Record $mainModeRecords -IpsecSettings $heldSettings
            })
        $fresh = [HashSet[object]]::new()
        $ipsecKeptArgs = @{
            HeldSettings     = $heldSettings
            Settings         = $IpsecSettings
            HeldRule         = $heldConsec
            Rule             = @($ConnectionSecurityRule)
            HeldMainModeRule = $heldMainMode
            MainModeRule     = @($MainModeRule)
            DomainSid        = $DomainSid
            NewId            = $NewId
        }

        foreach ($one in & $script:IpsecKept @ipsecKeptArgs) {
            $recordArgs = @{
                Key   = & $keyOf -Rest $one.Rest
                Value = $one.Value
                Type  = $one.Type
                Data  = $one.Data
            }
            $built = & $script:FirewallKeptRecord @recordArgs

            if ($one.Fresh) {
                $null = $fresh.Add($built)
            }

            $wanted.Add($built)
        }

        # Held values first, in the GPO's order; then the new ones, in the order built above.
        $sorted = [List[object]]::new($wanted)
        $rank = {
            param ([object]$One)
            $at = 0
            if ($fresh.Contains($One)) {
                [int]::MaxValue
            } elseif ($heldOrder.TryGetValue("$($One.Key)`n$($One.Value)", [ref]$at)) {
                $at
            } else {
                [int]::MaxValue
            }
        }
        $sequence = [Dictionary[object, int]]::new()

        for ($at = 0; $at -lt $sorted.Count; $at++) {
            $sequence[$sorted[$at]] = $at
        }

        $sorted.Sort([Comparison[object]] {
                param ($left, $right)
                $byRank = (& $rank -One $left).CompareTo((& $rank -One $right))
                if ($byRank -ne 0) { $byRank } else { $sequence[$left].CompareTo($sequence[$right]) }
            })

        foreach ($one in $sorted) {
            & $place -One $one
        }

        $trees = [List[string]]::new([string[]]@($byKey.Keys))
        $treeOf = { param ([string]$Key) $Key.Split('\') -join [char]0 }
        $trees.Sort([Comparison[string]] {
                param ($left, $right)
                [string]::CompareOrdinal((& $treeOf -Key $left), (& $treeOf -Key $right))
            })

        foreach ($tree in $trees) {
            foreach ($one in $byKey[$tree].Value) {
                $block.Add($one)
            }
        }
    }

    # The block goes before the first other record whose key sorts after the WindowsFirewall key.
    $rootTree = $script:FirewallProfileRoot.ToUpperInvariant().Split('\') -join [char]0
    $merged = [List[object]]::new()
    $placed = $block.Count -eq 0

    foreach ($item in $others) {
        $tree = (& $script:AdmxWriteItem -Record $item -Group 0 -Sequence 0).Tree

        if (-not $placed -and [string]::CompareOrdinal($tree, $rootTree) -gt 0) {
            $merged.AddRange($block)
            $placed = $true
        }

        $merged.Add($item)
    }

    if (-not $placed) {
        $merged.AddRange($block)
    }

    $position = 1

    foreach ($item in $merged) {
        $recordArgs = @{ Position = $position; Key = $item.Key; Value = $item.Value; Type = $item.Type }
        Get-RegistryPolRecord @recordArgs -Data ([byte[]]$item.Data)
        $position++
    }
}


# The rest of a Registry.pol's records once the firewall's are taken out: on the Machine side, what
# the ADMX, raw and certificate readers see (decision 254 item 10). The User side has no firewall.
$script:FirewallOther = {
    [CmdletBinding()]
    param ([string]$Side, [object[]]$Record)

    if ($Side -ceq 'Machine') {
        (& $script:FirewallClaim -Record $Record).Other
    } else {
        $Record
    }
}

# Refuses a declared Machine Registry.pol record under the WindowsFirewall key, an ADMX policy's or
# a raw setting's: computer.firewall owns the key (decision 254 item 10), and the Windows Firewall
# ADMX policies write the profiles' values another way (decision 239). The XP-era template's own keys
# are not claimed, so their policies pass (decision 557).
$script:FirewallDeclaredOther = {
    [CmdletBinding()]
    param ([object[]]$Record)

    foreach ($item in (& $script:FirewallClaim -Record $Record).Claimed) {
        $text = "Machine Registry.pol setting '$($item.Key)\$($item.Value)' is under the WindowsFirewall " +
        'key, which computer.firewall owns; declare the profile or rule there'
        & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
    }
}

# Every SID the firewall rules and the IPsec tunnel lists a Registry.pol holds name, for plan's and
# import's lookup; DomainSid resolves the domain aliases GPMC writes in a tunnel list.
$script:FirewallRecordSid = {
    [CmdletBinding()]
    param ([object[]]$Record, [string]$DomainSid)

    $claimed = (& $script:FirewallClaim -Record $Record).Claimed
    & $script:IpsecRecordSid -Record $claimed -DomainSid $DomainSid

    foreach ($item in $claimed) {
        if ($item.Type -eq 1) {
            $text = [System.Text.Encoding]::Unicode.GetString([byte[]]$item.Data)

            # A rule's principals tab holds its SIDs in SDDL; its owner (LUOwn) holds one bare.
            foreach ($found in [regex]::Matches($text, ';;;(S-1-\d+(?:-\d+)+)\)|\|LUOwn=(S-1-\d+(?:-\d+)+)\|')) {
                ($found.Groups[1].Value + $found.Groups[2].Value).ToUpperInvariant()
            }
        }
    }
}

# Every SID a GPO definition's content declares in a firewall rule's principals, for plan's lookup:
# read leniently, since load refuses what is malformed.
$script:FirewallDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $list = [System.Collections.IList]
    $block = if ($Content['computer'] -is $map) { $Content['computer']['firewall'] } else { $null }

    foreach ($listName in $script:FirewallRuleList.Values) {
        $rules = @(if ($block -is $map -and $block[$listName] -is $list) { $block[$listName] })

        foreach ($rule in $rules) {
            $owner = if ($rule -is $map) { $rule[$script:FirewallRuleData.owner.word] } else { $null }
            $ownerSid = if ($owner -is $map) { $owner['sid'] } else { $null }

            if ($ownerSid -is [string] -and $ownerSid -match '^S-1-\d+(-\d+)+$') {
                $ownerSid.ToUpperInvariant()
            }

            foreach ($tabName in $script:FirewallRulePrincipalField.Keys) {
                $tab = if ($rule -is $map) { $rule[$tabName] } else { $null }
                $entries = @(foreach ($part in 'authorized', 'exceptions') {
                        if ($tab -is $map -and $tab[$part] -is $list) { $tab[$part] }
                    })

                foreach ($entry in $entries) {
                    $sid = if ($entry -is $map) { $entry['sid'] } else { $null }

                    if ($sid -is [string] -and $sid -match '^S-1-\d+(-\d+)+$') {
                        $sid.ToUpperInvariant()
                    }
                }
            }
        }
    }

    $settings = if ($block -is $map) { $block['ipsecSettings'] } else { $null }
    $tunnel = if ($settings -is $map) { $settings['tunnelAuthorization'] } else { $null }

    foreach ($tunnelName in 'computers', 'users') {
        $tab = if ($tunnel -is $map) { $tunnel[$tunnelName] } else { $null }
        $entries = @(foreach ($part in 'authorized', 'exceptions') {
                if ($tab -is $map -and $tab[$part] -is $list) { $tab[$part] }
            })

        foreach ($entry in $entries) {
            $sid = if ($entry -is $map) { $entry['sid'] } else { $null }

            if ($sid -is [string] -and $sid -match '^S-1-\d+(-\d+)+$') {
                $sid.ToUpperInvariant()
            }
        }
    }
}

# ADR-0009 rule 4 on the declared firewall rules and IPsec tunnel lists: each principal named as the
# directory names it, and a dead one refused, never stripped (rule 7).
$script:FirewallCheck = {
    [CmdletBinding()]
    param ([object[]]$Rule, [object]$IpsecSettings, [System.Collections.IDictionary]$NtAccountName, [string]$Gpo)

    $adr = 'docs/adr/0009-security-template-settings.md'
    $tabs = [List[object]]::new()
    $lists = @('authorized', 'exceptions')

    foreach ($one in $Rule) {
        foreach ($tabName in $script:FirewallRulePrincipalField.Keys) {
            $listName = $script:FirewallRuleList[$one.Direction]
            $where = "GPO $Gpo computer.firewall.$listName rule '$($one.Name)' $tabName"
            $tabs.Add([pscustomobject]@{ Tab = $one.Rule[$tabName]; Where = $where; Part = $lists })
        }

        # The rule's owner (decision 623) is one principal, checked the same way.
        $ownerWord = $script:FirewallRuleData.owner.word

        if ($one.Rule.Contains($ownerWord)) {
            $listName = $script:FirewallRuleList[$one.Direction]
            $where = "GPO $Gpo computer.firewall.$listName rule '$($one.Name)'"
            $tabs.Add([pscustomobject]@{
                    Tab = @{ $ownerWord = @($one.Rule[$ownerWord]) }; Where = $where; Part = @($ownerWord)
                })
        }
    }

    foreach ($tunnelName in @(if ($null -ne $IpsecSettings) { 'computers', 'users' })) {
        $tunnel = $IpsecSettings.Tunnel[$tunnelName]
        $where = "GPO $Gpo computer.firewall.ipsecSettings.tunnelAuthorization.$tunnelName"
        $tabs.Add([pscustomobject]@{
                Tab = $(if ($null -ne $tunnel) { $tunnel.Word }); Where = $where; Part = $lists
            })
    }

    foreach ($one in $tabs) {
        $tab = $one.Tab

        foreach ($part in @(if ($null -ne $tab) { $one.Part })) {
            foreach ($principal in @(if ($tab.Contains($part)) { $tab[$part] })) {
                $sid = $principal['sid']
                $declaredName = $principal['name']
                $checkWhere = "$($one.Where).$part ($sid)"

                if (-not $NtAccountName.Contains($sid)) {
                    throw [GpoHammerException]::new("No name lookup result for $sid", 'Precondition', $adr,
                        'fw.declared-sid-lookup', $null)
                }

                $known = $NtAccountName[$sid]

                if ([string]::IsNullOrEmpty($known)) {
                    $text = "$checkWhere resolves to no account; a declared SID is never removed silently"
                    throw [GpoHammerException]::new($text, 'Precondition', $adr, 'fw.declared-sid-dead', $null)
                }

                if (-not [string]::Equals($known, $declaredName, [StringComparison]::OrdinalIgnoreCase)) {
                    $text = "$checkWhere is named '$known', the declaration says '$declaredName'"
                    throw [GpoHammerException]::new($text, 'Precondition', $adr, 'fw.declared-sid-name', $null)
                }
            }
        }
    }
}

# A new firewall rule's ID: a GUID in braces, upper case, as GPMC writes one (decision 254).
$script:FirewallNewId = {
    [CmdletBinding()]
    param ()
    '{' + [guid]::NewGuid().ToString().ToUpperInvariant() + '}'
}

# A GPO definition's computer.firewall (PRD-0017, PRD-0018): Profile, the declared profiles, Domain,
# Private then Public; Rule, the inbound rules then the outbound ones, in declaration order;
# IpsecSettings, or $null; ConnectionSecurityRule and MainModeRule, in declaration order; Record,
# the block as a GPO holding nothing gets it, which extension names are derived from. Refused,
# Category Schema: a block, profiles or rule list that is not a mapping or list, or is empty
# (decision 244); one rule declared twice in its list (decision 338), or one connection security
# rule or main mode rule; Null
# encapsulation in the data protection default beside a tunnel rule, which GPMC warns will not work
# (probe-ipsec-08).
$script:FirewallDeclared = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $block = if ($Content['computer'] -is $map) { $Content['computer']['firewall'] } else { $null }
    $profiles = [List[object]]::new()
    $rules = [List[object]]::new()
    $settings = $null
    $consec = [List[object]]::new()
    $mainMode = [List[object]]::new()

    if ($null -ne $block) {
        $known = @('profiles') + @($script:FirewallRuleList.Values) + @('ipsecSettings', 'connectionSecurityRules',
            'mainModeRules')

        if ($block -isnot $map -or $block.Count -eq 0 -or
            @($block.Keys | Where-Object -FilterScript { $known -cnotcontains $_ }).Count -gt 0) {
            $text = "computer.firewall is not a mapping of $($known -join ', '); leave out an empty one"
            & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }

        if ($block.Contains('profiles')) {
            $declaredProfiles = $block['profiles']

            if ($declaredProfiles -isnot $map -or $declaredProfiles.Count -eq 0) {
                $text = 'computer.firewall.profiles is not a mapping of profiles; leave out an empty one'
                & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            $words = @($script:FirewallProfileData.profiles.word)

            foreach ($key in @($declaredProfiles.Keys)) {
                if ($words -cnotcontains [string]$key) {
                    $null = New-FirewallProfile -Name ([string]$key) -Declaration $declaredProfiles[$key]
                }
            }

            foreach ($word in $words) {
                if ($declaredProfiles.Contains($word)) {
                    $profiles.Add((New-FirewallProfile -Name $word -Declaration $declaredProfiles[$word]))
                }
            }
        }

        foreach ($direction in 'In', 'Out') {
            $listName = $script:FirewallRuleList[$direction]

            if (-not $block.Contains($listName)) {
                continue
            }

            $declaredRules = $block[$listName]

            if ($declaredRules -isnot [System.Collections.IList] -or $declaredRules.Count -eq 0) {
                $text = "computer.firewall.$listName is not a list of rules; leave out an empty one"
                & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            foreach ($entry in $declaredRules) {
                $one = New-FirewallRule -Direction $direction -Declaration $entry
                $twice = @($rules | Where-Object -FilterScript {
                        $_.Direction -ceq $one.Direction -and $_.Meaning -ceq $one.Meaning
                    })

                if ($twice.Count -gt 0) {
                    $text = "computer.firewall.$listName lists rule '$($one.Name)' twice; GPOHammer " +
                    'matches a rule by its content'
                    & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
                }

                $rules.Add($one)
            }
        }

        if ($block.Contains('ipsecSettings')) {
            $settings = New-IpsecSettings -Declaration $block['ipsecSettings']
        }

        if ($block.Contains('connectionSecurityRules')) {
            $declaredConsec = $block['connectionSecurityRules']

            if ($declaredConsec -isnot [System.Collections.IList] -or $declaredConsec.Count -eq 0) {
                $text = 'computer.firewall.connectionSecurityRules is not a list of rules; ' +
                'leave out an empty one'
                & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            foreach ($entry in $declaredConsec) {
                $one = New-ConnectionSecurityRule -Declaration $entry
                $twice = @($consec | Where-Object -FilterScript { $_.Meaning -ceq $one.Meaning })

                if ($twice.Count -gt 0) {
                    $text = "computer.firewall.connectionSecurityRules lists rule '$($one.Name)' twice; " +
                    'GPOHammer ' +
                    'matches a rule by its content'
                    & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
                }

                $consec.Add($one)
            }
        }

        if ($block.Contains('mainModeRules')) {
            $declaredMainMode = $block['mainModeRules']

            if ($declaredMainMode -isnot [System.Collections.IList] -or $declaredMainMode.Count -eq 0) {
                $text = 'computer.firewall.mainModeRules is not a list of rules; leave out an empty one'
                & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
            }

            foreach ($entry in $declaredMainMode) {
                $one = New-MainModeRule -Declaration $entry

                if (@($mainMode | Where-Object -FilterScript { $_.Meaning -ceq $one.Meaning }).Count -gt 0) {
                    $text = "computer.firewall.mainModeRules lists rule '$($one.Name)' twice; GPOHammer " +
                    'matches a rule by its content'
                    & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
                }

                $mainMode.Add($one)
            }
        }

        $protection = if ($null -ne $settings) { $settings.Default['dataProtection'] } else { $null }
        $nullEncapsulation = $false

        if ($null -ne $protection -and $protection.Word.Contains('integrity')) {
            $protocols = @($protection.Word['integrity'] | ForEach-Object -Process { $_['protocol'] })
            $nullEncapsulation = $protocols -ccontains 'nullEncapsulation'
        }

        $tunnelRule = @($consec | Where-Object -FilterScript { $_.Rule.Contains('tunnel') })

        if ($nullEncapsulation -and $tunnelRule.Count -gt 0) {
            $text = 'computer.firewall.ipsecSettings.defaults.dataProtection holds nullEncapsulation and rule ' +
            "'$($tunnelRule[0].Name)' is a tunnel; GPMC warns Null encapsulation does not work in tunnel mode " +
            '(probe-ipsec-08)'
            & $script:FirewallProfileRefuse -Code 'fw.declared' -Text $text -Category 'Schema'
        }
    }

    $keptArgs = @{
        Record                 = @()
        Held                   = @()
        FirewallProfile        = $profiles.ToArray()
        Rule                   = $rules.ToArray()
        IpsecSettings          = $settings
        ConnectionSecurityRule = $consec.ToArray()
        MainModeRule           = $mainMode.ToArray()
        DomainSid              = ''
    }
    $newId = $script:FirewallNewId

    [pscustomobject]@{
        Profile                = $profiles.ToArray()
        Rule                   = $rules.ToArray()
        IpsecSettings          = $settings
        ConnectionSecurityRule = $consec.ToArray()
        MainModeRule           = $mainMode.ToArray()
        Record                 = @(& $script:FirewallKept @keptArgs -NtAccountName @{} -NewId $newId)
    }
}

# What a GPO's Machine Registry.pol holds under WindowsFirewall: Version (PolicyVersion or $null),
# Profile, Rule, IpsecSettings, ConnectionSecurityRule and MainModeRule as the readers give them,
# every crypto set read too (decision 593 items 3 and 4), RuleKeyOnly (the key-only FirewallRules
# record, decision 304), and Content, whether it holds any of them (an IPsec set or key-only record
# counts; the FirewallRules one does not, as it means no rule).
$script:FirewallHeld = {
    [CmdletBinding()]
    param ([object]$RegistryPol, [System.Collections.IDictionary]$NtAccountName,
        [System.Collections.IDictionary]$AppContainerMapping, [string]$DomainSid)

    $records = @(if ($null -ne $RegistryPol) { $RegistryPol.Record })
    $read = & $script:FirewallRead -Record (& $script:FirewallClaim -Record $records).Claimed
    $ruleArgs = @{ Record = $read.RuleRecord; NtAccountName = $NtAccountName }
    $ruleArgs.AppContainerMapping = $AppContainerMapping
    $heldProfiles = @(Get-FirewallProfile -Record $read.ProfileRecord)
    $heldRules = @(Get-FirewallRule @ruleArgs)
    $ipsecArgs = @{ Record = $read.IpsecRecord; NtAccountName = $NtAccountName; DomainSid = $DomainSid }
    $mainModeRecords = @($read.MainModeRecord)
    $heldSettings = Get-IpsecSettings @ipsecArgs
    $heldConsec = @(Get-ConnectionSecurityRule -Record $read.ConsecRecord -IpsecSettings $heldSettings)
    $heldMainMode = @(if ($mainModeRecords.Count -gt 0) {
            Get-MainModeRule -Record $mainModeRecords -IpsecSettings $heldSettings
        })

    [pscustomobject]@{
        Version                = $read.Version
        Profile                = $heldProfiles
        Rule                   = $heldRules
        IpsecSettings          = $heldSettings
        ConnectionSecurityRule = $heldConsec
        MainModeRule           = $heldMainMode
        RuleKeyOnly            = @($read.RuleKeyOnly)
        Content                = $heldProfiles.Count + $heldRules.Count + $heldConsec.Count + $heldMainMode.Count +
        @($read.IpsecRecord).Count -gt 0
    }
}

# Import's computer.firewall block, or $null when the GPO holds no profile or rule. A rule keeps its
# words; an identical copy of a custom rule is left out, and that, a Platform condition, a dead SID
# and a PolicyVersion apply changes are listed as cleanups (decisions 240, 242, 251, 254 item 8).
$script:FirewallContent = {
    [CmdletBinding()]
    param ([object]$Held, [List[object]]$Cleanup)

    $cleanupList = $Cleanup
    $addCleanup = {
        param ([string]$Part, [string]$Subject, [string]$Reason)
        $cleanupList.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.Cleanup'
                Part       = $Part
                Subject    = $Subject
                Reason     = $Reason
            })
    }
    $versionArgs = @{ Gpo = 'import'; Current = $Held.Version; HeldContent = $Held.Content }

    foreach ($item in @(Compare-FirewallPolicyVersion @versionArgs -Declared $Held.Content)) {
        if (-not [string]::IsNullOrEmpty($item.Cleanup)) {
            & $addCleanup -Part $item.Part -Subject $item.Subject -Reason $item.Cleanup
        }
    }

    $block = [ordered]@{}
    $profileWords = [ordered]@{}

    foreach ($one in $Held.Profile) {
        $profileWords[$one.Profile] = $one.Setting
        $profileCleanup = $one.PSObject.Properties['Cleanup']

        if ($null -ne $profileCleanup -and -not [string]::IsNullOrEmpty($profileCleanup.Value)) {
            $subject = "$($one.Profile).inboundConnections"
            & $addCleanup -Part 'computer.firewall.profiles' -Subject $subject -Reason $profileCleanup.Value
        }
    }

    if ($profileWords.Count -gt 0) {
        $block.profiles = $profileWords
    }

    $kept = [List[object]]::new()
    $isCustom = { param ([object]$One) $null -eq $One.Id -or $One.Id -match $script:FirewallRuleGuidPattern }

    foreach ($one in $Held.Rule) {
        $part = 'computer.firewall.' + $script:FirewallRuleList[$one.Direction]
        $subject = & $script:FirewallRuleSubject -FirewallRule $one
        $copy = @(foreach ($other in $kept) {
                if ((& $isCustom -One $one) -and (& $isCustom -One $other) -and $other.Meaning -ceq $one.Meaning) {
                    $other
                }
            })

        if ($copy.Count -gt 0) {
            $reason = "is an identical copy of rule $($copy[0].Id); apply removes it"
            & $addCleanup -Part $part -Subject $subject -Reason $reason
            continue
        }

        $reason = & $script:FirewallRuleCleanupReason -FirewallRule $one

        if ($null -ne $reason) {
            & $addCleanup -Part $part -Subject $subject -Reason $reason
        }

        $kept.Add($one)
    }

    foreach ($direction in 'In', 'Out') {
        $words = @(foreach ($one in $kept) {
                if ($one.Direction -ceq $direction) { $one.Rule }
            })

        if ($words.Count -gt 0) {
            $block[$script:FirewallRuleList[$direction]] = $words
        }
    }

    foreach ($item in $Held.RuleKeyOnly) {
        $keyOnlyArgs = @{ Subject = $script:FirewallRuleKeySubject; Reason = $script:FirewallRuleKeyOnlyReason }
        & $addCleanup -Part 'computer.firewall' @keyOnlyArgs
    }

    $settings = $Held.IpsecSettings

    if ($settings.Setting.Count -gt 0) {
        $block.ipsecSettings = $settings.Setting
    }

    foreach ($item in $settings.KeyOnly) {
        $subject = $item.Key.Substring($script:FirewallProfileRoot.Length).TrimStart('\') + ' key'
        & $addCleanup -Part $script:IpsecWhere -Subject $subject -Reason $script:IpsecKeyOnlyReason
    }

    $keptConsec = [List[object]]::new()

    foreach ($one in $Held.ConnectionSecurityRule) {
        $copy = @($keptConsec | Where-Object -FilterScript { $_.Meaning -ceq $one.Meaning })

        if ($copy.Count -gt 0) {
            $reason = "is an identical copy of rule $($copy[0].Id); apply removes it"
            & $addCleanup -Part $script:ConnectionSecurityRuleWhere -Subject $one.Name -Reason $reason
            continue
        }

        if ($null -ne $one.Cleanup) {
            & $addCleanup -Part $script:ConnectionSecurityRuleWhere -Subject $one.Name -Reason $one.Cleanup
        }

        $keptConsec.Add($one)
    }

    # Decision 568: main mode rules as connection security rules, a Platform condition or a set's Name
    # a cleanup, listed after the sets.
    $keptMainMode = [List[object]]::new()
    $mainModeCleanup = [List[object]]::new()

    foreach ($one in $Held.MainModeRule) {
        $copy = @($keptMainMode | Where-Object -FilterScript { $_.Meaning -ceq $one.Meaning })
        $reason = if ($copy.Count -gt 0) {
            "is an identical copy of rule $($copy[0].Id); apply removes it"
        } else {
            $one.Cleanup
        }

        if ($null -ne $reason) {
            $mainModeCleanup.Add([pscustomobject]@{ Subject = $one.Name; Reason = $reason })
        }

        if ($copy.Count -eq 0) {
            $keptMainMode.Add($one)
        }
    }

    # The kept rules are what the import declares, so the sets pair as apply of it pairs them.
    $unusedArgs = @{ IpsecSettings = $settings; Held = @($Held.ConnectionSecurityRule); Declared = @($keptConsec) }
    $unusedArgs.MainModeRule = @($Held.MainModeRule)
    $unusedArgs.DeclaredMainModeRule = @($keptMainMode)

    foreach ($unused in & $script:ConnectionSecurityRuleUnused @unusedArgs) {
        $subject = "$($script:ConnectionSecurityRuleData.keys.($unused.Kind))\$($unused.Subkey)"
        & $addCleanup -Part $script:ConnectionSecurityRuleWhere -Subject $subject -Reason $unused.Reason
    }

    foreach ($pending in $mainModeCleanup) {
        & $addCleanup -Part $script:MainModeRuleWhere -Subject $pending.Subject -Reason $pending.Reason
    }

    if ($keptConsec.Count -gt 0) {
        $block.connectionSecurityRules = @(foreach ($one in $keptConsec) { $one.Rule })
    }

    if ($keptMainMode.Count -gt 0) {
        $block.mainModeRules = @(foreach ($one in $keptMainMode) { $one.Rule })
    }

    if ($block.Count -gt 0) {
        $block
    }
}

# Plan's firewall drift for one GPO (PRD-0017, PRD-0018): PolicyVersion, the profiles, the rules,
# the IPsec settings, then the connection security rules, each declared principal checked against
# the directory first (ADR-0009 rule 4).
$script:FirewallCompare = {
    [CmdletBinding()]
    param ([string]$Gpo, [object]$Held, [object]$Declared, [System.Collections.IDictionary]$NtAccountName)

    $settings = $Declared.FirewallIpsecSettings
    $consec = @($Declared.FirewallConnectionSecurityRule)
    # A definition made before decision 568 (a spec's) has no FirewallMainModeRule.
    $mainModeProperty = $Declared.PSObject.Properties['FirewallMainModeRule']
    $mainMode = @(if ($null -ne $mainModeProperty) { $mainModeProperty.Value })
    $heldMainMode = @($Held.MainModeRule)
    $wanted = @($Declared.FirewallProfile).Count + @($Declared.FirewallRule).Count + $consec.Count +
    $mainMode.Count -gt 0 -or $null -ne $settings
    $checkArgs = @{ Rule = @($Declared.FirewallRule); IpsecSettings = $settings; NtAccountName = $NtAccountName }
    & $script:FirewallCheck @checkArgs -Gpo $Gpo
    $versionArgs = @{ Gpo = $Gpo; Current = $Held.Version; HeldContent = $Held.Content; Declared = $wanted }
    Compare-FirewallPolicyVersion @versionArgs
    Compare-FirewallProfile -Gpo $Gpo -Current @($Held.Profile) -Desired @($Declared.FirewallProfile)
    Compare-FirewallRule -Gpo $Gpo -Current @($Held.Rule) -Desired @($Declared.FirewallRule)

    # Decision 304: apply never writes the key-only FirewallRules record, so plan reports its removal.
    foreach ($item in $Held.RuleKeyOnly) {
        $keyOnlyArgs = @{
            Kind       = 'gpo'
            Definition = $Gpo
            Part       = 'computer.firewall'
            Subject    = $script:FirewallRuleKeySubject
            Current    = $item.Key
            Desired    = $null
        }
        New-DriftItem @keyOnlyArgs -Action Remove -Cleanup $script:FirewallRuleKeyOnlyReason
    }

    Compare-IpsecSettings -Gpo $Gpo -Current $Held.IpsecSettings -Desired $settings
    $consecArgs = @{
        Current       = @($Held.ConnectionSecurityRule)
        Desired       = $consec
        IpsecSettings = $Held.IpsecSettings
        MainModeRule  = $heldMainMode
    }
    Compare-ConnectionSecurityRule -Gpo $Gpo @consecArgs -DesiredMainModeRule $mainMode

    # Only a GPO or definition holding main mode rules reaches src/engine/MainModeRule.ps1.
    if ($heldMainMode.Count + $mainMode.Count -gt 0) {
        Compare-MainModeRule -Gpo $Gpo -Current $heldMainMode -Desired $mainMode
    }
}
