# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The wireless network (IEEE 802.11) policy - PRD-0026, ADR-0022, decisions 305 and 316 to 321.
#
# GPMC holds a GPO's Vista-and-later wireless policy as one ms-net-ieee-80211-GroupPolicy object under
# the GPO's container, the whole policy in one XML attribute; at most one per GPO. A definition
# declares it as computer.wirelessPolicy in GPMC's dialog words (the Word). As wired's, the XML is
# read strictly, written as GPMC writes it and compared by meaning; a profile's ieee8021x block is
# wired's, read, checked and written by WiredPolicy.ps1's shared blocks (PRD-0026 build choice 5).

$script:WirelessPolicyWhere = 'computer.wirelessPolicy'
# The area's class and the container path its object sits under (ADR-0022 rule 2).
$script:WirelessPolicyClass = 'ms-net-ieee-80211-GroupPolicy'
$script:WirelessPolicyPath = 'CN=IEEE80211,CN=Windows,CN=Microsoft,CN=Machine'

# The XML namespaces GPMC writes, each captured (wireless probes 1 to 15).
$script:WirelessPolicyNamespace = @{
    Policy   = 'http://www.microsoft.com/networking/WLAN/policy/v1'
    Policy2  = 'http://www.microsoft.com/networking/WLAN/policy/v2'
    Policy3  = 'http://www.microsoft.com/networking/WLAN/policy/v3'
    Policy4  = 'http://www.microsoft.com/networking/WLAN/policy/v4'
    Profile  = 'http://www.microsoft.com/networking/WLAN/profile/v1'
    Profile2 = 'http://www.microsoft.com/networking/WLAN/profile/v2'
}

# The words and the XML's (decision 317, decision 318).
$script:WirelessPolicyType = [ordered]@{ infrastructure = 'ESS'; adHoc = 'IBSS' }
$script:WirelessPolicyAuthentication = [ordered]@{
    open              = 'open'
    shared            = 'shared'
    openWith8021x     = 'open'
    wpaEnterprise     = 'WPA'
    wpaPersonal       = 'WPAPSK'
    wpa2Enterprise    = 'WPA2'
    wpa2Personal      = 'WPA2PSK'
    wpa3Enterprise    = 'WPA3ENT'
    wpa3Enterprise192 = 'WPA3ENT192'
    wpa3Personal      = 'WPA3SAE'
}
$script:WirelessPolicyEncryption = [ordered]@{
    none    = 'none'
    wep     = 'WEP'
    tkip    = 'TKIP'
    aes     = 'AES'
    gcmp256 = 'GCMP256'
}
# The pairs GPMC's Security tab offers, by profile type (wireless probes 3, 5, 12 and 13).
$script:WirelessPolicyOffered = @{
    infrastructure = [ordered]@{
        open              = @('none', 'wep')
        shared            = @('none', 'wep')
        openWith8021x     = @('wep')
        wpaEnterprise     = @('tkip', 'aes')
        wpaPersonal       = @('tkip', 'aes')
        wpa2Enterprise    = @('tkip', 'aes')
        wpa2Personal      = @('tkip', 'aes')
        wpa3Enterprise    = @('aes')
        wpa3Enterprise192 = @('gcmp256')
        wpa3Personal      = @('aes')
    }
    adHoc          = [ordered]@{
        open         = @('none', 'wep')
        shared       = @('none', 'wep')
        wpa2Personal = @('aes')
    }
}
# Which authentications carry 802.1X, which offer FIPS (infrastructure only: wireless probes 7, 15),
# and which offer PMK caching and pre-authentication (wireless probes 5, 7, 13, 15).
$script:WirelessPolicyOneX = @('openWith8021x', 'wpaEnterprise', 'wpa2Enterprise', 'wpa3Enterprise',
    'wpa3Enterprise192')
$script:WirelessPolicyFips = @('wpaEnterprise', 'wpaPersonal', 'wpa2Enterprise', 'wpa2Personal', 'wpa3Enterprise',
    'wpa3Enterprise192', 'wpa3Personal')
$script:WirelessPolicyPmk = @('wpa2Enterprise', 'wpa3Enterprise', 'wpa3Enterprise192')
# GPMC's defaults: a new policy's flags (wireless probe 1) and a profile's greyed-out numbers.
$script:WirelessPolicyDefaultFlag = [ordered]@{
    showDeniedNetwork                    = $true
    allowEveryoneToCreateAllUserProfiles = $true
    onlyUseGPProfilesForAllowedNetworks  = $false
    enableSoftAP                         = $true
    enableWFD                            = $true
}
$script:WirelessPolicyPmkTtl = 720
$script:WirelessPolicyPmkSize = 128
$script:WirelessPolicyThrottle = 3

$script:WirelessPolicyAutoConfigReason = 'hold settings under useWindowsWlanAutoConfig false (profiles, ' +
'network permissions or flags), which clients ignore; apply removes them'
$script:WirelessPolicyExplicitCredsReason = 'hold enableExplicitCreds true, which GPMC leaves when Don''t ' +
'allow shared user credentials is unticked; apply removes it'
$script:WirelessPolicyGreyedReason = 'hold PMK caching or pre-authentication values GPMC greys out; ' +
'apply writes its defaults'
$script:WirelessPolicyShapeReason = 'are not in the form GPMC writes; apply rewrites them in GPMC''s form'

# An SSID as GPMC's hex: its Windows-1252 bytes, upper case (decision 321); $null when Windows-1252
# cannot hold it.
$script:WirelessPolicySsidHex = {
    [CmdletBinding()]
    param ([string]$Ssid)

    $encoding = [System.Text.Encoding]::GetEncoding(1252)
    $bytes = $encoding.GetBytes($Ssid)

    if ($encoding.GetString($bytes) -ceq $Ssid) {
        -join @($bytes | ForEach-Object -Process { $_.ToString('X2') })
    }
}

# A network list's lines: allowList or blockList, absent when empty.
$script:WirelessPolicyListXml = {
    [CmdletBinding()]
    param ([string]$Element, [object[]]$Network)

    if (@($Network).Count -gt 0) {
        "`t`t<$Element>"

        foreach ($one in $Network) {
            "`t`t`t<network>"
            "`t`t`t`t<networkName>" + (& $script:WiredPolicyEscape -Text $one['ssid']) + '</networkName>'
            "`t`t`t`t<networkType>$($script:WirelessPolicyType[$one['type']])</networkType>"
            "`t`t`t</network>"
        }

        "`t`t</$Element>"
    }
}

# One profile's lines (wireless probes 2, 7, 12, 13 and 15). HeldProfile, the GPO's profile of the same
# name or $null, keeps the order of its ieee8021x thumbprints.
$script:WirelessPolicyProfileXml = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$ProfileWord, [object]$HeldProfile)

    $space = $script:WirelessPolicyNamespace
    $flag = $script:WiredPolicyFlag
    $escape = $script:WiredPolicyEscape
    $infrastructure = $ProfileWord['type'] -ceq 'infrastructure'
    $authentication = $ProfileWord['authentication']
    $oneX = $ProfileWord.Contains('ieee8021x')
    "`t`t<WLANProfile xmlns=""$($space.Profile)"">"
    "`t`t`t<name>" + (& $escape -Text $ProfileWord['name']) + '</name>'
    "`t`t`t<SSIDConfig>"

    foreach ($ssid in $ProfileWord['ssids']) {
        "`t`t`t`t<SSID>"
        "`t`t`t`t`t<hex>$(& $script:WirelessPolicySsidHex -Ssid $ssid)</hex>"
        "`t`t`t`t`t<name>" + (& $escape -Text $ssid) + '</name>'
        "`t`t`t`t</SSID>"
    }

    "`t`t`t`t<nonBroadcast>$(& $flag -Value $ProfileWord['connectEvenIfNotBroadcasting'])</nonBroadcast>"
    "`t`t`t</SSIDConfig>"
    "`t`t`t<connectionType>$($script:WirelessPolicyType[$ProfileWord['type']])</connectionType>"

    if ($infrastructure) {
        $mode = if ($ProfileWord['connectAutomatically']) { 'auto' } else { 'manual' }
        "`t`t`t<connectionMode>$mode</connectionMode>"
        "`t`t`t<autoSwitch>$(& $flag -Value $ProfileWord['connectToMorePreferredNetwork'])</autoSwitch>"
    }

    "`t`t`t<MSM>"
    "`t`t`t`t<security>"
    "`t`t`t`t`t<authEncryption>"
    "`t`t`t`t`t`t<authentication>$($script:WirelessPolicyAuthentication[$authentication])</authentication>"
    "`t`t`t`t`t`t<encryption>$($script:WirelessPolicyEncryption[$ProfileWord['encryption']])</encryption>"
    "`t`t`t`t`t`t<useOneX>$(& $flag -Value $oneX)</useOneX>"

    if ($ProfileWord.Contains('fipsMode') -and $ProfileWord['fipsMode']) {
        "`t`t`t`t`t`t<FIPSMode xmlns=""$($space.Profile2)"">true</FIPSMode>"
    }

    "`t`t`t`t`t</authEncryption>"

    if ($infrastructure) {
        $throttle = $script:WirelessPolicyThrottle

        if ($ProfileWord.Contains('pmkCaching')) {
            $pmk = $ProfileWord['pmkCaching']
            $ttl = $script:WirelessPolicyPmkTtl
            $size = $script:WirelessPolicyPmkSize

            if ($pmk -is [System.Collections.IDictionary]) {
                "`t`t`t`t`t<PMKCacheMode>enabled</PMKCacheMode>"
                $ttl = $pmk['timeToLiveMinutes']
                $size = $pmk['entries']
            }

            "`t`t`t`t`t<PMKCacheTTL>$ttl</PMKCacheTTL>"
            "`t`t`t`t`t<PMKCacheSize>$size</PMKCacheSize>"
            $preAuthentication = $ProfileWord['preAuthentication']

            if ($preAuthentication -is [System.Collections.IDictionary]) {
                "`t`t`t`t`t<preAuthMode>enabled</preAuthMode>"
                $throttle = $preAuthentication['maxAttempts']
            }
        }

        "`t`t`t`t`t<preAuthThrottle>$throttle</preAuthThrottle>"
    }

    if ($oneX) {
        $heldBlock = if ($HeldProfile -is [System.Collections.IDictionary] -and
            $HeldProfile.Contains('ieee8021x')) {
            $HeldProfile['ieee8021x']
        }
        & $script:WiredPolicyOneXXml -Block $ProfileWord['ieee8021x'] -HeldBlock $heldBlock
    }

    "`t`t`t`t</security>"
    "`t`t`t</MSM>"
    "`t`t</WLANProfile>"
}

# The XML GPMC writes for a declared wireless policy (PRD-0026 build choice 8): CRLF, tab indent.
# Held, the GPO's policy or $null, keeps each profile's thumbprint order. Under
# useWindowsWlanAutoConfig false, the clean form: GPMC's defaults below it (decision 319).
$script:WirelessPolicyXml = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Word, [object]$Held)

    $space = $script:WirelessPolicyNamespace
    $flag = $script:WiredPolicyFlag
    $autoConfig = $Word['useWindowsWlanAutoConfig']
    $default = $script:WirelessPolicyDefaultFlag
    $permission = if ($autoConfig) { $Word['networkPermissions'] } else { $null }
    $line = [List[string]]::new()
    $line.Add('<?xml version="1.0"?>')
    $line.Add("<WLANPolicy xmlns=""$($space.Policy)"">")
    $line.Add("`t<name>" + (& $script:WiredPolicyEscape -Text $Word['name']) + '</name>')

    if ($Word['description'] -cne '') {
        $line.Add("`t<description>" + (& $script:WiredPolicyEscape -Text $Word['description']) + '</description>')
    }

    $flags = if ($null -ne $permission) {
        [ordered]@{
            showDeniedNetwork                    = $permission['allowUserToViewDeniedNetworks']
            allowEveryoneToCreateAllUserProfiles = $permission['allowEveryoneToCreateAllUserProfiles']
            onlyUseGPProfilesForAllowedNetworks  = $permission['onlyUseGroupPolicyProfilesForAllowedNetworks']
            enableSoftAP                         = -not $permission['dontAllowHostedNetworks']
            enableWFD                            = -not $permission['dontAllowWiFiDirectGroups']
        }
    } else {
        $default
    }

    $line.Add("`t<globalFlags>")
    $line.Add("`t`t<enableAutoConfig>" + (& $flag -Value $autoConfig) + '</enableAutoConfig>')
    $line.Add("`t`t<showDeniedNetwork>" + (& $flag -Value $flags['showDeniedNetwork']) + '</showDeniedNetwork>')
    $everyone = & $flag -Value $flags['allowEveryoneToCreateAllUserProfiles']
    $line.Add("`t`t<allowEveryoneToCreateAllUserProfiles>$everyone</allowEveryoneToCreateAllUserProfiles>")
    $only = & $flag -Value $flags['onlyUseGPProfilesForAllowedNetworks']
    $line.Add("`t`t<onlyUseGPProfilesForAllowedNetworks xmlns=""$($space.Policy2)"">$only" +
        '</onlyUseGPProfilesForAllowedNetworks>')
    $softAp = & $flag -Value $flags['enableSoftAP']
    $line.Add("`t`t<enableSoftAP xmlns=""$($space.Policy3)"">$softAp</enableSoftAP>")

    if ($null -ne $permission -and $permission['dontAllowSharedUserCredentials']) {
        $line.Add("`t`t<enableExplicitCreds xmlns=""$($space.Policy3)"">false</enableExplicitCreds>")
    }

    if ($null -ne $permission -and $permission['blockPeriodMinutes'] -isnot [string]) {
        $period = $permission['blockPeriodMinutes']
        $line.Add("`t`t<blockPeriod xmlns=""$($space.Policy3)"">$period</blockPeriod>")
    }

    $wfd = & $flag -Value $flags['enableWFD']
    $line.Add("`t`t<enableWFD xmlns=""$($space.Policy4)"">$wfd</enableWFD>")
    $line.Add("`t</globalFlags>")
    $line.Add("`t<networkFilter>")

    if ($null -ne $permission) {
        $listXml = $script:WirelessPolicyListXml
        $line.AddRange([string[]]@(& $listXml -Element 'allowList' -Network $permission['allow']))
        $line.AddRange([string[]]@(& $listXml -Element 'blockList' -Network $permission['deny']))
    }

    $adHoc = $null -ne $permission -and $permission['preventAdHocNetworks']
    $infrastructure = $null -ne $permission -and $permission['preventInfrastructureNetworks']
    $line.Add("`t`t<denyAllIBSS>" + (& $flag -Value $adHoc) + '</denyAllIBSS>')
    $line.Add("`t`t<denyAllESS>" + (& $flag -Value $infrastructure) + '</denyAllESS>')
    $line.Add("`t</networkFilter>")
    $profileWord = @(if ($autoConfig) { $Word['profiles'] })

    if ($profileWord.Count -gt 0) {
        $heldProfile = @{}

        if ($null -ne $Held -and $Held.Word.Contains('profiles')) {
            foreach ($one in $Held.Word['profiles']) {
                $heldProfile[$one['name']] = $one
            }
        }

        $line.Add("`t<profileList>")

        foreach ($one in $profileWord) {
            $line.AddRange([string[]]@(& $script:WirelessPolicyProfileXml -ProfileWord $one -HeldProfile (
                        $heldProfile[$one['name']])))
        }

        $line.Add("`t</profileList>")
    }

    $line.Add('</WLANPolicy>')

    ($line -join "`r`n") + "`r`n"
}

# One wireless policy as an object; its Word is the declaration import writes.
$script:WirelessPolicyObject = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Word,
        [string[]]$Leftover,
        [object]$PolicyGuid,
        [object]$DistinguishedName,
        [object]$PolicyData
    )

    [pscustomobject]@{
        PSTypeName        = 'GpoHammer.WirelessPolicy'
        Name              = $Word['name']
        Description       = $Word['description']
        Word              = $Word
        Leftover          = @($Leftover)
        PolicyGuid        = $PolicyGuid
        DistinguishedName = $DistinguishedName
        PolicyData        = $PolicyData
    }
}

# A held networkFilter list as entries of ssid and type, in the held order.
$script:WirelessPolicyListOf = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element)

    $space = $script:WirelessPolicyNamespace
    $found = [List[object]]::new()
    $listElement = & $script:WiredPolicyTake -Cursor $Cursor -Element $Element -Space $space.Policy -Optional

    if ($null -ne $listElement) {
        $list = & $script:WiredPolicyOpen -Element $listElement

        $networkArgs = @{ Cursor = $list; Element = 'network'; Space = $space.Policy; Optional = $true }

        while ($null -ne ($network = & $script:WiredPolicyTake @networkArgs)) {
            $entry = & $script:WiredPolicyOpen -Element $network
            $ssid = & $script:WiredPolicyValueOf -Cursor $entry -Element 'networkName' -Space $space.Policy
            $type = & $script:WiredPolicyValueOf -Cursor $entry -Element 'networkType' -Space $space.Policy
            & $script:WiredPolicyEnd -Cursor $entry
            $typeWord = @($script:WirelessPolicyType.Keys | Where-Object -FilterScript {
                    $script:WirelessPolicyType[$_] -ceq $type
                })

            if ($typeWord.Count -eq 0) {
                & $refuseHeld -Code 'wireless.network-type' (
                    "has networkType '$type' in $Element, which no probe captured")
            }

            $found.Add([ordered]@{ ssid = $ssid; type = $typeWord[0] })
        }

        & $script:WiredPolicyEnd -Cursor $list
    }

    , $found.ToArray()
}

# One held WLANProfile as its Word; cleanups into Leftover. Refusals name the caller's $policyWhere
# and the profile.
$script:WirelessPolicyProfileOf = {
    [CmdletBinding()]
    param ([System.Xml.XmlElement]$ProfileElement, [List[string]]$Leftover)

    $space = $script:WirelessPolicyNamespace
    $take = $script:WiredPolicyTake
    $end = $script:WiredPolicyEnd
    $value = $script:WiredPolicyValueOf
    $flagOf = $script:WiredPolicyFlagOf
    $numberOf = $script:WiredPolicyNumberOf
    $open = $script:WiredPolicyOpen
    $item = & $open -Element $ProfileElement
    $profileName = & $value -Cursor $item -Element 'name' -Space $space.Profile
    # From here refusals name the profile too; the shared readers find this $refuseHeld first.
    $profileWhere = "$policyWhere profile '$profileName'"
    $refuseHeld = {
        param ([Parameter(Mandatory)][string]$Code, [string]$Problem)
        $text = "$profileWhere $Problem"
        throw [GpoHammerException]::new($text, 'Precondition', $script:WiredPolicyAdr, $Code, $null)
    }
    $ssidConfig = & $open -Element (& $take -Cursor $item -Element 'SSIDConfig' -Space $space.Profile)
    $ssids = [List[string]]::new()

    $ssidArgs = @{ Cursor = $ssidConfig; Element = 'SSID'; Space = $space.Profile; Optional = $true }

    while ($null -ne ($ssidElement = & $take @ssidArgs)) {
        $ssid = & $open -Element $ssidElement
        $hex = & $value -Cursor $ssid -Element 'hex' -Space $space.Profile
        $ssidName = & $value -Cursor $ssid -Element 'name' -Space $space.Profile
        & $end -Cursor $ssid
        $derived = & $script:WirelessPolicySsidHex -Ssid $ssidName

        if ($null -eq $derived) {
            & $refuseHeld -Code 'wireless.ssid' "has SSID '$ssidName', which Windows-1252 cannot hold"
        }

        if ($hex -cne $derived) {
            & $refuseHeld -Code 'wireless.ssid' (
                "has SSID '$ssidName' with hex $hex, not its Windows-1252 bytes $derived")
        }

        $ssids.Add($ssidName)
    }

    if ($ssids.Count -eq 0) {
        & $refuseHeld -Code 'wireless.ssid-missing' 'has no SSID, which GPMC does not save'
    }

    $nonBroadcast = & $flagOf -Cursor $ssidConfig -Element 'nonBroadcast' -Space $space.Profile
    & $end -Cursor $ssidConfig
    $connectionType = & $value -Cursor $item -Element 'connectionType' -Space $space.Profile
    $typeWord = @($script:WirelessPolicyType.Keys | Where-Object -FilterScript {
            $script:WirelessPolicyType[$_] -ceq $connectionType
        })

    if ($typeWord.Count -eq 0) {
        & $refuseHeld -Code 'wireless.connection-type' (
            "has connectionType '$connectionType', which no probe captured")
    }

    $infrastructure = $typeWord[0] -ceq 'infrastructure'
    $connectionMode = & $value -Cursor $item -Element 'connectionMode' -Space $space.Profile -Optional
    $autoSwitch = & $flagOf -Cursor $item -Element 'autoSwitch' -Space $space.Profile -Optional

    if ($infrastructure -ne ($null -ne $connectionMode) -or $infrastructure -ne ($null -ne $autoSwitch)) {
        & $refuseHeld -Code 'wireless.connection-mode' (
            "has connectionMode or autoSwitch with connectionType $connectionType, which no probe " +
            'captured')
    }

    if ($infrastructure -and $connectionMode -cne 'auto' -and $connectionMode -cne 'manual') {
        & $refuseHeld -Code 'wireless.connection-mode' "has connectionMode '$connectionMode', not auto or manual"
    }

    $msm = & $open -Element (& $take -Cursor $item -Element 'MSM' -Space $space.Profile)
    & $end -Cursor $item
    $security = & $open -Element (& $take -Cursor $msm -Element 'security' -Space $space.Profile)
    & $end -Cursor $msm
    $auth = & $open -Element (& $take -Cursor $security -Element 'authEncryption' -Space $space.Profile)
    $authenticationXml = & $value -Cursor $auth -Element 'authentication' -Space $space.Profile
    $encryptionXml = & $value -Cursor $auth -Element 'encryption' -Space $space.Profile
    $useOneX = & $flagOf -Cursor $auth -Element 'useOneX' -Space $space.Profile
    $fips = & $flagOf -Cursor $auth -Element 'FIPSMode' -Space $space.Profile2 -Optional
    & $end -Cursor $auth
    $pmkMode = & $value -Cursor $security -Element 'PMKCacheMode' -Space $space.Profile -Optional
    $pmkTtl = & $numberOf -Cursor $security -Element 'PMKCacheTTL' -Space $space.Profile -Optional
    $pmkSize = & $numberOf -Cursor $security -Element 'PMKCacheSize' -Space $space.Profile -Optional
    $preAuthMode = & $value -Cursor $security -Element 'preAuthMode' -Space $space.Profile -Optional
    $throttle = & $numberOf -Cursor $security -Element 'preAuthThrottle' -Space $space.Profile -Optional
    $oneXElement = & $take -Cursor $security -Element 'OneX' -Space $script:WiredPolicyNamespace.OneX -Optional
    & $end -Cursor $security

    # The words: open with useOneX true is Open with 802.1X; otherwise one word per value.
    $authenticationWord = @($script:WirelessPolicyAuthentication.Keys | Where-Object -FilterScript {
            $script:WirelessPolicyAuthentication[$_] -ceq $authenticationXml -and
            ($_ -ceq 'openWith8021x') -eq ($authenticationXml -ceq 'open' -and $useOneX)
        })
    $encryptionWord = @($script:WirelessPolicyEncryption.Keys | Where-Object -FilterScript {
            $script:WirelessPolicyEncryption[$_] -ceq $encryptionXml
        })

    if ($authenticationWord.Count -eq 0 -or $encryptionWord.Count -eq 0) {
        & $refuseHeld -Code 'wireless.auth-pair' (
            "has authentication '$authenticationXml' and encryption '$encryptionXml', which no " +
            'probe captured')
    }

    $authentication = $authenticationWord[0]
    $encryption = $encryptionWord[0]
    $offered = $script:WirelessPolicyOffered[$typeWord[0]]

    if (-not $offered.Contains($authentication) -or $offered[$authentication] -cnotcontains $encryption) {
        & $refuseHeld -Code 'wireless.auth-pair' (
            "has $authentication with $encryption on an $($typeWord[0]) profile, a pair GPMC's " +
            'dialog does not offer')
    }

    $oneXWanted = $script:WirelessPolicyOneX -ccontains $authentication

    if ($useOneX -ne $oneXWanted -or $oneXWanted -ne ($null -ne $oneXElement)) {
        & $refuseHeld -Code 'wireless.onex' (
            "has useOneX $("$useOneX".ToLowerInvariant()) with authentication $authenticationXml " +
            'and ' + $(if ($null -eq $oneXElement) { 'no OneX block' } else { 'a OneX block' }) +
            ', which no probe captured')
    }

    $fipsOffered = $infrastructure -and $script:WirelessPolicyFips -ccontains $authentication

    if ($null -ne $fips -and -not $fipsOffered) {
        & $refuseHeld -Code 'wireless.fips' (
            "has FIPSMode on an $($typeWord[0]) $authentication profile, which GPMC does not offer")
    }

    $pmkOffered = $infrastructure -and $script:WirelessPolicyPmk -ccontains $authentication
    $pmkHeld = $null -ne $pmkMode -or $null -ne $pmkTtl -or $null -ne $pmkSize

    if ($pmkHeld -and -not $pmkOffered) {
        & $refuseHeld -Code 'wireless.pmk' (
            "has PMK caching on an $($typeWord[0]) $authentication profile, which no probe captured")
    }

    if ($pmkOffered -and ($null -eq $pmkTtl -or $null -eq $pmkSize)) {
        & $refuseHeld -Code 'wireless.pmk' (
            'has no PMKCacheTTL or PMKCacheSize, which every probe captured with PMK caching')
    }

    if ($null -ne $pmkMode -and $pmkMode -cne 'enabled') {
        & $refuseHeld -Code 'wireless.pmk' (
            "has PMKCacheMode '$pmkMode', which no probe captured (GPMC drops it when unticked)")
    }

    if ($null -ne $preAuthMode -and (-not $pmkOffered -or $preAuthMode -cnotin 'enabled', 'disabled')) {
        & $refuseHeld -Code 'wireless.preauth' (
            "has preAuthMode '$preAuthMode' with authentication $authentication, which no probe captured")
    }

    if ($infrastructure -ne ($null -ne $throttle)) {
        & $refuseHeld -Code 'wireless.preauth' (
            "has preAuthThrottle on an $($typeWord[0]) profile, or none on an infrastructure one, " +
            'which no probe captured')
    }

    $word = [ordered]@{
        name  = $profileName
        type  = $typeWord[0]
        ssids = $ssids.ToArray()
    }

    if ($infrastructure) {
        $word.connectAutomatically = $connectionMode -ceq 'auto'
        $word.connectToMorePreferredNetwork = $autoSwitch
    }

    $word.connectEvenIfNotBroadcasting = $nonBroadcast
    $word.authentication = $authentication
    $word.encryption = $encryption

    if ($fipsOffered) {
        $word.fipsMode = $fips -eq $true
    }

    # Greyed-out values GPMC keeps (wireless probe 15): the PMK numbers under PMK caching off, and the
    # pre-authentication values under pre-authentication off or greyed out by PMK caching off.
    $pmkOn = $null -ne $pmkMode
    $preAuthOn = $pmkOn -and $preAuthMode -ceq 'enabled'
    $throttleKept = $infrastructure -and -not $preAuthOn -and $throttle -ne $script:WirelessPolicyThrottle
    $preAuthKept = $null -ne $preAuthMode -and -not $preAuthOn
    $pmkKept = $pmkOffered -and -not $pmkOn -and
    ($pmkTtl -ne $script:WirelessPolicyPmkTtl -or $pmkSize -ne $script:WirelessPolicyPmkSize)

    if ($pmkOffered) {
        $word.pmkCaching = if ($pmkOn) {
            [ordered]@{ timeToLiveMinutes = $pmkTtl; entries = $pmkSize }
        } else {
            'off'
        }
        $word.preAuthentication = if ($preAuthOn) { [ordered]@{ maxAttempts = $throttle } } else { 'off' }
    }

    if ($throttleKept -or $preAuthKept -or $pmkKept) {
        $Leftover.Add($script:WirelessPolicyGreyedReason)
    }

    if ($oneXWanted) {
        $word.ieee8021x = & $script:WiredPolicyOneXOf -Block $oneXElement -Leftover $Leftover -Wireless $true
    }

    $word
}


function Get-WirelessPolicy {
    <#
        .SYNOPSIS
            Reads a GPO's wireless policy object (PRD-0026).

        .DESCRIPTION
            Returns one GpoHammer.WirelessPolicy: Name (the object's name), Description (its
            description attribute; decision 311), Word (the policy as computer.wirelessPolicy
            declares it), Leftover (each cleanup's reason: greyed-out values GPMC keeps, copies of
            the name or description that differ, or a form GPMC does not write), PolicyGuid,
            DistinguishedName and PolicyData (the XML as held).

            The XML is read element by element, in GPMC's order and namespaces. Refused, Category
            Precondition, naming the GPO, the policy, the profile and what was found: an element or
            value no probe captured; an authentication and encryption pair GPMC's dialog does not
            offer (decision 317); an SSID whose hex is not its Windows-1252 bytes (decision 321); in
            a profile's OneX, what wired refuses (decision 305) and a supplicantMode; a line break in
            the description.

        .PARAMETER Gpo
            The GPO, as refusals name it.

        .PARAMETER Name
            The object's name, its RDN's value.

        .PARAMETER Description
            The object's description attribute, or $null when it has none.

        .PARAMETER PolicyData
            The object's ms-net-ieee-80211-GP-PolicyData, the XML.

        .PARAMETER PolicyGuid
            The object's ms-net-ieee-80211-GP-PolicyGUID, kept on every edit.

        .PARAMETER DistinguishedName
            The object's distinguished name.

        .EXAMPLE
            $held = Get-WirelessPolicy -Gpo 'tier0-dc' -Name 'corp-wireless' -Description $null -PolicyData $xml

            Returns the GPO's wireless policy.

        .LINK
            docs/prd/0026-wireless-network-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WirelessPolicy')]
    param (
        # The GPO, as refusals name it.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The object's name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The object's description attribute.
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [object]$Description,

        # The XML.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$PolicyData,

        # The policy's own GUID.
        [Parameter()]
        [AllowNull()]
        [object]$PolicyGuid = $null,

        # The object's distinguished name.
        [Parameter()]
        [AllowNull()]
        [object]$DistinguishedName = $null
    )

    process {
        $policyWhere = "GPO $Gpo wireless policy '$Name'"
        $space = $script:WirelessPolicyNamespace
        # The shared readers refuse through $refuseHeld; a profile's reader defines its own.
        $refuseHeld = {
            param ([Parameter(Mandatory)][string]$Code, [string]$Problem)
            $text = "$policyWhere $Problem"
            throw [GpoHammerException]::new($text, 'Precondition', $script:WiredPolicyAdr, $Code, $null)
        }
        $open = $script:WiredPolicyOpen
        $take = $script:WiredPolicyTake
        $end = $script:WiredPolicyEnd
        $value = $script:WiredPolicyValueOf
        $flagOf = $script:WiredPolicyFlagOf
        $numberOf = $script:WiredPolicyNumberOf

        # No DTD and no resolver: the policy has neither, and an entity could reach the network.
        $settings = [System.Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($PolicyData), $settings)

        try {
            $document.Load($reader)
        } catch [System.Xml.XmlException] {
            $message = "$policyWhere is not well-formed XML: $($_.Exception.Message)"
            throw [GpoHammerException]::new($message, 'Precondition', $script:WiredPolicyAdr,
                'wireless.xml-malformed', $_.Exception)
        } finally {
            $reader.Dispose()
        }

        $leftover = [List[string]]::new()
        $root = $document.DocumentElement

        if ($root.get_LocalName() -cne 'WLANPolicy' -or $root.get_NamespaceURI() -cne $space.Policy) {
            & $refuseHeld -Code 'wireless.root' "holds $($root.get_LocalName()), not GPMC's WLANPolicy"
        }

        $top = & $open -Element $root
        $xmlName = & $value -Cursor $top -Element 'name' -Space $space.Policy
        $xmlDescription = & $value -Cursor $top -Element 'description' -Space $space.Policy -Optional
        $flags = & $open -Element (& $take -Cursor $top -Element 'globalFlags' -Space $space.Policy)
        $autoConfig = & $flagOf -Cursor $flags -Element 'enableAutoConfig' -Space $space.Policy
        $flag = [ordered]@{
            showDeniedNetwork                    = & $flagOf -Cursor $flags -Element 'showDeniedNetwork' -Space (
                $space.Policy)
            allowEveryoneToCreateAllUserProfiles = & $flagOf -Cursor $flags -Element (
                'allowEveryoneToCreateAllUserProfiles') -Space $space.Policy
            onlyUseGPProfilesForAllowedNetworks  = & $flagOf -Cursor $flags -Element (
                'onlyUseGPProfilesForAllowedNetworks') -Space $space.Policy2
            enableSoftAP                         = & $flagOf -Cursor $flags -Element 'enableSoftAP' -Space (
                $space.Policy3)
        }
        $explicit = & $flagOf -Cursor $flags -Element 'enableExplicitCreds' -Space $space.Policy3 -Optional
        $blockPeriod = & $numberOf -Cursor $flags -Element 'blockPeriod' -Space $space.Policy3 -Optional
        $flag.enableWFD = & $flagOf -Cursor $flags -Element 'enableWFD' -Space $space.Policy4
        & $end -Cursor $flags

        $filter = & $open -Element (& $take -Cursor $top -Element 'networkFilter' -Space $space.Policy)
        $allow = & $script:WirelessPolicyListOf -Cursor $filter -Element 'allowList'
        $deny = & $script:WirelessPolicyListOf -Cursor $filter -Element 'blockList'
        $denyAdHoc = & $flagOf -Cursor $filter -Element 'denyAllIBSS' -Space $space.Policy
        $denyInfrastructure = & $flagOf -Cursor $filter -Element 'denyAllESS' -Space $space.Policy
        & $end -Cursor $filter

        $profileWord = [List[object]]::new()
        $listElement = & $take -Cursor $top -Element 'profileList' -Space $space.Policy -Optional
        & $end -Cursor $top

        if ($null -ne $listElement) {
            $list = & $open -Element $listElement
            $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

            $profileArgs = @{ Cursor = $list; Element = 'WLANProfile'; Space = $space.Profile; Optional = $true }

            while ($null -ne ($one = & $take @profileArgs)) {
                $item = & $script:WirelessPolicyProfileOf -ProfileElement $one -Leftover $leftover

                if (-not $seen.Add($item['name'])) {
                    & $refuseHeld -Code 'wireless.profile-twice' "has two profiles named '$($item['name'])'"
                }

                $profileWord.Add($item)
            }

            & $end -Cursor $list
        }

        $heldDescription = if ($null -ne $Description) { [string]$Description } else { '' }

        if ($heldDescription -match '[\r\n]') {
            & $refuseHeld -Code 'wireless.line-break' 'has a line break in its description, which GPMC strips'
        }

        if ($heldDescription -cne [string]$xmlDescription) {
            $leftover.Add($script:WiredPolicyDescriptionReason)
        }

        if ($xmlName -cne $Name) {
            $leftover.Add($script:WiredPolicyNameReason)
        }

        $word = [ordered]@{ name = $Name; description = $heldDescription; useWindowsWlanAutoConfig = $autoConfig }

        if ($autoConfig) {
            if ($explicit -eq $true) {
                $leftover.Add($script:WirelessPolicyExplicitCredsReason)
            }

            $word.networkPermissions = [ordered]@{
                allow                                        = $allow
                deny                                         = $deny
                preventAdHocNetworks                         = $denyAdHoc
                preventInfrastructureNetworks                = $denyInfrastructure
                allowUserToViewDeniedNetworks                = $flag['showDeniedNetwork']
                allowEveryoneToCreateAllUserProfiles         = $flag['allowEveryoneToCreateAllUserProfiles']
                onlyUseGroupPolicyProfilesForAllowedNetworks = $flag['onlyUseGPProfilesForAllowedNetworks']
                dontAllowHostedNetworks                      = -not $flag['enableSoftAP']
                dontAllowSharedUserCredentials               = $explicit -eq $false
                blockPeriodMinutes                           = if ($null -ne $blockPeriod) {
                    $blockPeriod
                } else {
                    'none'
                }
                dontAllowWiFiDirectGroups                    = -not $flag['enableWFD']
            }
            $word.profiles = $profileWord.ToArray()
        } else {
            # Auto Config off greys out everything below it: one reason covers what was held.
            $kept = @($leftover | Where-Object -FilterScript {
                    $_ -ceq $script:WiredPolicyDescriptionReason -or $_ -ceq $script:WiredPolicyNameReason
                })
            $leftover.Clear()
            $leftover.AddRange([string[]]$kept)
            $flagChanged = @($script:WirelessPolicyDefaultFlag.Keys | Where-Object -FilterScript {
                    $flag[$_] -ne $script:WirelessPolicyDefaultFlag[$_]
                }).Count -gt 0

            if ($flagChanged -or $null -ne $explicit -or $null -ne $blockPeriod -or $allow.Count -gt 0 -or
                $deny.Count -gt 0 -or $denyAdHoc -or $denyInfrastructure -or $profileWord.Count -gt 0) {
                $leftover.Insert(0, $script:WirelessPolicyAutoConfigReason)
            }
        }

        $distinct = @($leftover | Select-Object -Unique)
        $objectArgs = @{
            PolicyGuid        = $PolicyGuid
            DistinguishedName = $DistinguishedName
            PolicyData        = $PolicyData
        }
        $policy = & $script:WirelessPolicyObject -Word $word -Leftover $distinct @objectArgs

        if ($distinct.Count -eq 0 -and (& $script:WirelessPolicyXml -Word $word -Held $policy) -cne $PolicyData) {
            $policy.Leftover = @($script:WirelessPolicyShapeReason)
        }

        $policy
    }
}


# The declaration checks only New-WirelessPolicy makes; wired's shared ones are in WiredPolicy.ps1. A
# refusal goes through the caller's $refuseDeclared, Category Schema.
# A declared SSID: text Windows-1252 can hold, 1 to 32 bytes, no control character (decision 321).
$script:WirelessPolicyDeclaredSsid = {
    [CmdletBinding()]
    param ([object]$Ssid, [string]$Where)

    if ($Ssid -isnot [string] -or $Ssid -ceq '') {
        & $refuseDeclared -Where $Where -Problem "is '$Ssid', not an SSID"
    }

    if ($Ssid -match '\p{Cc}') {
        & $refuseDeclared -Where $Where -Problem "'$Ssid' has a control character, which no probe captured"
    }

    $hex = & $script:WirelessPolicySsidHex -Ssid $Ssid

    if ($null -eq $hex) {
        $problem = "'$Ssid' has a character Windows-1252 cannot hold, which GPMC cannot write"
        & $refuseDeclared -Where $Where -Problem $problem
    }

    if ($hex.Length -gt 64) {
        & $refuseDeclared -Where $Where -Problem "'$Ssid' is over 32 bytes, the most an SSID holds"
    }

    $Ssid
}

# A declared allow or deny list as entries of ssid and type: a set (decision 318), each entry once.
$script:WirelessPolicyDeclaredList = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string]$Field)

    $list = $Block[$Field]
    $listWhere = "$Where.$Field"
    $found = [List[object]]::new()
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)

    if ($list -isnot [System.Collections.IList]) {
        & $refuseDeclared -Where $listWhere -Problem 'is not a list of networks; write [] for none'
    }

    foreach ($entry in $list) {
        $entryArgs = @{ Block = $entry; Where = $listWhere }
        & $script:WiredPolicyDeclaredFields @entryArgs -Field @('ssid', 'type') -What 'a network'
        $ssid = & $script:WirelessPolicyDeclaredSsid -Ssid $entry['ssid'] -Where "$listWhere.ssid"
        $type = & $script:WiredPolicyDeclaredWord @entryArgs -Field 'type' -Allowed (
            @($script:WirelessPolicyType.Keys))

        if (-not $seen.Add("$type`t$ssid")) {
            & $refuseDeclared -Where $listWhere -Problem "has the $type network '$ssid' twice"
        }

        $found.Add([ordered]@{ ssid = $ssid; type = $type })
    }

    , $found.ToArray()
}

# A declared profile as its Word, in the reader's key order: only the keys GPMC's dialog shows for its
# type and security (PRD-0026 build choice 4).
$script:WirelessPolicyDeclaredProfile = {
    [CmdletBinding()]
    param ([object]$Declared, [string]$Where)

    $fieldsOf = $script:WiredPolicyDeclaredFields
    $switchOf = $script:WiredPolicyDeclaredSwitch
    $numberOf = $script:WiredPolicyDeclaredNumber
    $wordOf = $script:WiredPolicyDeclaredWord
    $offOr = $script:WiredPolicyDeclaredOffOr

    if ($Declared -isnot [System.Collections.IDictionary]) {
        & $refuseDeclared -Where $Where -Problem 'is not a mapping of a wireless profile''s fields'
    }

    $profileArgs = @{ Block = $Declared; Where = $Where }
    $type = & $wordOf @profileArgs -Field 'type' -Allowed @($script:WirelessPolicyType.Keys)
    $authentication = & $wordOf @profileArgs -Field 'authentication' -Allowed (
        @($script:WirelessPolicyAuthentication.Keys))
    $encryption = & $wordOf @profileArgs -Field 'encryption' -Allowed @($script:WirelessPolicyEncryption.Keys)
    $offered = $script:WirelessPolicyOffered[$type]

    if (-not $offered.Contains($authentication) -or $offered[$authentication] -cnotcontains $encryption) {
        & $refuseDeclared -Where $Where -Problem ("declares $authentication with $encryption on an $type " +
            'profile, a pair GPMC''s dialog does not offer')
    }

    $infrastructure = $type -ceq 'infrastructure'
    $fipsOffered = $infrastructure -and $script:WirelessPolicyFips -ccontains $authentication
    $pmkOffered = $infrastructure -and $script:WirelessPolicyPmk -ccontains $authentication
    $oneX = $script:WirelessPolicyOneX -ccontains $authentication
    $field = @('name', 'type', 'ssids') +
    @(if ($infrastructure) { 'connectAutomatically'; 'connectToMorePreferredNetwork' }) +
    @('connectEvenIfNotBroadcasting', 'authentication', 'encryption') +
    @(if ($fipsOffered) { 'fipsMode' }) +
    @(if ($pmkOffered) { 'pmkCaching'; 'preAuthentication' }) +
    @(if ($oneX) { 'ieee8021x' })
    & $fieldsOf @profileArgs -Field $field -What "an $type $authentication profile"
    $profileName = $Declared['name']

    if ($profileName -isnot [string] -or $profileName -ceq '' -or $profileName -match '\p{Cc}') {
        & $refuseDeclared -Where "$Where.name" -Problem "is '$profileName', not a profile name"
    }

    $ssidList = $Declared['ssids']
    $ssidWhere = "$Where.ssids"

    if ($ssidList -isnot [System.Collections.IList] -or $ssidList.Count -eq 0) {
        & $refuseDeclared -Where $ssidWhere -Problem 'is not a list of one SSID or more'
    }

    $ssids = [List[string]]::new()
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)

    foreach ($one in $ssidList) {
        $ssid = & $script:WirelessPolicyDeclaredSsid -Ssid $one -Where $ssidWhere

        if (-not $seen.Add($ssid)) {
            & $refuseDeclared -Where $ssidWhere -Problem "has '$ssid' twice"
        }

        $ssids.Add($ssid)
    }

    $word = [ordered]@{ name = $profileName; type = $type; ssids = $ssids.ToArray() }

    if ($infrastructure) {
        $word.connectAutomatically = & $switchOf @profileArgs -Field 'connectAutomatically'
        $word.connectToMorePreferredNetwork = & $switchOf @profileArgs -Field 'connectToMorePreferredNetwork'
    }

    $word.connectEvenIfNotBroadcasting = & $switchOf @profileArgs -Field 'connectEvenIfNotBroadcasting'
    $word.authentication = $authentication
    $word.encryption = $encryption

    if ($fipsOffered) {
        $word.fipsMode = & $switchOf @profileArgs -Field 'fipsMode'
    }

    if ($pmkOffered) {
        $pmkDeclared = $Declared['pmkCaching']
        $word.pmkCaching = 'off'

        if (-not (& $offOr -Value $pmkDeclared -Off 'off')) {
            $pmkArgs = @{ Block = $pmkDeclared; Where = "$Where.pmkCaching" }
            & $fieldsOf @pmkArgs -Field @('timeToLiveMinutes', 'entries') -What 'pmkCaching, or off'
            $word.pmkCaching = [ordered]@{
                timeToLiveMinutes = & $numberOf @pmkArgs -Field 'timeToLiveMinutes'
                entries           = & $numberOf @pmkArgs -Field 'entries'
            }
        }

        $preAuthDeclared = $Declared['preAuthentication']
        $word.preAuthentication = 'off'

        if (-not (& $offOr -Value $preAuthDeclared -Off 'off')) {
            $preAuthArgs = @{ Block = $preAuthDeclared; Where = "$Where.preAuthentication" }

            if ($word.pmkCaching -is [string]) {
                $problem = 'is declared with pmkCaching off, where GPMC greys it out; ' +
                'write off'
                & $refuseDeclared @preAuthArgs -Problem $problem
            }

            & $fieldsOf @preAuthArgs -Field @('maxAttempts') -What 'preAuthentication, or off'
            $word.preAuthentication = [ordered]@{ maxAttempts = & $numberOf @preAuthArgs -Field 'maxAttempts' }
        }
    }

    if ($oneX) {
        $ieeeWhere = "$Where.ieee8021x"
        $ieeeDeclared = $Declared['ieee8021x']

        if (& $offOr -Value $ieeeDeclared -Off 'off') {
            $problem = "is off, but a $authentication profile carries 802.1X; declare its block"
            & $refuseDeclared -Where $ieeeWhere -Problem $problem
        }

        $oneXArgs = @{ Declared = $ieeeDeclared; Where = $ieeeWhere; Wireless = $true }
        $word.ieee8021x = & $script:WiredPolicyOneXDeclared @oneXArgs
    }

    $word
}


function New-WirelessPolicy {
    <#
        .SYNOPSIS
            Builds a wireless policy from its declaration (PRD-0026).

        .DESCRIPTION
            Returns one GpoHammer.WirelessPolicy (see Get-WirelessPolicy) with no PolicyGuid,
            DistinguishedName or PolicyData: Word is the declaration, its numbers as integers.

            Every field is declared (decision 310), a profile's only those GPMC's dialog shows for its
            type and security (PRD-0026 build choice 4). Refused, Category Schema, naming the field: a
            mapping with a field missing or one it does not have; a value of the wrong kind or outside
            its words; a name needing RDN escaping (ADR-0022 rule 7) or a description with a line
            break (decision 311); anything under useWindowsWlanAutoConfig false (decision 319); an
            authentication and encryption pair GPMC's dialog does not offer (decision 317); two
            profiles of one name, ignoring case (build choice 3), one SSID twice in a profile, or one
            network twice in a list; an SSID Windows-1252 cannot hold (decision 321), over 32 bytes or
            with a control character; preAuthentication under pmkCaching off (wireless probe 15); a
            profile's ieee8021x off, or one wired's refuses, or with eapolStartMessage (build choice 5).

        .PARAMETER Declaration
            The definition's computer.wirelessPolicy, a dictionary.

        .EXAMPLE
            $declared = New-WirelessPolicy -Declaration $content.computer.wirelessPolicy

            Returns the declared wireless policy.

        .LINK
            docs/prd/0026-wireless-network-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WirelessPolicy')]
    param (
        # The definition's computer.wirelessPolicy.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $refuseDeclared = {
            param ([string]$Where, [string]$Problem)
            $text = "$Where $Problem"
            throw [GpoHammerException]::new($text, 'Schema', $script:WiredPolicyAdr, 'wireless.declared', $null)
        }
        $map = [System.Collections.IDictionary]
        $fieldsOf = $script:WiredPolicyDeclaredFields
        $switchOf = $script:WiredPolicyDeclaredSwitch
        $numberOf = $script:WiredPolicyDeclaredNumber
        $offOr = $script:WiredPolicyDeclaredOffOr

        $where = $script:WirelessPolicyWhere
        $general = @('name', 'description', 'useWindowsWlanAutoConfig')

        if ($Declaration -isnot $map) {
            & $refuseDeclared -Where $where -Problem 'is not a mapping of a wireless policy''s fields'
        }

        $autoConfig = $Declaration['useWindowsWlanAutoConfig']

        if ($autoConfig -is [bool] -and -not $autoConfig) {
            foreach ($key in @($Declaration.Keys)) {
                if ($general -cnotcontains [string]$key) {
                    $problem = "has '$key' under useWindowsWlanAutoConfig false; nothing below it is " +
                    'declared'
                    & $refuseDeclared -Where $where -Problem $problem
                }
            }

            & $fieldsOf -Block $Declaration -Where $where -Field $general -What 'a wireless policy'
        } else {
            $all = $general + @('networkPermissions', 'profiles')
            & $fieldsOf -Block $Declaration -Where $where -Field $all -What 'a wireless policy'
        }

        $name = $Declaration['name']

        if ($name -isnot [string] -or $name -ceq '') {
            & $refuseDeclared -Where "$where.name" -Problem "is '$name', not a policy name"
        }

        if ($name -match '[,+"\\<>;=]|^[# ]|\s$|\p{Cc}') {
            & $refuseDeclared -Where "$where.name" -Problem ("'$name' needs RDN escaping, which GPMC is not " +
                'captured writing')
        }

        $text = $Declaration['description']

        if ($text -isnot [string]) {
            & $refuseDeclared -Where "$where.description" -Problem "is '$text', not text; write '' for none"
        }

        if ($text -match '[\r\n]') {
            $problem = 'has a line break, which GPMC strips'
            & $refuseDeclared -Where "$where.description" -Problem $problem
        }

        $null = & $switchOf -Block $Declaration -Where $where -Field 'useWindowsWlanAutoConfig'
        $word = [ordered]@{ name = $name; description = $text; useWindowsWlanAutoConfig = $autoConfig }

        if ($autoConfig) {
            $permissionArgs = @{ Block = $Declaration['networkPermissions']; Where = "$where.networkPermissions" }
            $switchField = @('preventAdHocNetworks', 'preventInfrastructureNetworks',
                'allowUserToViewDeniedNetworks', 'allowEveryoneToCreateAllUserProfiles',
                'onlyUseGroupPolicyProfilesForAllowedNetworks', 'dontAllowHostedNetworks',
                'dontAllowSharedUserCredentials')
            $permissionField = @('allow', 'deny') + $switchField + @('blockPeriodMinutes',
                'dontAllowWiFiDirectGroups')
            & $fieldsOf @permissionArgs -Field $permissionField -What 'networkPermissions'
            $permission = [ordered]@{
                allow = & $script:WirelessPolicyDeclaredList @permissionArgs -Field 'allow'
                deny  = & $script:WirelessPolicyDeclaredList @permissionArgs -Field 'deny'
            }

            foreach ($field in $switchField) {
                $permission[$field] = & $switchOf @permissionArgs -Field $field
            }

            $permission.blockPeriodMinutes = if (& $offOr -Value $permissionArgs.Block['blockPeriodMinutes'] -Off (
                    'none')) {
                'none'
            } else {
                & $numberOf @permissionArgs -Field 'blockPeriodMinutes'
            }
            $permission.dontAllowWiFiDirectGroups = & $switchOf @permissionArgs -Field 'dontAllowWiFiDirectGroups'
            $word.networkPermissions = $permission

            $profileList = $Declaration['profiles']
            $profileWord = [List[object]]::new()
            $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

            if ($profileList -isnot [System.Collections.IList]) {
                & $refuseDeclared -Where "$where.profiles" -Problem 'is not a list of profiles; write [] for none'
            }

            for ($at = 0; $at -lt $profileList.Count; $at++) {
                $profileWhere = "$where.profiles[$at]"
                $one = & $script:WirelessPolicyDeclaredProfile -Declared $profileList[$at] -Where $profileWhere

                if (-not $seen.Add($one['name'])) {
                    $problem = "is a second profile named '$($one['name'])', ignoring case"
                    & $refuseDeclared -Where $profileWhere -Problem $problem
                }

                $profileWord.Add($one)
            }

            $word.profiles = $profileWord.ToArray()
        }

        $noneArgs = @{ PolicyGuid = $null; DistinguishedName = $null; PolicyData = $null }
        & $script:WirelessPolicyObject -Word $word -Leftover @() @noneArgs
    }
}


# A Word's copy for WiredPolicyDiff: a profile's ssids as one text, so their order counts (PRD-0026
# build choice 2), the allow and deny lists as one sorted text, so they compare as sets (decision
# 318); a policy's without its profiles, which Compare-WirelessPolicy keys by name.
$script:WirelessPolicyKeyed = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Word)

    $copy = [ordered]@{}

    foreach ($key in @($Word.Keys)) {
        if ($key -ceq 'ssids') {
            $copy[$key] = @($Word[$key]) -join "`n"
        } elseif ($key -ceq 'networkPermissions') {
            $permission = [ordered]@{}

            foreach ($field in @($Word[$key].Keys)) {
                if ($field -cin 'allow', 'deny') {
                    $entry = [string[]]@($Word[$key][$field] | ForEach-Object -Process {
                            "$($_['type'])`t$($_['ssid'])"
                        })
                    [array]::Sort($entry, [StringComparer]::Ordinal)
                    $permission[$field] = $entry -join "`n"
                } else {
                    $permission[$field] = $Word[$key][$field]
                }
            }

            $copy[$key] = $permission
        } elseif ($key -cne 'profiles') {
            $copy[$key] = $Word[$key]
        }
    }

    $copy
}

# The value at a dotted path in a Word, or $null; a list stays a list.
$script:WirelessPolicyValueAt = {
    [CmdletBinding()]
    param ([object]$Word, [string]$Path)

    $at = $Word

    foreach ($key in $Path.Split('.')) {
        if ($at -is [System.Collections.IDictionary] -and $at.Contains($key)) {
            $at = $at[$key]
        } else {
            $at = $null
        }
    }

    , $at
}

# The fields two Words differ in, into Found, each Subject behind Prefix and holding the Words' own
# values.
$script:WirelessPolicyFound = {
    [CmdletBinding()]
    param ([string]$Prefix, [object]$Now, [object]$Next, [List[object]]$Found)

    $part = [List[object]]::new()
    $nowKeyed = & $script:WirelessPolicyKeyed -Word $Now
    $nextKeyed = & $script:WirelessPolicyKeyed -Word $Next
    & $script:WiredPolicyDiff -Path '' -Now $nowKeyed -Next $nextKeyed -Found $part

    foreach ($one in $part) {
        $current = & $script:WirelessPolicyValueAt -Word $Now -Path $one.Subject
        $desired = & $script:WirelessPolicyValueAt -Word $Next -Path $one.Subject
        $Found.Add([pscustomobject]@{
                Subject = "$Prefix$($one.Subject)"
                Action  = $one.Action
                Current = $current
                Desired = $desired
            })
    }
}


function Compare-WirelessPolicy {
    <#
        .SYNOPSIS
            Compares a GPO's wireless policy, held and declared (PRD-0026).

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.wirelessPolicy. With both: one item per
            field that differs, Subject its dotted path (networkPermissions.allow), in declaration
            order; allow and deny compare as sets (decision 318), a profile's ssids in order and its
            thumbprints as sets. Profiles are keyed by name, ignoring case (PRD-0026 build choice 3):
            a field of one is Subject profiles['corp'].encryption, a profile on one side only is an
            Add or a Remove, and a change in the order of the profiles both hold is one item, Subject
            profiles (build choice 2). When no field differs but the held policy has leftovers, one
            item, a cleanup. With one side, one Add or Remove of the policy, Subject its name.

        .PARAMETER Gpo
            The GPO, by definition name.

        .PARAMETER Current
            The GPO's wireless policy, from Get-WirelessPolicy, or $null when it holds none.

        .PARAMETER Desired
            The definition's wireless policy, from New-WirelessPolicy, or $null when it declares none.

        .EXAMPLE
            $drift = Compare-WirelessPolicy -Gpo 'tier0-dc' -Current $held -Desired $declared

            Returns one item per field that differs.

        .LINK
            docs/prd/0026-wireless-network-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's wireless policy.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.WirelessPolicy')]
        [object]$Current,

        # The definition's wireless policy.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.WirelessPolicy')]
        [object]$Desired
    )

    process {
        $itemArgs = @{ Kind = 'gpo'; Definition = $Gpo; Part = $script:WirelessPolicyWhere }

        if ($null -eq $Current -and $null -ne $Desired) {
            New-DriftItem @itemArgs -Subject $Desired.Name -Action 'Add' -Current $null -Desired $Desired.Name
        } elseif ($null -ne $Current -and $null -eq $Desired) {
            New-DriftItem @itemArgs -Subject $Current.Name -Action 'Remove' -Current $Current.Name -Desired $null
        } elseif ($null -ne $Current) {
            $found = [List[object]]::new()
            & $script:WirelessPolicyFound -Prefix '' -Now $Current.Word -Next $Desired.Word -Found $found
            $heldProfile = @(if ($Current.Word.Contains('profiles')) { $Current.Word['profiles'] })
            $declaredProfile = @(if ($Desired.Word.Contains('profiles')) { $Desired.Word['profiles'] })
            $heldByName = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
            $declaredByName = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

            foreach ($one in $heldProfile) {
                $heldByName[$one['name']] = $one
            }

            foreach ($one in $declaredProfile) {
                $declaredByName[$one['name']] = $one
                $subject = "profiles['$($one['name'])']"

                if ($heldByName.ContainsKey($one['name'])) {
                    $foundArgs = @{ Now = $heldByName[$one['name']]; Next = $one; Found = $found }
                    & $script:WirelessPolicyFound -Prefix "$subject." @foundArgs
                } else {
                    $found.Add([pscustomobject]@{
                            Subject = $subject; Action = 'Add'; Current = $null; Desired = $one['name']
                        })
                }
            }

            foreach ($one in $heldProfile) {
                if (-not $declaredByName.ContainsKey($one['name'])) {
                    $found.Add([pscustomobject]@{
                            Subject = "profiles['$($one['name'])']"; Action = 'Remove'; Current = $one['name']
                            Desired = $null
                        })
                }
            }

            # The preference order of the profiles both hold (wireless probe 10).
            $heldOrder = [string[]]@($heldProfile | ForEach-Object -Process { $_['name'] } |
                    Where-Object -FilterScript { $declaredByName.ContainsKey($_) })
            $declaredOrder = [string[]]@($declaredProfile | ForEach-Object -Process { $_['name'] } |
                    Where-Object -FilterScript { $heldByName.ContainsKey($_) })
            $moved = @(for ($at = 0; $at -lt $heldOrder.Count; $at++) {
                    if (-not [string]::Equals($heldOrder[$at], $declaredOrder[$at],
                            [StringComparison]::OrdinalIgnoreCase)) {
                        $at
                    }
                }).Count -gt 0

            if ($moved) {
                $found.Add([pscustomobject]@{
                        Subject = 'profiles'; Action = 'Change'
                        Current = [string[]]@($heldProfile | ForEach-Object -Process { $_['name'] })
                        Desired = [string[]]@($declaredProfile | ForEach-Object -Process { $_['name'] })
                    })
            }

            foreach ($one in $found) {
                New-DriftItem @itemArgs -Subject $one.Subject -Action $one.Action -Current $one.Current -Desired (
                    $one.Desired)
            }

            if ($found.Count -eq 0 -and @($Current.Leftover).Count -gt 0) {
                $cleanupArgs = @{ Subject = 'PolicyData'; Action = 'Change'; Current = $Current.Name }
                $cleanup = @($Current.Leftover) -join '; '
                New-DriftItem @itemArgs @cleanupArgs -Desired $Desired.Name -Cleanup $cleanup
            }
        }
    }
}
