# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The wired network (IEEE 802.3) policy - PRD-0024, ADR-0022, decisions 305 and 309 to 311.
#
# GPMC holds a GPO's wired policy as one ms-net-ieee-8023-GroupPolicy object under the GPO's container,
# the whole policy in one XML attribute; at most one per GPO. A definition declares it as
# computer.wiredPolicy in GPMC's dialog words (the Word). The XML is read strictly: every element, in
# GPMC's order and namespace, with the values the probes captured (tests/fixtures/netpolicy/); anything
# else is refused by name. It is written as GPMC writes it, byte for byte, and compared by meaning.

$script:WiredPolicyAdr = 'docs/adr/0022-gpo-content-as-ad-objects.md'
$script:WiredPolicyWhere = 'computer.wiredPolicy'
# The area's class and the container path its object sits under (ADR-0022 rule 2).
$script:WiredPolicyClass = 'ms-net-ieee-8023-GroupPolicy'
$script:WiredPolicyPath = 'CN=IEEE8023,CN=Windows,CN=Microsoft,CN=Machine'

# The XML namespaces GPMC writes, each captured (probes 1 to 17).
$script:WiredPolicyNamespace = @{
    Policy  = 'http://www.microsoft.com/networking/LAN/policy/v1'
    Policy2 = 'http://www.microsoft.com/networking/LAN/policy/v2'
    Profile = 'http://www.microsoft.com/networking/LAN/profile/v1'
    OneX    = 'http://www.microsoft.com/networking/OneX/v1'
    Host    = 'http://www.microsoft.com/provisioning/EapHostConfig'
    Common  = 'http://www.microsoft.com/provisioning/EapCommon'
    Base    = 'http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1'
    Peap    = 'http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1'
    Peap2   = 'http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2'
    Peap3   = 'http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV3'
    Chap    = 'http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1'
    Tls     = 'http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1'
    Tls2    = 'http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2'
    Tls3    = 'http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV3'
}

# The dialogs' words and the XML's (probes 5, 7 and 8).
$script:WiredPolicyMode = [ordered]@{
    userOrComputer = 'machineOrUser'
    computerOnly   = 'machine'
    user           = 'user'
    guest          = 'guest'
}
$script:WiredPolicyEapol = [ordered]@{
    dontTransmit         = 'inhibitTransmission'
    transmit             = 'includeLearning'
    transmitPerIeee8021x = 'compliant'
}
$script:WiredPolicySignOn = [ordered]@{ beforeUserLogon = 'preLogon'; afterUserLogon = 'postLogon' }
$script:WiredPolicyNotification = @(
    'dontAskUser', 'tellUserIfServerNameOrRootNotSpecified', 'tellUserIfServerIdentityCantBeVerified'
)
# The EAP methods GPMC offers that are not built (decision 305), by EAP type.
$script:WiredPolicyRefusedMethod = @{
    18 = 'EAP-SIM'
    21 = 'EAP-TTLS'
    23 = 'EAP-AKA'
    50 = "EAP-AKA'"
    55 = 'Tunnel EAP (TEAP)'
}

$script:WiredPolicyAutoConfigReason = 'hold settings under useWindowsWiredAutoConfig false (a block period, ' +
'shared credentials refused or 802.1X), which clients ignore; apply removes them'
$script:WiredPolicyVerifyReason = 'hold server names, trusted roots or a notification under ' +
'verifyServerCertificate false, which clients ignore; apply removes them'
$script:WiredPolicySignOnReason = 'hold singleSignOn under authenticationMode computerOnly or guest, which ' +
'GPMC drops; apply removes it'
$script:WiredPolicyIssuerReason = 'hold issuer hashes under certificateIssuers none (a CAHashList without ' +
'Enabled); apply removes them'
$script:WiredPolicyExplicitCredsReason = 'hold enableExplicitCreds true, which GPMC leaves when Don''t allow ' +
'shared user credentials is unticked; apply removes it'
$script:WiredPolicyDescriptionReason = 'hold a description attribute and a <description> that differ; apply ' +
'writes the attribute''s to both'
$script:WiredPolicyNameReason = 'hold a <name> other than the object''s name; apply writes the object''s name'
$script:WiredPolicyShapeReason = 'are not in the form GPMC writes; apply rewrites them in GPMC''s form'

# A SHA-1 thumbprint in GPMC's XML form: lower-case hex bytes, each followed by a space.
$script:WiredPolicyHex = {
    [CmdletBinding()]
    param ([string]$Thumbprint)

    ( -join @(for ($at = 0; $at -lt $Thumbprint.Length; $at += 2) {
            $Thumbprint.Substring($at, 2).ToLowerInvariant() + ' '
        }))
}

# Text as an XML element's content: &, < and > escaped.
$script:WiredPolicyEscape = {
    [CmdletBinding()]
    param ([string]$Text)

    $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;')
}

# A boolean as the XML writes it.
$script:WiredPolicyFlag = {
    [CmdletBinding()]
    param ([bool]$Value)

    if ($Value) { 'true' } else { 'false' }
}

# Declared thumbprints in the order GPMC's tick list shows them (build choice 3): those the GPO holds,
# in its order, then the new ones, in declared order.
$script:WiredPolicyOrder = {
    [CmdletBinding()]
    param ([object[]]$Declared, [object[]]$Held)

    $wanted = [HashSet[string]]::new([string[]]@($Declared), [StringComparer]::Ordinal)
    $placed = [HashSet[string]]::new([StringComparer]::Ordinal)

    foreach ($one in @($Held) + @($Declared)) {
        if ($wanted.Contains($one) -and $placed.Add($one)) {
            $one
        }
    }
}

# One server validation block's content, PEAP's or EAP-TLS's: the prompt, the server names and the
# trusted roots (probes 6, 9 and 14).
$script:WiredPolicyValidationXml = {
    [CmdletBinding()]
    param ([bool]$Prompt, [string]$Names, [object[]]$Root)

    $text = '<DisableUserPromptForServerValidation>' + (& $script:WiredPolicyFlag -Value $Prompt) +
    '</DisableUserPromptForServerValidation><ServerNames>' + (& $script:WiredPolicyEscape -Text $Names) +
    '</ServerNames>'

    foreach ($one in $Root) {
        $text += '<TrustedRootCA>' + (& $script:WiredPolicyHex -Thumbprint $one) + '</TrustedRootCA>'
    }

    '<ServerValidation>' + $text + '</ServerValidation>'
}

# The server names and trusted roots a declared method's verify block writes, and whether it accepts
# the names; the clean form when verify is off (decision 309 item 4).
$script:WiredPolicyVerifyOf = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Method, [object]$HeldMethod)

    $verify = $Method['verifyServerCertificate']
    # New-WiredPolicy declares no server names under verify off.
    $names = if ($Method['connectToTheseServers'] -cne 'none') { $Method['connectToTheseServers'] }
    $heldRoot = @(if ($HeldMethod -is [System.Collections.IDictionary] -and
            $HeldMethod.Contains('trustedRootCertificationAuthorities')) {
            $HeldMethod['trustedRootCertificationAuthorities']
        })
    $root = @(if ($verify) {
            & $script:WiredPolicyOrder -Declared @($Method['trustedRootCertificationAuthorities']) -Held $heldRoot
        })

    [pscustomobject]@{
        Verify = [bool]$verify
        Names  = if ($null -ne $names) { [string]$names } else { '' }
        Accept = $null -ne $names
        Root   = $root
    }
}

# The EapType element of a declared EAP-TLS method, the main one's or the one inside PEAP (decision 612
# item 2): the certificate source, the server validation block and the TLS extensions.
$script:WiredPolicyCertificateXml = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Method, [object]$HeldMethod)

    $space = $script:WiredPolicyNamespace
    $flag = $script:WiredPolicyFlag
    $verify = & $script:WiredPolicyVerifyOf -Method $Method -HeldMethod $HeldMethod
    $text = ''

    $smartCard = $method['use'] -ceq 'smartCard'
    $simple = $method['simpleCertificateSelection']
    $selection = $method['certificateSelection']
    $source = if ($smartCard) {
        '<SmartCard/>'
    } else {
        '<CertificateStore><SimpleCertSelection>' + (& $flag -Value $simple) +
        '</SimpleCertSelection></CertificateStore>'
    }
    $validationArgs = @{ Prompt = $method['dontPromptUserToAuthorizeNewServers']; Names = $verify.Names }
    $text += "<EapType xmlns=""$($space.Tls)""><CredentialsSource>$source</CredentialsSource>" +
    (& $script:WiredPolicyValidationXml @validationArgs -Root $verify.Root) +
    '<DifferentUsername>' + (& $flag -Value $method['useDifferentUserName']) + '</DifferentUsername>' +
    "<PerformServerValidation xmlns=""$($space.Tls2)"">" + (& $flag -Value $verify.Verify) +
    '</PerformServerValidation>' +
    "<AcceptServerName xmlns=""$($space.Tls2)"">" + (& $flag -Value $verify.Accept) + '</AcceptServerName>'
    $filtering = $selection -is [System.Collections.IDictionary]

    if ($filtering -or $smartCard) {
        $text += "<TLSExtensions xmlns=""$($space.Tls2)"">"

        if ($filtering) {
            $usage = $selection['extendedKeyUsage']
            $text += "<FilteringInfo xmlns=""$($space.Tls3)"">"

            if ($usage['allPurpose']) {
                $text += '<AllPurposeEnabled>true</AllPurposeEnabled>'
            }

            if ($selection['certificateIssuers'] -is [System.Collections.IList]) {
                $heldSelection = if ($heldMethod -is [System.Collections.IDictionary]) {
                    $heldMethod['certificateSelection']
                }
                $heldIssuer = @(if ($heldSelection -is [System.Collections.IDictionary] -and
                        $heldSelection['certificateIssuers'] -is [System.Collections.IList]) {
                        $heldSelection['certificateIssuers']
                    })
                $declaredIssuer = @($selection['certificateIssuers'])
                $issuer = & $script:WiredPolicyOrder -Declared $declaredIssuer -Held $heldIssuer
                $text += '<CAHashList Enabled="true">'

                foreach ($one in $issuer) {
                    $text += '<IssuerHash>' + (& $script:WiredPolicyHex -Thumbprint $one) + '</IssuerHash>'
                }

                $text += '</CAHashList>'
            }

            if ($usage['clientAuthentication']) {
                $text += '<ClientAuthEKUList Enabled="true"/>'
            }

            if ($usage['anyPurpose']) {
                $text += '<AnyPurposeEKUList Enabled="true"/>'
            }

            $text += '</FilteringInfo>'
        }

        if ($smartCard) {
            $text += '<GroupSmartCardCerts>' + (& $flag -Value $simple) + '</GroupSmartCardCerts>'
        }

        $text += '</TLSExtensions>'
    }

    $text += '</EapType>'

    $text
}

# The EAPConfig line for a declared ieee8021x block: PEAP with EAP-MSCHAP v2 inside (probes 1, 6 to
# 9), or EAP-TLS (probes 13 to 17), on one line as GPMC writes it.
$script:WiredPolicyEapXml = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Block, [object]$HeldBlock)

    $space = $script:WiredPolicyNamespace
    $flag = $script:WiredPolicyFlag
    $peap = $Block.Contains('peap')
    $methodWord = if ($peap) { 'peap' } else { 'smartCardOrOtherCertificate' }
    $method = $Block[$methodWord]
    $heldMethod = if ($HeldBlock -is [System.Collections.IDictionary] -and $HeldBlock.Contains($methodWord)) {
        $HeldBlock[$methodWord]
    } else {
        $null
    }
    $verify = & $script:WiredPolicyVerifyOf -Method $method -HeldMethod $heldMethod
    $type = if ($peap) { 25 } else { 13 }
    $common = " xmlns=""$($space.Common)"""
    $text = "<EAPConfig><EapHostConfig xmlns=""$($space.Host)""><EapMethod><Type$common>$type</Type>" +
    "<VendorId$common>0</VendorId><VendorType$common>0</VendorType><AuthorId$common>0</AuthorId></EapMethod>" +
    "<Config xmlns=""$($space.Host)""><Eap xmlns=""$($space.Base)""><Type>$type</Type>"

    if ($peap) {
        $notification = if ($verify.Verify) { $method['notifications'] } else { $null }
        $prompt = $notification -ceq 'dontAskUser'
        $innerMethod = $method['authenticationMethod']

        if ($innerMethod.Contains('smartCardOrOtherCertificate')) {
            $heldInner = if ($heldMethod -is [System.Collections.IDictionary] -and
                $heldMethod['authenticationMethod'] -is [System.Collections.IDictionary]) {
                $heldMethod['authenticationMethod']['smartCardOrOtherCertificate']
            }
            $innerArgs = @{ Method = $innerMethod['smartCardOrOtherCertificate']; HeldMethod = $heldInner }
            $innerXml = "<Eap xmlns=""$($space.Base)""><Type>13</Type>" +
            (& $script:WiredPolicyCertificateXml @innerArgs) + '</Eap>'
        } else {
            $credentials = $innerMethod['securedPassword']['useWindowsLogonCredentials']
            $innerXml = "<Eap xmlns=""$($space.Base)""><Type>26</Type>" +
            "<EapType xmlns=""$($space.Chap)""><UseWinLogonCredentials>" + (& $flag -Value $credentials) +
            '</UseWinLogonCredentials></EapType></Eap>'
        }

        $text += "<EapType xmlns=""$($space.Peap)"">" +
        (& $script:WiredPolicyValidationXml -Prompt $prompt -Names $verify.Names -Root $verify.Root) +
        '<FastReconnect>' + (& $flag -Value $method['enableFastReconnect']) + '</FastReconnect>' +
        "<InnerEapOptional>false</InnerEapOptional>$innerXml" +
        '<EnableQuarantineChecks>false</EnableQuarantineChecks>' +
        '<RequireCryptoBinding>' + (& $flag -Value $method['disconnectIfNoCryptobinding']) +
        "</RequireCryptoBinding><PeapExtensions><PerformServerValidation xmlns=""$($space.Peap2)"">" +
        (& $flag -Value $verify.Verify) + '</PerformServerValidation>' +
        "<AcceptServerName xmlns=""$($space.Peap2)"">" + (& $flag -Value $verify.Accept) + '</AcceptServerName>'

        if ($method['identityPrivacy'] -cne 'none') {
            $text += "<IdentityPrivacy xmlns=""$($space.Peap2)""><EnableIdentityPrivacy>true" +
            '</EnableIdentityPrivacy><AnonymousUserName>' +
            (& $script:WiredPolicyEscape -Text $method['identityPrivacy']) +
            '</AnonymousUserName></IdentityPrivacy>'
        }

        if ($notification -ceq 'tellUserIfServerIdentityCantBeVerified') {
            $text += "<PeapExtensionsV2 xmlns=""$($space.Peap2)""><AllowPromptingWhenServerCANotFound " +
            "xmlns=""$($space.Peap3)"">true</AllowPromptingWhenServerCANotFound></PeapExtensionsV2>"
        }

        $text += '</PeapExtensions></EapType>'
    } else {
        $text += & $script:WiredPolicyCertificateXml -Method $method -HeldMethod $heldMethod
    }

    $text + '</Eap></Config></EapHostConfig></EAPConfig>'
}

# The OneX block's lines for a declared ieee8021x block, wired's or a wireless profile's, at the
# depth both write it (five tabs). supplicantMode is written only with an eapolStartMessage, which
# wireless has none of (wireless probe 7).
$script:WiredPolicyOneXXml = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Block, [object]$HeldBlock)

    $flag = $script:WiredPolicyFlag
    $in = "`t`t`t`t`t`t"
    $advanced = $Block['advanced8021x']
    $signOn = $Block['singleSignOn']
    "`t`t`t`t`t<OneX xmlns=""$($script:WiredPolicyNamespace.OneX)"">"

    if (-not $Block['cacheUserInformation']) {
        "$in<cacheUserData>false</cacheUserData>"
    }

    if ($advanced -is [System.Collections.IDictionary]) {
        "$in<heldPeriod>$($advanced['heldPeriodSeconds'])</heldPeriod>"
        "$in<authPeriod>$($advanced['authPeriodSeconds'])</authPeriod>"
        "$in<startPeriod>$($advanced['startPeriodSeconds'])</startPeriod>"
        "$in<maxStart>$($advanced['maxEapolStartMessages'])</maxStart>"
    }

    "$in<maxAuthFailures>$($Block['maxAuthenticationFailures'])</maxAuthFailures>"

    if ($advanced -is [System.Collections.IDictionary] -and $advanced.Contains('eapolStartMessage')) {
        "$in<supplicantMode>$($script:WiredPolicyEapol[$advanced['eapolStartMessage']])</supplicantMode>"
    }

    "$in<authMode>$($script:WiredPolicyMode[$Block['authenticationMode']])</authMode>"

    if ($signOn -is [System.Collections.IDictionary]) {
        "$in<singleSignOn>"
        "$in`t<type>$($script:WiredPolicySignOn[$signOn['perform']])</type>"
        "$in`t<maxDelay>$($signOn['maxDelaySeconds'])</maxDelay>"
        $dialogs = & $flag -Value $signOn['allowAdditionalDialogs']
        "$in`t<allowAdditionalDialogs>$dialogs</allowAdditionalDialogs>"
        $vlan = & $flag -Value $signOn['differentVlanForMachineAndUser']
        "$in`t<userBasedVirtualLan>$vlan</userBasedVirtualLan>"
        "$in</singleSignOn>"
    }

    $in + (& $script:WiredPolicyEapXml -Block $Block -HeldBlock $HeldBlock)
    "`t`t`t`t`t</OneX>"
}

# The XML GPMC writes for a declared wired policy (build choice 4): CRLF, tab indent, an element at
# its default left out where GPMC leaves it out. Held, the GPO's policy or $null, keeps the order of
# its trusted roots and issuers (build choice 3). Under useWindowsWiredAutoConfig false, the clean
# form: 802.1X off and nothing else (decision 309 item 4).
$script:WiredPolicyXml = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Word, [object]$Held)

    $space = $script:WiredPolicyNamespace
    $flag = $script:WiredPolicyFlag
    $autoConfig = $Word['useWindowsWiredAutoConfig']
    $block = if ($autoConfig) { $Word['ieee8021x'] } else { 'off' }
    $oneX = $block -is [System.Collections.IDictionary]
    $heldBlock = if ($null -ne $Held -and $Held.Word.Contains('ieee8021x')) { $Held.Word['ieee8021x'] }
    $line = [List[string]]::new()
    $line.Add('<?xml version="1.0"?>')
    $line.Add("<LANPolicy xmlns=""$($space.Policy)"">")
    $line.Add("`t<name>" + (& $script:WiredPolicyEscape -Text $Word['name']) + '</name>')

    if ($Word['description'] -cne '') {
        $line.Add("`t<description>" + (& $script:WiredPolicyEscape -Text $Word['description']) + '</description>')
    }

    $line.Add("`t<globalFlags>")
    $line.Add("`t`t<enableAutoConfig>" + (& $flag -Value $autoConfig) + '</enableAutoConfig>')

    # Under Auto Config off the Word holds no dontAllowSharedUserCredentials; it holds no block period
    # either, which reads as $null, not the word none, so that one needs the guard.
    if ($Word['dontAllowSharedUserCredentials']) {
        $line.Add("`t`t<enableExplicitCreds xmlns=""$($space.Policy2)"">false</enableExplicitCreds>")
    }

    if ($autoConfig -and $Word['blockPeriodMinutes'] -isnot [string]) {
        $line.Add("`t`t<blockPeriod xmlns=""$($space.Policy2)"">$($Word['blockPeriodMinutes'])</blockPeriod>")
    }

    $line.Add("`t</globalFlags>")
    $line.Add("`t<profileList>")
    $line.Add("`t`t<LANProfile xmlns=""$($space.Profile)"">")
    $line.Add("`t`t`t<MSM>")
    $line.Add("`t`t`t`t<security>")
    $line.Add("`t`t`t`t`t<OneXEnforced>false</OneXEnforced>")
    $line.Add("`t`t`t`t`t<OneXEnabled>" + (& $flag -Value $oneX) + '</OneXEnabled>')

    if ($oneX) {
        $line.AddRange([string[]]@(& $script:WiredPolicyOneXXml -Block $block -HeldBlock $heldBlock))
    }

    $line.Add("`t`t`t`t</security>")
    $line.Add("`t`t`t</MSM>")
    $line.Add("`t`t</LANProfile>")
    $line.Add("`t</profileList>")
    $line.Add('</LANPolicy>')

    ($line -join "`r`n") + "`r`n"
}

# One wired policy as an object; its Word is the declaration import writes.
$script:WiredPolicyObject = {
    [CmdletBinding()]
    param (
        [System.Collections.IDictionary]$Word,
        [string[]]$Leftover,
        [object]$PolicyGuid,
        [object]$DistinguishedName,
        [object]$PolicyData
    )

    [pscustomobject]@{
        PSTypeName        = 'GpoHammer.WiredPolicy'
        Name              = $Word['name']
        Description       = $Word['description']
        Word              = $Word
        Leftover          = @($Leftover)
        PolicyGuid        = $PolicyGuid
        DistinguishedName = $DistinguishedName
        PolicyData        = $PolicyData
    }
}

# The XML readers Get-WiredPolicy and Get-WirelessPolicy share, each a cursor over GPMC's elements in
# order. A refusal goes through the caller's $refuseHeld, which names the GPO and the policy.
$script:WiredPolicyXmlns = 'http://www.w3.org/2000/xmlns/'

# An element's attributes but its namespace declarations, exactly the names allowed.
$script:WiredPolicyAttributesOf = {
    [CmdletBinding()]
    param ([System.Xml.XmlElement]$Element, [string[]]$Allowed)

    $found = @{}

    foreach ($one in $Element.get_Attributes()) {
        if ($one.get_NamespaceURI() -ceq $script:WiredPolicyXmlns) {
            continue
        }

        if ($Allowed -cnotcontains $one.get_Name()) {
            $on = $Element.get_LocalName()
            & $refuseHeld -Code 'wired.attribute' (
                "has attribute $($one.get_Name()) on $on, which no probe captured")
        }

        $found[$one.get_Name()] = $one.get_Value()
    }

    $found
}
# A cursor over an element's child elements, in order; nothing else may be in it.
$script:WiredPolicyOpen = {
    [CmdletBinding()]
    param ([System.Xml.XmlElement]$Element, [string[]]$Allowed = @())

    $attribute = & $script:WiredPolicyAttributesOf -Element $Element -Allowed $Allowed
    $item = [List[object]]::new()

    foreach ($child in $Element.get_ChildNodes()) {
        if ($child -isnot [System.Xml.XmlElement]) {
            & $refuseHeld -Code 'wired.text' "has text in $($Element.get_LocalName()), which no probe captured"
        }

        $item.Add($child)
    }

    [pscustomobject]@{ Parent = $Element.get_LocalName(); Item = $item; At = 0; Attribute = $attribute }
}
# The next child element when it has this name and namespace; refused when missing unless
# optional.
$script:WiredPolicyTake = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element, [string]$Space, [switch]$Optional)

    $next = if ($Cursor.At -lt $Cursor.Item.Count) { $Cursor.Item[$Cursor.At] } else { $null }

    if ($null -ne $next -and $next.get_LocalName() -ceq $Element -and
        $next.get_NamespaceURI() -ceq $Space) {
        $Cursor.At++
        $next
    } elseif (-not $Optional) {
        & $refuseHeld -Code 'wired.element-missing' "has no $Element in $($Cursor.Parent) where GPMC writes one"
    }
}
# Refuses a child element the cursor has not taken.
$script:WiredPolicyEnd = {
    [CmdletBinding()]
    param ([object]$Cursor)

    if ($Cursor.At -lt $Cursor.Item.Count) {
        $extra = $Cursor.Item[$Cursor.At].get_LocalName()
        & $refuseHeld -Code 'wired.element-extra' "has $extra in $($Cursor.Parent) where no probe captured one"
    }
}
# A leaf element's text: no attribute, no child element.
$script:WiredPolicyTextOf = {
    [CmdletBinding()]
    param ([System.Xml.XmlElement]$Element)

    $null = & $script:WiredPolicyAttributesOf -Element $Element -Allowed @()

    foreach ($child in $Element.get_ChildNodes()) {
        if ($child -isnot [System.Xml.XmlText]) {
            $in = $Element.get_LocalName()
            & $refuseHeld -Code 'wired.element-extra' (
                "has $($child.get_LocalName()) in $in, which no probe captured")
        }
    }

    $Element.get_InnerText()
}
# The next leaf's text, or $null when an optional one is absent.
$script:WiredPolicyValueOf = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element, [string]$Space, [switch]$Optional)

    $found = & $script:WiredPolicyTake -Cursor $Cursor -Element $Element -Space $Space -Optional:$Optional

    if ($null -ne $found) {
        & $script:WiredPolicyTextOf -Element $found
    }
}
$script:WiredPolicyFlagOf = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element, [string]$Space, [switch]$Optional)

    $text = & $script:WiredPolicyValueOf -Cursor $Cursor -Element $Element -Space $Space -Optional:$Optional

    if ($null -ne $text) {
        if ($text -cne 'true' -and $text -cne 'false') {
            & $refuseHeld -Code 'wired.value' "has $Element '$text', not true or false"
        }

        $text -ceq 'true'
    }
}
$script:WiredPolicyNumberOf = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element, [string]$Space, [switch]$Optional)

    $text = & $script:WiredPolicyValueOf -Cursor $Cursor -Element $Element -Space $Space -Optional:$Optional

    if ($null -ne $text) {
        if ($text -cnotmatch '^(0|[1-9][0-9]{0,8})$') {
            & $refuseHeld -Code 'wired.value' "has $Element '$text', not a whole number"
        }

        [int]$text
    }
}
# A value that must hold the one value every probe captured.
$script:WiredPolicyFixed = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element, [string]$Space, [object]$Expected, [string]$Why)

    $found = if ($Expected -is [bool]) {
        & $script:WiredPolicyFlagOf -Cursor $Cursor -Element $Element -Space $Space
    } else {
        & $script:WiredPolicyNumberOf -Cursor $Cursor -Element $Element -Space $Space
    }

    if ($found -ne $Expected) {
        & $refuseHeld -Code 'wired.fixed' "has $Element $(([string]$found).ToLowerInvariant()), $Why"
    }
}
# Thumbprints in GPMC's hex form, upper case with no spaces.
$script:WiredPolicyThumbprintsOf = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Element, [string]$Space)

    $list = [List[object]]::new()
    $valueArgs = @{ Cursor = $Cursor; Element = $Element; Space = $Space; Optional = $true }

    while ($null -ne ($text = & $script:WiredPolicyValueOf @valueArgs)) {
        if ($text -cnotmatch '^([0-9a-f]{2} ){20}$') {
            & $refuseHeld -Code 'wired.thumbprint' "has $Element '$text', not a SHA-1 thumbprint in GPMC's form"
        }

        $list.Add($text.Replace(' ', '').ToUpperInvariant())
    }

    , $list.ToArray()
}
# A ServerValidation block: the prompt, the names and the roots.
$script:WiredPolicyValidationOf = {
    [CmdletBinding()]
    param ([object]$Cursor, [string]$Space)

    $block = & $script:WiredPolicyTake -Cursor $Cursor -Element 'ServerValidation' -Space $Space
    $inner = & $script:WiredPolicyOpen -Element $block
    $promptArgs = @{ Cursor = $inner; Element = 'DisableUserPromptForServerValidation'; Space = $Space }
    $found = [pscustomobject]@{
        Prompt = & $script:WiredPolicyFlagOf @promptArgs
        Names  = & $script:WiredPolicyValueOf -Cursor $inner -Element 'ServerNames' -Space $Space
        Root   = & $script:WiredPolicyThumbprintsOf -Cursor $inner -Element 'TrustedRootCA' -Space $Space
    }
    & $script:WiredPolicyEnd -Cursor $inner
    $found
}

# The EAP-TLS method of a held EapType element as its Word: the main method, or the one inside PEAP
# (decision 612 item 2). Returns the Word and the facts the caller's server-name check needs.
$script:WiredPolicyCertificateOf = {
    [CmdletBinding()]
    param ([object]$Body, [List[string]]$Leftover)

    $space = $script:WiredPolicyNamespace
    $open = $script:WiredPolicyOpen
    $take = $script:WiredPolicyTake
    $end = $script:WiredPolicyEnd
    $textOf = $script:WiredPolicyTextOf
    $flagOf = $script:WiredPolicyFlagOf
    $thumbprintsOf = $script:WiredPolicyThumbprintsOf
    $validationOf = $script:WiredPolicyValidationOf

    $source = & $open -Element (& $take -Cursor $body -Element 'CredentialsSource' -Space $space.Tls)
    $smartCard = & $take -Cursor $source -Element 'SmartCard' -Space $space.Tls -Optional
    $simple = $null

    if ($null -ne $smartCard) {
        $null = & $textOf -Element $smartCard

        if ($smartCard.get_InnerText() -cne '') {
            & $refuseHeld -Code 'wired.text' 'has text in SmartCard, which no probe captured'
        }
    } else {
        $storeElement = & $take -Cursor $source -Element 'CertificateStore' -Space $space.Tls
        $store = & $open -Element $storeElement
        $simple = & $flagOf -Cursor $store -Element 'SimpleCertSelection' -Space $space.Tls
        & $end -Cursor $store
    }

    & $end -Cursor $source
    $validation = & $validationOf -Cursor $body -Space $space.Tls
    $different = & $flagOf -Cursor $body -Element 'DifferentUsername' -Space $space.Tls
    $perform = & $flagOf -Cursor $body -Element 'PerformServerValidation' -Space $space.Tls2
    $accept = & $flagOf -Cursor $body -Element 'AcceptServerName' -Space $space.Tls2
    $extensionElement = & $take -Cursor $body -Element 'TLSExtensions' -Space $space.Tls2 -Optional
    & $end -Cursor $body
    $filteringElement = $null
    $group = $null

    if ($null -ne $extensionElement) {
        $extensions = & $open -Element $extensionElement
        $filteringArgs = @{ Element = 'FilteringInfo'; Space = $space.Tls3; Optional = $true }
        $filteringElement = & $take -Cursor $extensions @filteringArgs
        $groupArgs = @{ Element = 'GroupSmartCardCerts'; Space = $space.Tls2; Optional = $true }
        $group = & $flagOf -Cursor $extensions @groupArgs
        & $end -Cursor $extensions

        if ($null -eq $filteringElement -and $null -eq $group) {
            & $refuseHeld -Code 'wired.certificate' 'has an empty TLSExtensions, which no probe captured'
        }
    }

    if (($null -ne $smartCard) -ne ($null -ne $group)) {
        $groupHow = if ($null -eq $group) { 'missing for' } else { 'with' }
        $sourceWhat = if ($null -eq $smartCard) { 'certificate store' } else { 'smart card' }
        & $refuseHeld -Code 'wired.certificate' ('has GroupSmartCardCerts ' + $groupHow + ' a ' + $sourceWhat +
            ', which no probe captured')
    }

    if ($null -ne $group) {
        $simple = $group
    }

    $selection = 'off'

    if ($null -ne $filteringElement) {
        if ($simple) {
            & $refuseHeld -Code 'wired.certificate' (
                'has FilteringInfo with simple certificate selection on, which no probe ' +
                'captured')
        }

        $filtering = & $open -Element $filteringElement
        $allArgs = @{ Element = 'AllPurposeEnabled'; Space = $space.Tls3; Optional = $true }
        $allPurpose = & $flagOf -Cursor $filtering @allArgs

        if ($allPurpose -eq $false) {
            & $refuseHeld -Code 'wired.certificate' 'has AllPurposeEnabled false, which no probe captured'
        }

        $hashElement = & $take -Cursor $filtering -Element 'CAHashList' -Space $space.Tls3 -Optional
        $issuers = 'none'

        if ($null -ne $hashElement) {
            $hash = & $open -Element $hashElement -Allowed @('Enabled')
            $hashes = & $thumbprintsOf -Cursor $hash -Element 'IssuerHash' -Space $space.Tls3
            & $end -Cursor $hash

            if ($hash.Attribute.ContainsKey('Enabled')) {
                if ($hash.Attribute['Enabled'] -cne 'true' -or $hashes.Count -eq 0) {
                    & $refuseHeld -Code 'wired.certificate' (
                        "has CAHashList Enabled '$($hash.Attribute['Enabled'])' holding " +
                        "$($hashes.Count) issuers, which no probe captured")
                }

                $issuers = $hashes
            } else {
                $Leftover.Add($script:WiredPolicyIssuerReason)
            }
        }

        $usage = [ordered]@{ allPurpose = $allPurpose -eq $true }

        $usagePair = @(
            @('ClientAuthEKUList', 'clientAuthentication'),
            @('AnyPurposeEKUList', 'anyPurpose'))

        foreach ($pair in $usagePair) {
            $listElement = & $take -Cursor $filtering -Element $pair[0] -Space $space.Tls3 -Optional
            $usage[$pair[1]] = $null -ne $listElement

            if ($null -ne $listElement) {
                $usageList = & $open -Element $listElement -Allowed @('Enabled')

                if ($usageList.Item.Count -gt 0) {
                    & $refuseHeld -Code 'wired.certificate' (
                        "has entries in $($pair[0]); an EKU list entry is not built")
                }

                if ($usageList.Attribute['Enabled'] -cne 'true') {
                    & $refuseHeld -Code 'wired.certificate' (
                        "has $($pair[0]) without Enabled true, which no probe captured")
                }
            }
        }

        & $end -Cursor $filtering

        if ($issuers -is [string] -and -not ($usage.Values -contains $true)) {
            & $refuseHeld -Code 'wired.certificate' (
                'has FilteringInfo with nothing selected, which no probe captured')
        }

        $selection = [ordered]@{ certificateIssuers = $issuers; extendedKeyUsage = $usage }
    }

    $method = [ordered]@{
        use                        = if ($null -ne $smartCard) {
            'smartCard'
        } else {
            'certificateOnThisComputer'
        }
        simpleCertificateSelection = $simple
        certificateSelection       = $selection
        verifyServerCertificate    = $perform
    }

    if ($perform) {
        $method.connectToTheseServers = if ($accept) { $validation.Names } else { 'none' }
        $method.trustedRootCertificationAuthorities = $validation.Root
    } elseif ($validation.Names -cne '' -or $validation.Root.Count -gt 0) {
        $Leftover.Add($script:WiredPolicyVerifyReason)
    }

    $method.dontPromptUserToAuthorizeNewServers = $validation.Prompt
    $method.useDifferentUserName = $different

    if ($perform -and $accept -eq ($validation.Names -ceq '')) {
        $namesHeld = if ($accept) { 'no server names' } else { "server names '$($validation.Names)'" }
        & $refuseHeld -Code 'wired.certificate' (
            "has AcceptServerName $("$accept".ToLowerInvariant()) with $namesHeld, which no " +
            'probe captured')
    }

    if (-not $perform -and $accept) {
        & $refuseHeld -Code 'wired.certificate' ('has AcceptServerName true with PerformServerValidation ' +
            'false, which no probe captured')
    }

    $method
}

# A held OneX block as the ieee8021x Word, wired's or a wireless profile's (PRD-0026 build choice 5):
# the same elements in the same order, but wireless writes no supplicantMode (wireless probe 7), so
# its advanced8021x has no eapolStartMessage. Cleanups go into Leftover; refusals through the
# caller's $refuseHeld.
$script:WiredPolicyOneXOf = {
    [CmdletBinding()]
    param ([System.Xml.XmlElement]$Block, [List[string]]$Leftover, [bool]$Wireless)

    $space = $script:WiredPolicyNamespace
    $open = $script:WiredPolicyOpen
    $take = $script:WiredPolicyTake
    $end = $script:WiredPolicyEnd
    $value = $script:WiredPolicyValueOf
    $flagOf = $script:WiredPolicyFlagOf
    $numberOf = $script:WiredPolicyNumberOf
    $fixed = $script:WiredPolicyFixed
    $validationOf = $script:WiredPolicyValidationOf

    $oneX = & $open -Element $Block
    $cache = & $flagOf -Cursor $oneX -Element 'cacheUserData' -Space $space.OneX -Optional

    if ($cache -eq $true) {
        & $refuseHeld -Code 'wired.onex' ('has cacheUserData true, which GPMC never writes ' +
            '(GPMC writes false or nothing)')
    }

    $timer = [ordered]@{}

    foreach ($element in 'heldPeriod', 'authPeriod', 'startPeriod', 'maxStart') {
        $timer[$element] = & $numberOf -Cursor $oneX -Element $element -Space $space.OneX -Optional
    }

    $failures = & $numberOf -Cursor $oneX -Element 'maxAuthFailures' -Space $space.OneX
    $supplicant = & $value -Cursor $oneX -Element 'supplicantMode' -Space $space.OneX -Optional
    $mode = & $value -Cursor $oneX -Element 'authMode' -Space $space.OneX
    $signOnElement = & $take -Cursor $oneX -Element 'singleSignOn' -Space $space.OneX -Optional
    $eapElement = & $take -Cursor $oneX -Element 'EAPConfig' -Space $space.OneX
    & $end -Cursor $oneX
    $timers = @($timer.Values | Where-Object -FilterScript { $null -ne $_ }).Count

    if ($Wireless -and $null -ne $supplicant) {
        & $refuseHeld -Code 'wired.onex' 'has supplicantMode, which GPMC does not offer for wireless'
    }

    $supplicantMissing = -not $Wireless -and ($timers -eq 4) -ne ($null -ne $supplicant)

    if (($timers -ne 0 -and $timers -ne 4) -or $supplicantMissing) {
        & $refuseHeld -Code 'wired.onex' (
            'has some of heldPeriod, authPeriod, startPeriod, maxStart and supplicantMode ' +
            'without the rest, which no probe captured (GPMC writes all five)')
    }

    $modeWord = @($script:WiredPolicyMode.Keys | Where-Object -FilterScript {
            $script:WiredPolicyMode[$_] -ceq $mode
        })

    if ($modeWord.Count -eq 0) {
        & $refuseHeld -Code 'wired.onex' "has authMode '$mode', which no probe captured"
    }

    $advanced = 'off'

    if ($timers -eq 4) {
        $advanced = [ordered]@{
            maxEapolStartMessages = $timer['maxStart']
            heldPeriodSeconds     = $timer['heldPeriod']
            startPeriodSeconds    = $timer['startPeriod']
            authPeriodSeconds     = $timer['authPeriod']
        }

        if (-not $Wireless) {
            $eapolWord = @($script:WiredPolicyEapol.Keys | Where-Object -FilterScript {
                    $script:WiredPolicyEapol[$_] -ceq $supplicant
                })

            if ($eapolWord.Count -eq 0) {
                & $refuseHeld -Code 'wired.onex' "has supplicantMode '$supplicant', which no probe captured"
            }

            $advanced.eapolStartMessage = $eapolWord[0]
        }
    }

    $signOn = 'off'

    if ($null -ne $signOnElement) {
        $sso = & $open -Element $signOnElement
        $type = & $value -Cursor $sso -Element 'type' -Space $space.OneX
        $delay = & $numberOf -Cursor $sso -Element 'maxDelay' -Space $space.OneX
        $dialogs = & $flagOf -Cursor $sso -Element 'allowAdditionalDialogs' -Space $space.OneX
        $vlan = & $flagOf -Cursor $sso -Element 'userBasedVirtualLan' -Space $space.OneX
        & $end -Cursor $sso
        $performWord = @($script:WiredPolicySignOn.Keys | Where-Object -FilterScript {
                $script:WiredPolicySignOn[$_] -ceq $type
            })

        if ($performWord.Count -eq 0) {
            & $refuseHeld -Code 'wired.onex' "has singleSignOn type '$type', which no probe captured"
        }

        if ($modeWord[0] -cin 'computerOnly', 'guest') {
            $Leftover.Add($script:WiredPolicySignOnReason)
        } else {
            $signOn = [ordered]@{
                perform                        = $performWord[0]
                maxDelaySeconds                = $delay
                allowAdditionalDialogs         = $dialogs
                differentVlanForMachineAndUser = $vlan
            }
        }
    }

    $eapConfig = & $open -Element $eapElement
    $hostConfig = & $open -Element (& $take -Cursor $eapConfig -Element 'EapHostConfig' -Space $space.Host)
    & $end -Cursor $eapConfig
    $eapMethod = & $open -Element (& $take -Cursor $hostConfig -Element 'EapMethod' -Space $space.Host)
    $eapType = & $numberOf -Cursor $eapMethod -Element 'Type' -Space $space.Common

    if ($script:WiredPolicyRefusedMethod.ContainsKey($eapType)) {
        & $refuseHeld -Code 'wired.method' (
            "uses $($script:WiredPolicyRefusedMethod[$eapType]) (EAP type $eapType), which " +
            'GPOHammer does not build; PEAP and smartCardOrOtherCertificate are')
    }

    if ($eapType -ne 25 -and $eapType -ne 13) {
        & $refuseHeld -Code 'wired.method' "uses EAP type $eapType, which no probe captured"
    }

    foreach ($element in 'VendorId', 'VendorType', 'AuthorId') {
        $vendorWhy = 'where every probe captured 0'
        & $fixed -Cursor $eapMethod -Element $element -Space $space.Common -Expected 0 -Why $vendorWhy
    }

    & $end -Cursor $eapMethod
    $config = & $open -Element (& $take -Cursor $hostConfig -Element 'Config' -Space $space.Host)
    & $end -Cursor $hostConfig
    $outer = & $open -Element (& $take -Cursor $config -Element 'Eap' -Space $space.Base)
    & $end -Cursor $config
    $typeArgs = @{ Element = 'Type'; Space = $space.Base; Expected = $eapType }
    & $fixed -Cursor $outer @typeArgs -Why 'unlike its EapMethod'
    $peap = $eapType -eq 25
    $typeSpace = if ($peap) { $space.Peap } else { $space.Tls }
    $body = & $open -Element (& $take -Cursor $outer -Element 'EapType' -Space $typeSpace)
    & $end -Cursor $outer

    if ($peap) {
        $validation = & $validationOf -Cursor $body -Space $space.Peap
        $fast = & $flagOf -Cursor $body -Element 'FastReconnect' -Space $space.Peap
        $optionalWhy = 'which no dialog writes'
        $optionalArgs = @{ Element = 'InnerEapOptional'; Space = $space.Peap; Expected = $false }
        & $fixed -Cursor $body @optionalArgs -Why $optionalWhy
        $inner = & $open -Element (& $take -Cursor $body -Element 'Eap' -Space $space.Base)
        $innerType = & $numberOf -Cursor $inner -Element 'Type' -Space $space.Base

        if ($innerType -ne 26 -and $innerType -ne 13) {
            & $refuseHeld -Code 'wired.peap-inner' (
                "uses PEAP inner EAP type $innerType; only EAP-MSCHAP v2 (26) and EAP-TLS (13) are built")
        }

        if ($innerType -eq 13) {
            $innerBody = & $open -Element (& $take -Cursor $inner -Element 'EapType' -Space $space.Tls)
            & $end -Cursor $inner
            $innerCertificate = & $script:WiredPolicyCertificateOf -Body $innerBody -Leftover $Leftover
        } else {
            $chap = & $open -Element (& $take -Cursor $inner -Element 'EapType' -Space $space.Chap)
            & $end -Cursor $inner
            $logon = & $flagOf -Cursor $chap -Element 'UseWinLogonCredentials' -Space $space.Chap
            & $end -Cursor $chap
        }
        $quarantineWhy = 'which no dialog writes'
        $quarantineArgs = @{ Element = 'EnableQuarantineChecks'; Space = $space.Peap; Expected = $false }
        & $fixed -Cursor $body @quarantineArgs -Why $quarantineWhy
        $crypto = & $flagOf -Cursor $body -Element 'RequireCryptoBinding' -Space $space.Peap
        $extensions = & $open -Element (& $take -Cursor $body -Element 'PeapExtensions' -Space $space.Peap)
        & $end -Cursor $body
        $perform = & $flagOf -Cursor $extensions -Element 'PerformServerValidation' -Space $space.Peap2
        $accept = & $flagOf -Cursor $extensions -Element 'AcceptServerName' -Space $space.Peap2
        $privacyArgs = @{ Element = 'IdentityPrivacy'; Space = $space.Peap2; Optional = $true }
        $privacyElement = & $take -Cursor $extensions @privacyArgs
        $v2Element = & $take -Cursor $extensions -Element 'PeapExtensionsV2' -Space $space.Peap2 -Optional
        & $end -Cursor $extensions
        $privacy = 'none'

        if ($null -ne $privacyElement) {
            $privacyCursor = & $open -Element $privacyElement
            $privacyArgs = @{ Element = 'EnableIdentityPrivacy'; Space = $space.Peap2; Expected = $true }
            & $fixed -Cursor $privacyCursor @privacyArgs -Why 'which no probe captured'
            $privacy = & $value -Cursor $privacyCursor -Element 'AnonymousUserName' -Space $space.Peap2
            & $end -Cursor $privacyCursor
        }

        if ($null -ne $v2Element) {
            $v2 = & $open -Element $v2Element
            $promptArgs = @{ Element = 'AllowPromptingWhenServerCANotFound'; Space = $space.Peap3 }
            & $fixed -Cursor $v2 @promptArgs -Expected $true -Why 'which no probe captured'
            & $end -Cursor $v2
        }

        $method = [ordered]@{ verifyServerCertificate = $perform }

        if ($perform) {
            if ($validation.Prompt -and $null -ne $v2Element) {
                & $refuseHeld -Code 'wired.peap' (
                    'has DisableUserPromptForServerValidation true with PeapExtensionsV2, ' +
                    'which no probe captured')
            }

            $method.connectToTheseServers = if ($accept) { $validation.Names } else { 'none' }
            $method.trustedRootCertificationAuthorities = $validation.Root
            $method.notifications = if ($validation.Prompt) {
                'dontAskUser'
            } elseif ($null -ne $v2Element) {
                'tellUserIfServerIdentityCantBeVerified'
            } else {
                'tellUserIfServerNameOrRootNotSpecified'
            }
        } elseif ($validation.Names -cne '' -or $validation.Root.Count -gt 0 -or $validation.Prompt -or
            $null -ne $v2Element) {
            $Leftover.Add($script:WiredPolicyVerifyReason)
        }

        $method.authenticationMethod = if ($innerType -eq 13) {
            [ordered]@{ smartCardOrOtherCertificate = $innerCertificate }
        } else {
            [ordered]@{ securedPassword = [ordered]@{ useWindowsLogonCredentials = $logon } }
        }
        $method.enableFastReconnect = $fast
        $method.disconnectIfNoCryptobinding = $crypto
        $method.identityPrivacy = $privacy
        $methodWord = 'peap'
    } else {
        $method = & $script:WiredPolicyCertificateOf -Body $body -Leftover $Leftover
        $methodWord = 'smartCardOrOtherCertificate'
    }

    if ($peap -and $perform -and $accept -eq ($validation.Names -ceq '')) {
        $namesHeld = if ($accept) { 'no server names' } else { "server names '$($validation.Names)'" }
        & $refuseHeld -Code 'wired.certificate' (
            "has AcceptServerName $("$accept".ToLowerInvariant()) with $namesHeld, which no " +
            'probe captured')
    }

    if ($peap -and -not $perform -and $accept) {
        & $refuseHeld -Code 'wired.certificate' ('has AcceptServerName true with PerformServerValidation false, ' +
            'which no probe captured')
    }

    $ieee = [ordered]@{
        authenticationMode        = $modeWord[0]
        maxAuthenticationFailures = $failures
        cacheUserInformation      = $null -eq $cache
        advanced8021x             = $advanced
        singleSignOn              = $signOn
    }
    $ieee[$methodWord] = $method

    $ieee
}


function Get-WiredPolicy {
    <#
        .SYNOPSIS
            Reads a GPO's wired policy object (PRD-0024).

        .DESCRIPTION
            Returns one GpoHammer.WiredPolicy: Name (the object's name), Description (its
            description attribute, which GPMC shows; decision 311), Word (the policy as
            computer.wiredPolicy declares it), Leftover (each cleanup's reason: greyed-out values
            GPMC keeps, copies of the name or description that differ, or a form GPMC does not
            write), PolicyGuid, DistinguishedName and PolicyData (the XML as held).

            The XML is read element by element, in GPMC's order and namespaces. Refused, Category
            Precondition, naming the GPO, the policy and what was found (decision 305): an element
            or value no probe captured; OneXEnforced, InnerEapOptional or EnableQuarantineChecks
            true; EAP-SIM, EAP-TTLS, EAP-AKA, EAP-AKA' or Tunnel EAP; a PEAP inner method but
            EAP-MSCHAP v2; an EKU list with entries; EAP-TLS with server validation off; a line
            break in the description.

        .PARAMETER Gpo
            The GPO, as refusals name it.

        .PARAMETER Name
            The object's name, its RDN's value.

        .PARAMETER Description
            The object's description attribute, or $null when it has none.

        .PARAMETER PolicyData
            The object's ms-net-ieee-8023-GP-PolicyData, the XML.

        .PARAMETER PolicyGuid
            The object's ms-net-ieee-8023-GP-PolicyGUID, kept on every edit.

        .PARAMETER DistinguishedName
            The object's distinguished name.

        .EXAMPLE
            $held = Get-WiredPolicy -Gpo 'tier0-dc' -Name 'Wired' -Description $null -PolicyData $xml

            Returns the GPO's wired policy.

        .LINK
            docs/prd/0024-wired-network-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WiredPolicy')]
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
        $policyWhere = "GPO $Gpo wired policy '$Name'"
        $space = $script:WiredPolicyNamespace
        $refuseHeld = {
            param ([Parameter(Mandatory)][string]$Code, [string]$Problem)
            $text = "$policyWhere $Problem"
            throw [GpoHammerException]::new($text, 'Precondition', $script:WiredPolicyAdr, $Code, $null)
        }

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
                'wired.xml-malformed', $_.Exception)
        } finally {
            $reader.Dispose()
        }

        $open = $script:WiredPolicyOpen
        $take = $script:WiredPolicyTake
        $end = $script:WiredPolicyEnd
        $value = $script:WiredPolicyValueOf
        $flagOf = $script:WiredPolicyFlagOf
        $numberOf = $script:WiredPolicyNumberOf
        $fixed = $script:WiredPolicyFixed

        $leftover = [List[string]]::new()
        $root = $document.DocumentElement

        if ($root.get_LocalName() -cne 'LANPolicy' -or $root.get_NamespaceURI() -cne $space.Policy) {
            & $refuseHeld -Code 'wired.root' "holds $($root.get_LocalName()), not GPMC's LANPolicy"
        }

        $top = & $open -Element $root
        $xmlName = & $value -Cursor $top -Element 'name' -Space $space.Policy
        $xmlDescription = & $value -Cursor $top -Element 'description' -Space $space.Policy -Optional
        $flags = & $open -Element (& $take -Cursor $top -Element 'globalFlags' -Space $space.Policy)
        $autoConfig = & $flagOf -Cursor $flags -Element 'enableAutoConfig' -Space $space.Policy
        $explicit = & $flagOf -Cursor $flags -Element 'enableExplicitCreds' -Space $space.Policy2 -Optional
        $blockPeriod = & $numberOf -Cursor $flags -Element 'blockPeriod' -Space $space.Policy2 -Optional
        & $end -Cursor $flags

        $list = & $open -Element (& $take -Cursor $top -Element 'profileList' -Space $space.Policy)
        & $end -Cursor $top
        $lanProfile = & $open -Element (& $take -Cursor $list -Element 'LANProfile' -Space $space.Profile)
        & $end -Cursor $list
        $msm = & $open -Element (& $take -Cursor $lanProfile -Element 'MSM' -Space $space.Profile)
        & $end -Cursor $lanProfile
        $security = & $open -Element (& $take -Cursor $msm -Element 'security' -Space $space.Profile)
        & $end -Cursor $msm
        $enforcedWhy = 'which no dialog writes'
        & $fixed -Cursor $security -Element 'OneXEnforced' -Space $space.Profile -Expected $false -Why $enforcedWhy
        $enabled = & $flagOf -Cursor $security -Element 'OneXEnabled' -Space $space.Profile
        $oneXElement = & $take -Cursor $security -Element 'OneX' -Space $space.OneX -Optional
        & $end -Cursor $security

        if ($enabled -ne ($null -ne $oneXElement)) {
            $oneXHeld = if ($enabled) { 'no OneX block' } else { 'a OneX block' }
            & $refuseHeld -Code 'wired.onex' (
                "has OneXEnabled $("$enabled".ToLowerInvariant()) and $oneXHeld, which no probe captured")
        }

        $ieee = 'off'

        if ($enabled) {
            $ieee = & $script:WiredPolicyOneXOf -Block $oneXElement -Leftover $leftover -Wireless $false
        }

        $heldDescription = if ($null -ne $Description) { [string]$Description } else { '' }

        if ($heldDescription -match '[\r\n]') {
            & $refuseHeld -Code 'wired.line-break' 'has a line break in its description, which GPMC strips'
        }

        if ($heldDescription -cne [string]$xmlDescription) {
            $leftover.Add($script:WiredPolicyDescriptionReason)
        }

        if ($xmlName -cne $Name) {
            $leftover.Add($script:WiredPolicyNameReason)
        }

        $word = [ordered]@{ name = $Name; description = $heldDescription; useWindowsWiredAutoConfig = $autoConfig }

        if ($autoConfig) {
            if ($explicit -eq $true) {
                $leftover.Add($script:WiredPolicyExplicitCredsReason)
            }

            $word.dontAllowSharedUserCredentials = $explicit -eq $false
            $word.blockPeriodMinutes = if ($null -ne $blockPeriod) { $blockPeriod } else { 'none' }
            $word.ieee8021x = $ieee
        } else {
            # Auto Config off greys out everything below it: one reason covers what 802.1X held.
            foreach ($reason in $script:WiredPolicySignOnReason, $script:WiredPolicyVerifyReason,
                $script:WiredPolicyIssuerReason) {
                $null = $leftover.Remove($reason)
            }

            if ($null -ne $explicit -or $null -ne $blockPeriod -or $enabled) {
                $leftover.Insert(0, $script:WiredPolicyAutoConfigReason)
            }
        }

        $objectArgs = @{
            PolicyGuid        = $PolicyGuid
            DistinguishedName = $DistinguishedName
            PolicyData        = $PolicyData
        }
        $policy = & $script:WiredPolicyObject -Word $word -Leftover $leftover.ToArray() @objectArgs

        if ($leftover.Count -eq 0 -and (& $script:WiredPolicyXml -Word $word -Held $policy) -cne $PolicyData) {
            $policy.Leftover = @($script:WiredPolicyShapeReason)
        }

        $policy
    }
}

# The declaration checks New-WiredPolicy and New-WirelessPolicy share. A refusal goes through the
# caller's $refuseDeclared, Category Schema.
# A mapping holding exactly these fields.
$script:WiredPolicyDeclaredFields = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string[]]$Field, [string]$What)

    if ($Block -isnot [System.Collections.IDictionary]) {
        & $refuseDeclared -Where $Where -Problem "is not a mapping of $What"
    }

    foreach ($key in @($Block.Keys)) {
        if ($Field -cnotcontains [string]$key) {
            & $refuseDeclared -Where $Where -Problem "has '$key', which $What does not have"
        }
    }

    foreach ($one in $Field) {
        if (-not $Block.Contains($one)) {
            $problem = "has no $one; every field is declared, off or none for one switched off"
            & $refuseDeclared -Where $Where -Problem $problem
        }
    }
}
$script:WiredPolicyDeclaredSwitch = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string]$Field)

    if ($Block[$Field] -isnot [bool]) {
        & $refuseDeclared -Where "$Where.$Field" -Problem "is '$($Block[$Field])', not true or false"
    }

    $Block[$Field]
}
$script:WiredPolicyDeclaredNumber = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string]$Field)

    $number = $Block[$Field]

    if (($number -isnot [int] -and $number -isnot [long]) -or $number -lt 0 -or $number -gt 999999999) {
        $problem = "is '$number', not a whole number from 0 to 999999999"
        & $refuseDeclared -Where "$Where.$Field" -Problem $problem
    }

    [int]$number
}
$script:WiredPolicyDeclaredWord = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string]$Field, [string[]]$Allowed)

    if ($Block[$Field] -isnot [string] -or $Allowed -cnotcontains $Block[$Field]) {
        $problem = "is '$($Block[$Field])', not $($Allowed -join ', ')"
        & $refuseDeclared -Where "$Where.$Field" -Problem $problem
    }

    $Block[$Field]
}
# Text, or the word none when none is allowed.
$script:WiredPolicyDeclaredText = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string]$Field)

    if ($Block[$Field] -isnot [string] -or $Block[$Field] -ceq '') {
        $problem = "is '$($Block[$Field])', not text; write none for none"
        & $refuseDeclared -Where "$Where.$Field" -Problem $problem
    }

    $Block[$Field]
}
$script:WiredPolicyDeclaredThumbprints = {
    [CmdletBinding()]
    param ([object]$Block, [string]$Where, [string]$Field)

    $list = $Block[$Field]
    $seen = [HashSet[string]]::new([StringComparer]::Ordinal)

    if ($list -isnot [System.Collections.IList]) {
        & $refuseDeclared -Where "$Where.$Field" -Problem 'is not a list of thumbprints'
    }

    foreach ($one in $list) {
        if ($one -isnot [string] -or $one -cnotmatch '^[0-9A-F]{40}$') {
            $problem = "has '$one', not a SHA-1 thumbprint of 40 upper-case hex digits " +
            '(build choice 3)'
            & $refuseDeclared -Where "$Where.$Field" -Problem $problem
        }

        if (-not $seen.Add($one)) {
            & $refuseDeclared -Where "$Where.$Field" -Problem "has $one twice"
        }
    }

    , [object[]]@($list)
}
$script:WiredPolicyDeclaredOffOr = {
    [CmdletBinding()]
    param ([object]$Value, [string]$Off)

    $Value -is [string] -and $Value -ceq $Off
}

# The EAP-TLS method of a declared ieee8021x block as its Word: the main method, or the one inside PEAP
# (decision 612 item 2). Refusals through the caller's $refuseDeclared.
$script:WiredPolicyCertificateDeclared = {
    [CmdletBinding()]
    param ([object]$Certificate, [string]$CertificateWhere)

    $map = [System.Collections.IDictionary]
    $fieldsOf = $script:WiredPolicyDeclaredFields
    $switchOf = $script:WiredPolicyDeclaredSwitch
    $wordOf = $script:WiredPolicyDeclaredWord
    $textOf = $script:WiredPolicyDeclaredText
    $thumbprintsOf = $script:WiredPolicyDeclaredThumbprints
    $offOr = $script:WiredPolicyDeclaredOffOr
    $methodDeclared = $Certificate
    $methodWhere = $CertificateWhere
    $verifyField = @('connectToTheseServers', 'trustedRootCertificationAuthorities')
    $methodArgs = @{ Block = $methodDeclared; Where = $methodWhere }
    $verify = if ($methodDeclared -is $map) { $methodDeclared['verifyServerCertificate'] } else { $null }

    $tlsField = @('use', 'simpleCertificateSelection', 'certificateSelection', 'verifyServerCertificate')

    if ($verify -isnot [bool] -or $verify) {
        $tlsField += $verifyField
    }

    $tlsField += @('dontPromptUserToAuthorizeNewServers', 'useDifferentUserName')
    & $fieldsOf @methodArgs -Field $tlsField -What 'smartCardOrOtherCertificate'
    $method = [ordered]@{
        use                        = & $wordOf @methodArgs -Field 'use' -Allowed (
            @('smartCard', 'certificateOnThisComputer'))
        simpleCertificateSelection = & $switchOf @methodArgs -Field 'simpleCertificateSelection'
        certificateSelection       = 'off'
    }
    $selectionDeclared = $methodDeclared['certificateSelection']

    if (-not (& $offOr -Value $selectionDeclared -Off 'off')) {
        $selectionWhere = "$methodWhere.certificateSelection"

        if ($method.simpleCertificateSelection) {
            & $refuseDeclared -Where $selectionWhere -Problem ('is declared with ' +
                'simpleCertificateSelection true, which no probe captured; write off')
        }

        $selectionField = @('certificateIssuers', 'extendedKeyUsage')
        $selectionArgs = @{ Block = $selectionDeclared; Where = $selectionWhere }
        & $fieldsOf @selectionArgs -Field $selectionField -What 'certificateSelection, or off'
        $issuers = if (& $offOr -Value $selectionDeclared['certificateIssuers'] -Off 'none') {
            'none'
        } else {
            & $thumbprintsOf @selectionArgs -Field 'certificateIssuers'
        }

        if ($issuers -isnot [string] -and @($issuers).Count -eq 0) {
            & $refuseDeclared -Where "$selectionWhere.certificateIssuers" -Problem (
                'is an empty list; write none for none')
        }

        $usageWhere = "$selectionWhere.extendedKeyUsage"
        $usageArgs = @{ Block = $selectionDeclared['extendedKeyUsage']; Where = $usageWhere }
        $usageField = @('allPurpose', 'clientAuthentication', 'anyPurpose')
        & $fieldsOf @usageArgs -Field $usageField -What 'extendedKeyUsage'
        $usage = [ordered]@{}

        foreach ($field in $usageField) {
            $usage[$field] = & $switchOf @usageArgs -Field $field
        }

        if ($issuers -is [string] -and -not ($usage.Values -contains $true)) {
            & $refuseDeclared -Where $selectionWhere -Problem ('selects nothing, which no probe ' +
                'captured; write off')
        }

        $method.certificateSelection = [ordered]@{
            certificateIssuers = $issuers
            extendedKeyUsage   = $usage
        }
    }

    $method.verifyServerCertificate = & $switchOf @methodArgs -Field 'verifyServerCertificate'

    if ($method.verifyServerCertificate) {
        $method.connectToTheseServers = & $textOf @methodArgs -Field 'connectToTheseServers'
        $method.trustedRootCertificationAuthorities = & $thumbprintsOf @methodArgs -Field (
            'trustedRootCertificationAuthorities')
    }

    foreach ($field in 'dontPromptUserToAuthorizeNewServers', 'useDifferentUserName') {
        $method[$field] = & $switchOf @methodArgs -Field $field
    }

    $method
}

# A declared ieee8021x mapping as its Word, wired's or a wireless profile's (PRD-0026 build choice
# 5): wireless has no eapolStartMessage in advanced8021x (wireless probe 7). Refusals through the
# caller's $refuseDeclared.
$script:WiredPolicyOneXDeclared = {
    [CmdletBinding()]
    param ([object]$Declared, [string]$Where, [bool]$Wireless)

    $map = [System.Collections.IDictionary]
    $fieldsOf = $script:WiredPolicyDeclaredFields
    $switchOf = $script:WiredPolicyDeclaredSwitch
    $numberOf = $script:WiredPolicyDeclaredNumber
    $wordOf = $script:WiredPolicyDeclaredWord
    $textOf = $script:WiredPolicyDeclaredText
    $thumbprintsOf = $script:WiredPolicyDeclaredThumbprints
    $offOr = $script:WiredPolicyDeclaredOffOr

    $methods = @('peap', 'smartCardOrOtherCertificate')
    $chosen = @(if ($Declared -is $map) {
            $methods | Where-Object -FilterScript { $Declared.Contains($_) }
        })

    if ($Declared -is $map -and $chosen.Count -ne 1) {
        & $refuseDeclared -Where $Where -Problem ('declares ' + $(if ($chosen.Count -eq 0) {
                    'no EAP method'
                } else {
                    'both EAP methods'
                }) + '; declare one of peap and smartCardOrOtherCertificate')
    }

    $ieeeField = @('authenticationMode', 'maxAuthenticationFailures', 'cacheUserInformation',
        'advanced8021x', 'singleSignOn') + @($chosen)
    & $fieldsOf -Block $Declared -Where $Where -Field $ieeeField -What 'ieee8021x, or off'
    $mode = & $wordOf -Block $Declared -Where $Where -Field 'authenticationMode' -Allowed (
        @($script:WiredPolicyMode.Keys))
    $ieee = [ordered]@{
        authenticationMode        = $mode
        maxAuthenticationFailures = & $numberOf -Block $Declared -Where $Where -Field (
            'maxAuthenticationFailures')
        cacheUserInformation      = & $switchOf -Block $Declared -Where $Where -Field (
            'cacheUserInformation')
        advanced8021x             = 'off'
        singleSignOn              = 'off'
    }
    $advancedDeclared = $Declared['advanced8021x']

    if (-not (& $offOr -Value $advancedDeclared -Off 'off')) {
        $advancedWhere = "$Where.advanced8021x"
        $advancedField = @('maxEapolStartMessages', 'heldPeriodSeconds', 'startPeriodSeconds',
            'authPeriodSeconds') + @(if (-not $Wireless) { 'eapolStartMessage' })
        & $fieldsOf -Block $advancedDeclared -Where $advancedWhere -Field $advancedField -What (
            'advanced8021x, or off')
        $advanced = [ordered]@{}

        $advancedArgs = @{ Block = $advancedDeclared; Where = $advancedWhere }

        foreach ($field in $advancedField[0..3]) {
            $advanced[$field] = & $numberOf @advancedArgs -Field $field
        }

        if (-not $Wireless) {
            $advanced.eapolStartMessage = & $wordOf @advancedArgs -Field 'eapolStartMessage' -Allowed (
                @($script:WiredPolicyEapol.Keys))
        }

        $ieee.advanced8021x = $advanced
    }

    $signOnDeclared = $Declared['singleSignOn']

    if (-not (& $offOr -Value $signOnDeclared -Off 'off')) {
        $signOnWhere = "$Where.singleSignOn"

        if ($mode -cin 'computerOnly', 'guest') {
            $problem = "is declared with authenticationMode $mode, where GPMC greys it out " +
            '; write off'
            & $refuseDeclared -Where $signOnWhere -Problem $problem
        }

        $signOnField = @('perform', 'maxDelaySeconds', 'allowAdditionalDialogs',
            'differentVlanForMachineAndUser')
        $signOnArgs = @{ Block = $signOnDeclared; Where = $signOnWhere }
        & $fieldsOf @signOnArgs -Field $signOnField -What 'singleSignOn, or off'
        $ieee.singleSignOn = [ordered]@{
            perform                        = & $wordOf @signOnArgs -Field 'perform' -Allowed (
                @($script:WiredPolicySignOn.Keys))
            maxDelaySeconds                = & $numberOf @signOnArgs -Field 'maxDelaySeconds'
            allowAdditionalDialogs         = & $switchOf @signOnArgs -Field 'allowAdditionalDialogs'
            differentVlanForMachineAndUser = & $switchOf @signOnArgs -Field (
                'differentVlanForMachineAndUser')
        }
    }

    $methodWord = $chosen[0]
    $methodWhere = "$Where.$methodWord"
    $methodDeclared = $Declared[$methodWord]
    $verifyField = @('connectToTheseServers', 'trustedRootCertificationAuthorities')
    $methodArgs = @{ Block = $methodDeclared; Where = $methodWhere }
    $verify = if ($methodDeclared -is $map) {
        $methodDeclared['verifyServerCertificate']
    } else {
        $null
    }

    if ($methodWord -ceq 'peap') {
        $peapField = @('verifyServerCertificate')

        if ($verify -isnot [bool] -or $verify) {
            $peapField += $verifyField + @('notifications')
        }

        $peapField += @('authenticationMethod', 'enableFastReconnect', 'disconnectIfNoCryptobinding',
            'identityPrivacy')
        & $fieldsOf @methodArgs -Field $peapField -What 'peap'
        $method = [ordered]@{
            verifyServerCertificate = & $switchOf @methodArgs -Field 'verifyServerCertificate'
        }

        if ($verify) {
            $method.connectToTheseServers = & $textOf @methodArgs -Field 'connectToTheseServers'
            $method.trustedRootCertificationAuthorities = & $thumbprintsOf @methodArgs -Field (
                'trustedRootCertificationAuthorities')
            $method.notifications = & $wordOf @methodArgs -Field 'notifications' -Allowed (
                $script:WiredPolicyNotification)
        }

        $innerWhere = "$methodWhere.authenticationMethod"
        $innerDeclared = $methodDeclared['authenticationMethod']
        $innerChosen = @(if ($innerDeclared -is $map) {
                @('securedPassword', 'smartCardOrOtherCertificate') |
                    Where-Object -FilterScript { $innerDeclared.Contains($_) }
            })

        if ($innerDeclared -is $map -and $innerChosen.Count -ne 1) {
            $problem = if ($innerChosen.Count -eq 0) {
                'declares no inner method; declare one of securedPassword and smartCardOrOtherCertificate'
            } else {
                'declares both inner methods; declare one of securedPassword and smartCardOrOtherCertificate'
            }
            & $refuseDeclared -Where $innerWhere -Problem $problem
        }

        & $fieldsOf -Block $innerDeclared -Where $innerWhere -Field $innerChosen -What (
            'authenticationMethod')

        if ($innerChosen[0] -ceq 'smartCardOrOtherCertificate') {
            $certificateWhere = "$innerWhere.smartCardOrOtherCertificate"
            $certificateArgs = @{
                Certificate      = $innerDeclared['smartCardOrOtherCertificate']
                CertificateWhere = $certificateWhere
            }
            $method.authenticationMethod = [ordered]@{
                smartCardOrOtherCertificate = & $script:WiredPolicyCertificateDeclared @certificateArgs
            }
        } else {
            $passwordArgs = @{
                Block = $innerDeclared['securedPassword']
                Where = "$innerWhere.securedPassword"
            }
            & $fieldsOf @passwordArgs -Field @('useWindowsLogonCredentials') -What 'securedPassword'
            $logon = & $switchOf @passwordArgs -Field 'useWindowsLogonCredentials'
            $method.authenticationMethod = [ordered]@{
                securedPassword = [ordered]@{ useWindowsLogonCredentials = $logon }
            }
        }

        foreach ($field in 'enableFastReconnect', 'disconnectIfNoCryptobinding') {
            $method[$field] = & $switchOf @methodArgs -Field $field
        }

        $method.identityPrivacy = & $textOf @methodArgs -Field 'identityPrivacy'
    } else {
        $method = & $script:WiredPolicyCertificateDeclared -Certificate $methodDeclared -CertificateWhere (
            $methodWhere)
    }

    $ieee[$methodWord] = $method

    $ieee
}


function New-WiredPolicy {
    <#
        .SYNOPSIS
            Builds a wired policy from its declaration (PRD-0024).

        .DESCRIPTION
            Returns one GpoHammer.WiredPolicy (see Get-WiredPolicy) with no PolicyGuid,
            DistinguishedName or PolicyData: Word is the declaration, its numbers as integers.

            Every field is declared (decision 310): a switched-off group is the word off, a
            switched-off value the word none. Refused, Category Schema, naming the field: a mapping
            with a field missing or one it does not have; a value of the wrong kind or outside its
            words; a name needing RDN escaping (ADR-0022 rule 7) or a description with a line break
            (decision 311); anything under useWindowsWiredAutoConfig false (decision 309 item 4);
            singleSignOn under computerOnly or guest (probe 7); both or neither EAP method, a PEAP
            inner method but securedPassword (decision 305); a thumbprint that is not 40 upper-case
            hex digits, or one twice; server names or roots declared under verifyServerCertificate
            false; and what no probe captured: certificateSelection with simpleCertificateSelection,
            or with nothing selected.

        .PARAMETER Declaration
            The definition's computer.wiredPolicy, a dictionary.

        .EXAMPLE
            $declared = New-WiredPolicy -Declaration $content.computer.wiredPolicy

            Returns the declared wired policy.

        .LINK
            docs/prd/0024-wired-network-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.WiredPolicy')]
    param (
        # The definition's computer.wiredPolicy.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $refuseDeclared = {
            param ([string]$Where, [string]$Problem)
            $text = "$Where $Problem"
            throw [GpoHammerException]::new($text, 'Schema', $script:WiredPolicyAdr, 'wired.declared', $null)
        }
        $map = [System.Collections.IDictionary]
        $fieldsOf = $script:WiredPolicyDeclaredFields
        $switchOf = $script:WiredPolicyDeclaredSwitch
        $numberOf = $script:WiredPolicyDeclaredNumber
        $offOr = $script:WiredPolicyDeclaredOffOr

        $where = $script:WiredPolicyWhere
        $general = @('name', 'description', 'useWindowsWiredAutoConfig')

        if ($Declaration -isnot $map) {
            & $refuseDeclared -Where $where -Problem 'is not a mapping of a wired policy''s fields'
        }

        $autoConfig = $Declaration['useWindowsWiredAutoConfig']

        if ($autoConfig -is [bool] -and -not $autoConfig) {
            foreach ($key in @($Declaration.Keys)) {
                if ($general -cnotcontains [string]$key) {
                    $problem = "has '$key' under useWindowsWiredAutoConfig false; nothing below it is " +
                    'declared'
                    & $refuseDeclared -Where $where -Problem $problem
                }
            }

            & $fieldsOf -Block $Declaration -Where $where -Field $general -What 'a wired policy'
        } else {
            $all = $general + @('dontAllowSharedUserCredentials', 'blockPeriodMinutes', 'ieee8021x')
            & $fieldsOf -Block $Declaration -Where $where -Field $all -What 'a wired policy'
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

        $null = & $switchOf -Block $Declaration -Where $where -Field 'useWindowsWiredAutoConfig'
        $word = [ordered]@{ name = $name; description = $text; useWindowsWiredAutoConfig = $autoConfig }

        if ($autoConfig) {
            $word.dontAllowSharedUserCredentials = & $switchOf -Block $Declaration -Where $where -Field (
                'dontAllowSharedUserCredentials')
            $word.blockPeriodMinutes = if (& $offOr -Value $Declaration['blockPeriodMinutes'] -Off 'none') {
                'none'
            } else {
                & $numberOf -Block $Declaration -Where $where -Field 'blockPeriodMinutes'
            }
            $ieeeWhere = "$where.ieee8021x"
            $ieeeDeclared = $Declaration['ieee8021x']
            $word.ieee8021x = 'off'

            if (-not (& $offOr -Value $ieeeDeclared -Off 'off')) {
                $oneXArgs = @{ Declared = $ieeeDeclared; Where = $ieeeWhere; Wireless = $false }
                $word.ieee8021x = & $script:WiredPolicyOneXDeclared @oneXArgs
            }
        }

        $noneArgs = @{ PolicyGuid = $null; DistinguishedName = $null; PolicyData = $null }
        & $script:WiredPolicyObject -Word $word -Leftover @() @noneArgs
    }
}


function Compare-WiredPolicy {
    <#
        .SYNOPSIS
            Compares a GPO's wired policy, held and declared (PRD-0024).

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.wiredPolicy. With both: one item per
            field that differs, Subject its dotted path (ieee8021x.authenticationMode), in
            declaration order; a group on one side and off on the other is one item; thumbprints
            compare as sets (build choice 3); a field on one side only is an Add or a Remove. When
            no field differs but the held policy has leftovers, one item, a cleanup (decision 309
            item 4). With one side, one Add or Remove of the policy, Subject its name.

        .PARAMETER Gpo
            The GPO, by definition name.

        .PARAMETER Current
            The GPO's wired policy, from Get-WiredPolicy, or $null when it holds none.

        .PARAMETER Desired
            The definition's wired policy, from New-WiredPolicy, or $null when it declares none.

        .EXAMPLE
            $drift = Compare-WiredPolicy -Gpo 'tier0-dc' -Current $held -Desired $declared

            Returns one item per field that differs.

        .LINK
            docs/prd/0024-wired-network-policy.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's wired policy.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.WiredPolicy')]
        [object]$Current,

        # The definition's wired policy.
        [Parameter(Mandatory)]
        [AllowNull()]
        [PSTypeName('GpoHammer.WiredPolicy')]
        [object]$Desired
    )

    process {
        $itemArgs = @{ Kind = 'gpo'; Definition = $Gpo; Part = $script:WiredPolicyWhere }

        if ($null -eq $Current -and $null -ne $Desired) {
            New-DriftItem @itemArgs -Subject $Desired.Name -Action 'Add' -Current $null -Desired $Desired.Name
        } elseif ($null -ne $Current -and $null -eq $Desired) {
            New-DriftItem @itemArgs -Subject $Current.Name -Action 'Remove' -Current $Current.Name -Desired $null
        } elseif ($null -ne $Current) {
            $found = [List[object]]::new()
            & $script:WiredPolicyDiff -Path '' -Now $Current.Word -Next $Desired.Word -Found $found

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


# Whether two Word values mean the same: lists as sets (build choice 3), text by case, numbers and
# switches by value, never across kinds.
$script:WiredPolicySame = {
    [CmdletBinding()]
    param ([object]$Left, [object]$Right)

    $list = [System.Collections.IList]

    if ($Left -is $list -or $Right -is $list) {
        $Left -is $list -and $Right -is $list -and
        [HashSet[string]]::new([string[]]@($Left), [StringComparer]::Ordinal).SetEquals([string[]]@($Right))
    } elseif ($Left -is [string] -or $Right -is [string]) {
        $Left -is [string] -and $Right -is [string] -and $Left -ceq $Right
    } elseif ($Left -is [bool] -or $Right -is [bool]) {
        $Left -is [bool] -and $Right -is [bool] -and $Left -eq $Right
    } else {
        $Left -eq $Right
    }
}

# The fields two Words differ in, as Subject, Action, Current and Desired, into Found: mappings by
# field, in the declared order then the held order; anything else as one value.
$script:WiredPolicyDiff = {
    [CmdletBinding()]
    param ([string]$Path, [object]$Now, [object]$Next, [List[object]]$Found)

    $map = [System.Collections.IDictionary]
    $prefix = if ($Path -ceq '') { '' } else { "$Path." }

    if ($Now -is $map -and $Next -is $map) {
        foreach ($key in $Next.Keys) {
            if ($Now.Contains($key)) {
                & $script:WiredPolicyDiff -Path "$prefix$key" -Now $Now[$key] -Next $Next[$key] -Found $Found
            } else {
                $Found.Add([pscustomobject]@{ Subject = "$prefix$key"; Action = 'Add'; Current = $null
                        Desired = $Next[$key]
                    })
            }
        }

        foreach ($key in $Now.Keys) {
            if (-not $Next.Contains($key)) {
                $Found.Add([pscustomobject]@{ Subject = "$prefix$key"; Action = 'Remove'; Current = $Now[$key]
                        Desired = $null
                    })
            }
        }
    } elseif (-not (& $script:WiredPolicySame -Left $Now -Right $Next)) {
        $Found.Add([pscustomobject]@{ Subject = $Path; Action = 'Change'; Current = $Now; Desired = $Next })
    }
}
