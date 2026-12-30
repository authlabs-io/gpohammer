# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# AppLocker rules - PRD-0023, decision 297.
#
# An AppLocker rule is one REG_SZ value Value under SrpV2\<collection>\<rule id> of a Machine
# Registry.pol: one rule element of the AppLocker XML, then CR LF and the terminating NUL. Its words
# are its declaration as a definition holds it: id, name, description, action, user, exactly one
# condition (path, publisher or hashes) and, beside a path or publisher condition, exceptions.
# Plan compares a rule's Meaning, its words with the user as a SID alone, never the stored text
# (decision 297 item 6). The rule collections that hold the rules are in
# src/engine/RuleCollection.ps1.

$script:AppLockerRuleAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:AppLockerRuleIdPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
$script:AppLockerRuleSidPattern = '^S-1-[0-9]+(-[0-9]+)+$'
$script:AppLockerRuleVersionPattern = '^(\*|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$'
$script:AppLockerRuleHashPattern = '^0x[0-9a-f]{64}$'
$script:AppLockerRuleHashType = 'SHA256'

# Each condition's word and the rule element it makes.
$script:AppLockerRuleElement = [ordered]@{
    path      = 'FilePathRule'
    publisher = 'FilePublisherRule'
    hashes    = 'FileHashRule'
}
$script:AppLockerRuleAction = [ordered]@{ allow = 'Allow'; deny = 'Deny' }
$script:AppLockerRuleField = @('id', 'name', 'description', 'action', 'user')
$script:AppLockerRulePublisherField = @('publisher', 'product', 'file', 'versionLow', 'versionHigh')
$script:AppLockerRuleHashField = @('hash', 'file', 'length')
$script:AppLockerRuleExceptionField = @('paths', 'publishers', 'hashes')

# The attributes a rule element and each condition element hold, in GPMC's order (decision 297 item 6).
$script:AppLockerRuleAttribute = @('Id', 'Name', 'Description', 'UserOrGroupSid', 'Action')
$script:AppLockerRulePublisherAttribute = @('PublisherName', 'ProductName', 'BinaryName')
$script:AppLockerRuleRangeAttribute = @('LowSection', 'HighSection')
$script:AppLockerRuleHashAttribute = @('Type', 'Data', 'SourceFileName', 'SourceFileLength')

# Text as an XML attribute value: the four characters an attribute cannot hold as themselves.
$script:AppLockerRuleEscape = {
    [CmdletBinding()]
    param ([string]$Text)

    $Text.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}

# One attribute, with the space before it.
$script:AppLockerRuleAttributeText = {
    [CmdletBinding()]
    param ([string]$Name, [string]$Text)

    ' ' + $Name + '="' + (& $script:AppLockerRuleEscape -Text $Text) + '"'
}

# A publisher condition's words as its element.
$script:AppLockerRulePublisherText = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Publisher)

    $attribute = $script:AppLockerRuleAttributeText
    '<FilePublisherCondition' + (& $attribute -Name 'PublisherName' -Text $Publisher['publisher']) +
    (& $attribute -Name 'ProductName' -Text $Publisher['product']) +
    (& $attribute -Name 'BinaryName' -Text $Publisher['file']) + '><BinaryVersionRange' +
    (& $attribute -Name 'LowSection' -Text $Publisher['versionLow']) +
    (& $attribute -Name 'HighSection' -Text $Publisher['versionHigh']) + '/></FilePublisherCondition>'
}

# A path condition's element.
$script:AppLockerRulePathText = {
    [CmdletBinding()]
    param ([string]$Path)

    '<FilePathCondition' + (& $script:AppLockerRuleAttributeText -Name 'Path' -Text $Path) + '/>'
}

# A list of file hashes as one hash condition element.
$script:AppLockerRuleHashText = {
    [CmdletBinding()]
    param ([object[]]$Hash)

    $attribute = $script:AppLockerRuleAttributeText
    $files = @(foreach ($one in $Hash) {
            '<FileHash' + (& $attribute -Name 'Type' -Text $script:AppLockerRuleHashType) +
            (& $attribute -Name 'Data' -Text $one['hash']) +
            (& $attribute -Name 'SourceFileName' -Text $one['file']) +
            (& $attribute -Name 'SourceFileLength' -Text ([string]$one['length'])) + '/>'
        })

    '<FileHashCondition>' + ($files -join '') + '</FileHashCondition>'
}

# A rule's words as GPMC writes the value (decision 297 item 6): the element alone, attributes in
# GPMC's order, exceptions publisher, path then hash, no whitespace between elements, CR LF after.
$script:AppLockerRuleText = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Word)

    $attribute = $script:AppLockerRuleAttributeText
    $condition = @($script:AppLockerRuleElement.Keys | Where-Object -FilterScript { $Word.Contains($_) })[0]
    $element = $script:AppLockerRuleElement[$condition]
    $text = '<' + $element + (& $attribute -Name 'Id' -Text $Word['id']) +
    (& $attribute -Name 'Name' -Text $Word['name']) +
    (& $attribute -Name 'Description' -Text $Word['description']) +
    (& $attribute -Name 'UserOrGroupSid' -Text $Word['user']['sid']) +
    (& $attribute -Name 'Action' -Text $script:AppLockerRuleAction[$Word['action']]) + '><Conditions>'

    switch ($condition) {
        'path' { $text += & $script:AppLockerRulePathText -Path $Word['path'] }
        'publisher' { $text += & $script:AppLockerRulePublisherText -Publisher $Word['publisher'] }
        'hashes' { $text += & $script:AppLockerRuleHashText -Hash @($Word['hashes']) }
    }

    $text += '</Conditions>'
    $exception = if ($Word.Contains('exceptions')) { $Word['exceptions'] } else { $null }
    $inner = ''

    if ($null -ne $exception) {
        foreach ($one in $exception['publishers']) {
            $inner += & $script:AppLockerRulePublisherText -Publisher $one
        }

        foreach ($one in $exception['paths']) {
            $inner += & $script:AppLockerRulePathText -Path $one
        }

        if (@($exception['hashes']).Count -gt 0) {
            $inner += & $script:AppLockerRuleHashText -Hash @($exception['hashes'])
        }
    }

    if ($inner.Length -gt 0) {
        $text += '<Exceptions>' + $inner + '</Exceptions>'
    }

    $text + '</' + $element + '>' + "`r`n"
}

# A rule's words checked and built (decision 297 item 4), as New-AppLockerRule describes, or
# refused in Category, naming the collection and the rule. Held allows a user with no name: a SID
# the directory no longer resolves, which import refuses and plan does not need.
$script:AppLockerRuleBuild = {
    [CmdletBinding()]
    param ([string]$Collection, [object]$Declaration, [string]$Category, [bool]$Held)

    $map = [System.Collections.IDictionary]
    $list = [System.Collections.IList]
    $ruleWhere = "computer.applocker.$Collection rule"

    if ($Declaration -is $map -and $Declaration['id'] -is [string]) {
        $ruleWhere += " $($Declaration['id'])"
    }

    if ($Declaration -is $map -and $Declaration['name'] -is [string]) {
        $ruleWhere += " '$($Declaration['name'])'"
    }

    $ruleCategory = $Category
    $refuseRule = {
        param ([string]$Problem)
        throw [GpoHammerException]::new(
            "$ruleWhere $Problem", $ruleCategory, $script:AppLockerRuleAdr, 'applocker.declared', $null)
    }
    $isText = { param ([object]$Text, [bool]$Empty) $Text -is [string] -and ($Empty -or $Text.Length -gt 0) }

    # One publisher condition's words, in order.
    $publisherOf = {
        param ([object]$Given, [string]$At)

        $keys = @(if ($Given -is $map) { $Given.Keys })

        $field = $script:AppLockerRulePublisherField
        $strange = @($keys | Where-Object -FilterScript { $field -cnotcontains $_ })

        if ($Given -isnot $map -or $keys.Count -ne 5 -or $strange.Count -gt 0) {
            & $refuseRule "$At is not a mapping of $($script:AppLockerRulePublisherField -join ', ')"
        }

        $words = [ordered]@{}

        foreach ($field in $script:AppLockerRulePublisherField) {
            if (-not (& $isText -Text $Given[$field] -Empty $false)) {
                & $refuseRule "$At has $field other than text; write * for any"
            }

            $words[$field] = $Given[$field]
        }

        foreach ($field in 'versionLow', 'versionHigh') {
            if ($words[$field] -notmatch $script:AppLockerRuleVersionPattern) {
                & $refuseRule "$At has $field '$($words[$field])', not * or a version such as 1.2.3.4"
            }

            # Each part is 16 bits: Windows read a stored 10.0.99999.0 back as 10.0.34463.0 (live run).
            # Held text is read as stored, so plan shows the drift and apply can mend it.
            $versionPart = @($words[$field] -split '\.' | Where-Object -FilterScript { $_ -ne '*' })
            $wide = @($versionPart | Where-Object -FilterScript { [long]$_ -gt 65535 })
            if ($ruleCategory -ceq 'Schema' -and $wide.Count -gt 0) {
                & $refuseRule "$At has $field '$($words[$field])', a part above 65535; each part is 16 bits"
            }
        }

        $words
    }

    # One file hash's words, in order.
    $hashOf = {
        param ([object]$Given, [string]$At)

        $keys = @(if ($Given -is $map) { $Given.Keys })

        $field = $script:AppLockerRuleHashField
        $strange = @($keys | Where-Object -FilterScript { $field -cnotcontains $_ })

        if ($Given -isnot $map -or $keys.Count -ne 3 -or $strange.Count -gt 0) {
            & $refuseRule "$At is not a mapping of $($script:AppLockerRuleHashField -join ', ')"
        }

        if ($Given['hash'] -isnot [string] -or $Given['hash'] -cnotmatch $script:AppLockerRuleHashPattern) {
            & $refuseRule ("$At has hash '$($Given['hash'])', not 0x and 64 lower-case hex digits, as GPMC " +
                'stores a SHA256 hash')
        }

        if (-not (& $isText -Text $Given['file'] -Empty $true)) {
            & $refuseRule "$At has file other than text"
        }

        $length = $Given['length']

        if (($length -isnot [int] -and $length -isnot [long]) -or $length -lt 0) {
            & $refuseRule "$At has length '$length', not a file size in bytes"
        }

        [ordered]@{ hash = $Given['hash']; file = $Given['file']; length = [long]$length }
    }

    # A non-empty list of file hashes.
    $hashesOf = {
        param ([object]$Given, [string]$At, [bool]$Empty)

        if ($Given -isnot $list -or ($Given.Count -eq 0 -and -not $Empty)) {
            & $refuseRule "$At is not a list of file hashes"
        }

        $words = [List[object]]::new()

        foreach ($one in $Given) {
            $words.Add((& $hashOf -Given $one -At $At))
        }

        , $words.ToArray()
    }

    if ($Declaration -isnot $map) {
        & $refuseRule 'is not a mapping'
    }

    $conditions = @($script:AppLockerRuleElement.Keys | Where-Object -FilterScript { $Declaration.Contains($_) })
    $known = $script:AppLockerRuleField + @($script:AppLockerRuleElement.Keys) + 'exceptions'

    foreach ($key in @($Declaration.Keys)) {
        if ($known -cnotcontains [string]$key) {
            & $refuseRule "has '$key', which an AppLocker rule does not have"
        }
    }

    foreach ($field in $script:AppLockerRuleField) {
        if (-not $Declaration.Contains($field)) {
            & $refuseRule "has no $field"
        }
    }

    if ($Declaration['id'] -isnot [string] -or $Declaration['id'] -cnotmatch $script:AppLockerRuleIdPattern) {
        & $refuseRule ("has id '$($Declaration['id'])', not a lower-case GUID such as New-Guid gives")
    }

    if (-not (& $isText -Text $Declaration['name'] -Empty $false)) {
        & $refuseRule 'has name other than text'
    }

    if (-not (& $isText -Text $Declaration['description'] -Empty $true)) {
        & $refuseRule "has description other than text; write '' for none"
    }

    $actionWords = @($script:AppLockerRuleAction.Keys)

    if ($Declaration['action'] -isnot [string] -or $actionWords -cnotcontains $Declaration['action']) {
        & $refuseRule "has action '$($Declaration['action'])', not $($actionWords -join ', ')"
    }

    $user = $Declaration['user']
    $userKeys = @(if ($user -is $map) { $user.Keys })

    $principal = $user -is $map -and $userKeys.Count -eq 2 -and $user.Contains('sid') -and $user.Contains('name')

    if (-not $principal) {
        & $refuseRule 'has user other than a principal { sid, name }'
    }

    if ($user['sid'] -isnot [string] -or $user['sid'] -cnotmatch $script:AppLockerRuleSidPattern) {
        & $refuseRule "has user sid '$($user['sid'])', not a SID"
    }

    $nameKnown = & $isText -Text $user['name'] -Empty $false

    if (-not $nameKnown -and -not ($Held -and $null -eq $user['name'])) {
        & $refuseRule 'has user name other than text'
    }

    if ($conditions.Count -ne 1) {
        & $refuseRule ("has $($conditions.Count) of path, publisher and hashes, not exactly one")
    }

    $condition = $conditions[0]

    if ($Collection -ceq 'packagedApp' -and $condition -cne 'publisher') {
        & $refuseRule ("is a $condition rule; a packaged app rule has a publisher condition, the only one " +
            'GPMC offers')
    }

    $words = [ordered]@{
        id          = $Declaration['id']
        name        = $Declaration['name']
        description = $Declaration['description']
        action      = $Declaration['action']
        user        = [ordered]@{ sid = $user['sid'].ToUpperInvariant(); name = $user['name'] }
    }

    switch ($condition) {
        'path' {
            if (-not (& $isText -Text $Declaration['path'] -Empty $false)) {
                & $refuseRule 'has path other than text'
            }

            $words.path = $Declaration['path']
        }
        'publisher' { $words.publisher = & $publisherOf -Given $Declaration['publisher'] -At 'publisher' }
        'hashes' { $words.hashes = & $hashesOf -Given $Declaration['hashes'] -At 'hashes' -Empty $false }
    }

    if ($condition -ceq 'hashes' -and $Declaration.Contains('exceptions')) {
        & $refuseRule 'has exceptions; a hash rule has none'
    }

    if ($condition -cne 'hashes') {
        if (-not $Declaration.Contains('exceptions')) {
            & $refuseRule 'has no exceptions; write paths, publishers and hashes, each [] for none'
        }

        $exception = $Declaration['exceptions']
        $exceptionKeys = @(if ($exception -is $map) { $exception.Keys })
        $exceptionField = $script:AppLockerRuleExceptionField
        $unknown = @($exceptionKeys | Where-Object -FilterScript { $exceptionField -cnotcontains $_ })

        if ($exception -isnot $map -or $exceptionKeys.Count -ne 3 -or $unknown.Count -gt 0) {
            & $refuseRule 'has exceptions other than a mapping of paths, publishers and hashes'
        }

        foreach ($field in $script:AppLockerRuleExceptionField) {
            if ($exception[$field] -isnot $list) {
                & $refuseRule "has exceptions.$field other than a list; write [] for none"
            }
        }

        $paths = @(foreach ($one in $exception['paths']) {
                if (-not (& $isText -Text $one -Empty $false)) {
                    & $refuseRule 'has exceptions.paths holding other than text'
                }

                $one
            })
        $publishers = @(foreach ($one in $exception['publishers']) {
                & $publisherOf -Given $one -At 'exceptions.publishers'
            })
        $exceptionHashes = & $hashesOf -Given $exception['hashes'] -At 'exceptions.hashes' -Empty $true

        $words.exceptions = [ordered]@{ paths = $paths; publishers = $publishers; hashes = $exceptionHashes }
    }

    $meaning = [ordered]@{}

    foreach ($key in $words.Keys) {
        $meaning[$key] = if ($key -ceq 'user') { $words.user.sid } else { $words[$key] }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.AppLockerRule'
        Collection = $Collection
        Id         = $words.id
        Name       = $words.name
        Sid        = $words.user.sid
        Rule       = $words
        Meaning    = ConvertTo-Json -InputObject $meaning -Compress -Depth 8
        Text       = & $script:AppLockerRuleText -Word $words
        Record     = $null
    }
}


function New-AppLockerRule {
    <#
        .SYNOPSIS
            Builds one AppLocker rule from its declaration (PRD-0023).

        .DESCRIPTION
            Returns one GpoHammer.AppLockerRule: Collection, Id, Name, Sid (the user's, upper case),
            Rule (the words: id, name, description, action, user, the one condition and, beside a
            path or publisher condition, exceptions), Meaning (what plan compares: the words with the
            user as its SID alone), Text (the value GPMC writes, decision 297 item 6) and Record
            (null; a held rule's own record).

            Refused, Category Schema, naming the collection and the rule (decision 297 item 4): a
            rule that is not a mapping; a field it does not have, or one of id, name, description,
            action and user missing; an id that is not a lower-case GUID; an action but allow or
            deny; a user that is not a principal { sid, name }; other than exactly one of path,
            publisher and hashes; a packaged app rule without a publisher condition; a publisher
            condition missing a field, or a version but * or four numbers; a hash but 0x and 64
            lower-case hex digits (item 7); exceptions on a hash rule, or missing on another.

        .PARAMETER Collection
            The rule collection the rule is declared in, by its word (executable, windowsInstaller,
            script, dll, packagedApp or managedInstaller).

        .PARAMETER Declaration
            The rule's declaration, a dictionary.

        .EXAMPLE
            $rule = New-AppLockerRule -Collection script -Declaration $declaration

            Builds the declared script rule.

        .LINK
            docs/prd/0023-applocker.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.AppLockerRule')]
    param (
        # The rule collection's word.
        [Parameter(Mandatory)]
        [ValidateSet('executable', 'windowsInstaller', 'script', 'dll', 'packagedApp', 'managedInstaller')]
        [string]$Collection,

        # The rule's declaration.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $buildArgs = @{ Collection = $Collection; Declaration = $Declaration; Category = 'Schema'; Held = $false }
        & $script:AppLockerRuleBuild @buildArgs
    }
}


function Get-AppLockerRule {
    <#
        .SYNOPSIS
            Reads one AppLocker rule from its Registry.pol record (PRD-0023).

        .DESCRIPTION
            Returns one GpoHammer.AppLockerRule (see New-AppLockerRule) for a record
            SrpV2\<collection>\<rule id> : Value, its Record that record, its user named from
            NtAccountName (null for a SID the directory does not resolve). A hash is read lower
            case, as GPMC stores it (decision 297 item 7).

            Refused, Category Precondition, naming the record: data that is not one REG_SZ string;
            text that is not one rule element of a shape a probe captured (an attribute or element
            no probe wrote, a condition that is not the rule's own, a hash type but SHA256); a rule
            whose Id is not the key's.

        .PARAMETER Collection
            The rule collection the record is under, by its word.

        .PARAMETER Record
            The rule's record, from Get-RegistryPol.

        .PARAMETER NtAccountName
            Each SID's NT account name, from the run's snapshot.

        .EXAMPLE
            $rule = Get-AppLockerRule -Collection executable -Record $record -NtAccountName $names

            Returns the rule the record holds.

        .LINK
            docs/prd/0023-applocker.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.AppLockerRule')]
    param (
        # The rule collection's word.
        [Parameter(Mandatory)]
        [ValidateSet('executable', 'windowsInstaller', 'script', 'dll', 'packagedApp', 'managedInstaller')]
        [string]$Collection,

        # The rule's record.
        [Parameter(Mandatory)]
        [object]$Record,

        # Each SID's NT account name.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $recordWhere = "AppLocker rule '$($Record.Key)\$($Record.Value)'"
        $refuseRecord = {
            param ([string]$Problem, [Parameter(Mandatory)][string]$Code)
            $held = "$recordWhere $Problem"
            throw [GpoHammerException]::new($held, 'Precondition', $script:AppLockerRuleAdr, $Code, $null)
        }
        $text = if ($Record.Type -eq 1) { & $script:AdmxDataString -Data ([byte[]]$Record.Data) } else { $null }

        if ($null -eq $text) {
            & $refuseRecord 'is not one REG_SZ string' -Code 'applocker.malformed-value'
        }

        $body = if ($text.EndsWith("`r`n")) { $text.Substring(0, $text.Length - 2) } else { $text }

        # No DTD and no resolver: a rule has neither, and an entity could reach the network.
        $settings = [System.Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($body), $settings)

        try {
            $document.Load($reader)
        } catch [System.Xml.XmlException] {
            $message = "$recordWhere is not well-formed XML: $($_.Exception.Message)"
            throw [GpoHammerException]::new(
                $message, 'Precondition', $script:AppLockerRuleAdr, 'applocker.xml-malformed', $_.Exception)
        } finally {
            $reader.Dispose()
        }

        # An element's attributes by name, exactly the names given; its child elements, in order.
        $attributesOf = {
            param ([System.Xml.XmlElement]$Element, [string[]]$Name)

            $found = [ordered]@{}

            foreach ($one in $Element.get_Attributes()) {
                if ($Name -cnotcontains $one.get_Name()) {
                    & $refuseRecord ("has attribute $($one.get_Name()) on $($Element.get_Name()), which no " +
                        'probe captured') -Code 'applocker.uncaptured'
                }

                $found[$one.get_Name()] = $one.get_Value()
            }

            foreach ($one in $Name) {
                if (-not $found.Contains($one)) {
                    $shown = "has no attribute $one on $($Element.get_Name())"
                    & $refuseRecord $shown -Code 'applocker.malformed-value'
                }
            }

            $found
        }
        $childrenOf = {
            param ([System.Xml.XmlNode]$Node)

            foreach ($child in $Node.get_ChildNodes()) {
                $kind = $child.get_NodeType()

                if ($kind -eq [System.Xml.XmlNodeType]::Element) {
                    $child
                } elseif ($kind -ne [System.Xml.XmlNodeType]::Whitespace) {
                    $shown = "holds a $kind node in $($Node.get_Name()), which no probe captured"
                    & $refuseRecord $shown -Code 'applocker.uncaptured'
                }
            }
        }
        $publisherOf = {
            param ([System.Xml.XmlElement]$Element)

            $named = & $attributesOf -Element $Element -Name $script:AppLockerRulePublisherAttribute
            $range = @(& $childrenOf -Node $Element)

            if ($range.Count -ne 1 -or $range[0].get_Name() -cne 'BinaryVersionRange' -or
                @(& $childrenOf -Node $range[0]).Count -gt 0) {
                $shown = 'has a publisher condition without exactly one BinaryVersionRange'
                & $refuseRecord $shown -Code 'applocker.malformed-value'
            }

            $section = & $attributesOf -Element $range[0] -Name $script:AppLockerRuleRangeAttribute
            [ordered]@{
                publisher   = $named['PublisherName']
                product     = $named['ProductName']
                file        = $named['BinaryName']
                versionLow  = $section['LowSection']
                versionHigh = $section['HighSection']
            }
        }
        $hashesOf = {
            param ([System.Xml.XmlElement]$Element)

            foreach ($file in @(& $childrenOf -Node $Element)) {
                if ($file.get_Name() -cne 'FileHash' -or @(& $childrenOf -Node $file).Count -gt 0) {
                    $shown = "has $($file.get_Name()) in a hash condition, which no probe captured"
                    & $refuseRecord $shown -Code 'applocker.uncaptured'
                }

                $hash = & $attributesOf -Element $file -Name $script:AppLockerRuleHashAttribute

                if ($hash['Type'] -cne $script:AppLockerRuleHashType) {
                    $shown = ("has hash type '$($hash['Type'])'; only SHA256 was captured")
                    & $refuseRecord $shown -Code 'applocker.uncaptured'
                }

                $length = [long]0

                if (-not [long]::TryParse($hash['SourceFileLength'], [ref]$length)) {
                    $shown = "has SourceFileLength '$($hash['SourceFileLength'])', not a number"
                    & $refuseRecord $shown -Code 'applocker.malformed-value'
                }

                [ordered]@{
                    hash   = $hash['Data'].ToLowerInvariant()
                    file   = $hash['SourceFileName']
                    length = $length
                }
            }
        }
        $pathOf = {
            param ([System.Xml.XmlElement]$Element)

            if (@(& $childrenOf -Node $Element).Count -gt 0) {
                $shown = 'has a path condition holding elements, which no probe captured'
                & $refuseRecord $shown -Code 'applocker.uncaptured'
            }

            (& $attributesOf -Element $Element -Name @('Path'))['Path']
        }

        $root = $document.get_DocumentElement()
        $condition = @($script:AppLockerRuleElement.Keys |
                Where-Object -FilterScript { $script:AppLockerRuleElement[$_] -ceq $root.get_Name() })

        if ($condition.Count -ne 1) {
            $elements = @($script:AppLockerRuleElement.Values) -join ', '
            & $refuseRecord "is a $($root.get_Name()) element, not one of $elements" -Code 'applocker.uncaptured'
        }

        $condition = $condition[0]
        $attribute = & $attributesOf -Element $root -Name $script:AppLockerRuleAttribute
        $parts = @(& $childrenOf -Node $root)
        $names = @($parts | ForEach-Object -Process { $_.get_Name() })
        $alone = $names.Count -eq 1 -and $names[0] -ceq 'Conditions'
        $excepted = $names.Count -eq 2 -and $names[0] -ceq 'Conditions' -and $names[1] -ceq 'Exceptions'
        $shapeOk = $alone -or ($excepted -and $condition -cne 'hashes')

        if (-not $shapeOk) {
            & $refuseRecord ("holds $($names -join ', '), not Conditions and, beside a path or publisher, " +
                'Exceptions') -Code 'applocker.malformed-value'
        }

        $conditionElement = @(& $childrenOf -Node $parts[0])
        $wanted = @{
            path      = 'FilePathCondition'
            publisher = 'FilePublisherCondition'
            hashes    = 'FileHashCondition'
        }

        if ($conditionElement.Count -ne 1 -or $conditionElement[0].get_Name() -cne $wanted[$condition]) {
            $shown = "has conditions other than one $($wanted[$condition])"
            & $refuseRecord $shown -Code 'applocker.malformed-value'
        }

        $actionWord = @($script:AppLockerRuleAction.Keys |
                Where-Object -FilterScript { $script:AppLockerRuleAction[$_] -ceq $attribute['Action'] })

        if ($actionWord.Count -ne 1) {
            $shown = "has Action '$($attribute['Action'])', not Allow or Deny"
            & $refuseRecord $shown -Code 'applocker.malformed-value'
        }

        $keyId = $Record.Key.Substring($Record.Key.LastIndexOf('\') + 1)

        if (-not [string]::Equals($keyId, $attribute['Id'], [StringComparison]::OrdinalIgnoreCase)) {
            & $refuseRecord "has Id '$($attribute['Id'])', not its key's" -Code 'applocker.malformed-value'
        }

        $sid = $attribute['UserOrGroupSid'].ToUpperInvariant()
        $userName = if ($NtAccountName.Contains($sid) -and -not [string]::IsNullOrEmpty($NtAccountName[$sid])) {
            $NtAccountName[$sid]
        } else {
            $null
        }
        $words = [ordered]@{
            id          = $attribute['Id'].ToLowerInvariant()
            name        = $attribute['Name']
            description = $attribute['Description']
            action      = $actionWord[0]
            user        = [ordered]@{ sid = $sid; name = $userName }
        }

        switch ($condition) {
            'path' { $words.path = & $pathOf -Element $conditionElement[0] }
            'publisher' { $words.publisher = & $publisherOf -Element $conditionElement[0] }
            'hashes' { $words.hashes = @(& $hashesOf -Element $conditionElement[0]) }
        }

        if ($condition -cne 'hashes') {
            $paths = [List[object]]::new()
            $publishers = [List[object]]::new()
            $exceptionHashes = [List[object]]::new()

            foreach ($one in @(if ($parts.Count -eq 2) { & $childrenOf -Node $parts[1] })) {
                switch -CaseSensitive ($one.get_Name()) {
                    'FilePathCondition' { $paths.Add((& $pathOf -Element $one)) }
                    'FilePublisherCondition' { $publishers.Add((& $publisherOf -Element $one)) }
                    'FileHashCondition' {
                        foreach ($hash in @(& $hashesOf -Element $one)) {
                            $exceptionHashes.Add($hash)
                        }
                    }
                    default {
                        $shown = "has exception $($one.get_Name()), which no probe captured"
                        & $refuseRecord $shown -Code 'applocker.uncaptured'
                    }
                }
            }

            $words.exceptions = [ordered]@{
                paths      = $paths.ToArray()
                publishers = $publishers.ToArray()
                hashes     = $exceptionHashes.ToArray()
            }
        }

        $buildArgs = @{ Collection = $Collection; Declaration = $words; Category = 'Precondition'; Held = $true }
        $rule = & $script:AppLockerRuleBuild @buildArgs
        $rule.Record = $Record
        $rule
    }
}


function Compare-AppLockerRule {
    <#
        .SYNOPSIS
            Compares one rule collection's AppLocker rules, held and declared, by ID (decision 297).

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part computer.applocker.<collection>.rules, Subject the
            rule's ID and name, Current and Desired the rules: an Add for a declared ID the GPO does
            not hold, a Remove for a held ID not declared, a Change for an ID whose Meaning differs.
            Declared rules come first, in declaration order, then the removed ones in held order.

        .PARAMETER Gpo
            The GPO, by definition name.

        .PARAMETER Collection
            The rule collection, by its word.

        .PARAMETER Current
            The GPO's rules in that collection, from Get-AppLockerRule.

        .PARAMETER Desired
            The definition's rules in that collection, from New-AppLockerRule.

        .EXAMPLE
            $drift = Compare-AppLockerRule -Gpo 'tier0-dc' -Collection executable -Current $held -Desired $declared

            Returns one item per rule that differs.

        .LINK
            docs/prd/0023-applocker.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The rule collection's word.
        [Parameter(Mandatory)]
        [ValidateSet('executable', 'windowsInstaller', 'script', 'dll', 'packagedApp', 'managedInstaller')]
        [string]$Collection,

        # The GPO's rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AppLockerRule')]
        [object[]]$Current,

        # The definition's rules.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AppLockerRule')]
        [object[]]$Desired
    )

    process {
        $heldById = [Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($one in $Current) {
            $heldById[$one.Id] = $one
        }

        $declaredIds = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $ruleGpo = $Gpo
        $rulePart = "computer.applocker.$Collection.rules"
        $itemOf = {
            param ([object]$Shown, [object]$Held, [object]$Declared, [string]$Action)

            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $ruleGpo
                Part       = $rulePart
                Subject    = "$($Shown.Id) '$($Shown.Name)'"
                Current    = $Held
                Desired    = $Declared
                Action     = $Action
            }
            New-DriftItem @itemArgs
        }

        foreach ($one in $Desired) {
            $null = $declaredIds.Add($one.Id)
            $heldRule = $null

            if (-not $heldById.TryGetValue($one.Id, [ref]$heldRule)) {
                & $itemOf -Shown $one -Held $null -Declared $one -Action 'Add'
            } elseif ($heldRule.Meaning -cne $one.Meaning) {
                & $itemOf -Shown $one -Held $heldRule -Declared $one -Action 'Change'
            }
        }

        foreach ($one in $Current) {
            if (-not $declaredIds.Contains($one.Id)) {
                & $itemOf -Shown $one -Held $one -Declared $null -Action 'Remove'
            }
        }
    }
}
