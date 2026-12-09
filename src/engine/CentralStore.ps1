# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Central store loader - PRD-0004, ADR-0008 rules 7, 8 and 11.
#
# Reads every .admx file and its en-US .adml from one PolicyDefinitions directory into plain typed
# objects: one ADMX policy definition per policy, keyed '<ADMX file>:<policy name>' ignoring case.
# It reads files and nothing else - no directory access, no write.
#
# Rule 8: a policy whose shape has no GPMC capture in tests/fixtures/ is kept, with its keys
# indexed so import can see what it claims, but marked Unsupported with the reason. The supported
# shapes are the ones docs/reference/admx-probes.md lists; anything else is refused by name.

$script:CentralStoreAdr = 'docs/adr/0008-registry-setting-declarations.md'
$script:CentralStoreLanguage = 'en-US'
$script:CentralStoreCompare = [StringComparer]::OrdinalIgnoreCase
$script:AdmxElementKinds = @('text', 'multiText', 'decimal', 'boolean', 'enum', 'list')
$script:AdmxChild = "*[local-name()='{0}']"

# Resolves a '$(string.id)' reference against an ADML string table; empty when it cannot.
$script:AdmxText = {
    [CmdletBinding()]
    param ([string]$Reference, [object]$String)

    $text = ''

    if ($null -ne $String -and $Reference -match '^\$\(string\.(?<id>[^)]+)\)$') {
        $id = $Matches['id']

        if ($String.ContainsKey($id)) {
            $text = $String[$id].Trim()
        }
    }

    $text
}


function Get-CentralStore {
    <#
        .SYNOPSIS
            Loads a central store: every ADMX policy definition with its en-US display text.

        .DESCRIPTION
            Returns one GpoHammer.CentralStore with the directory, a content hash, each file read
            (its path relative to the store in lower case, size, write time and SHA-256), every
            ADMX policy definition keyed '<ADMX file>:<policy name>' (ignoring case), and the claim
            index that maps a registry key and value name, or a list key, to the definitions that
            can write it.

            The hash is SHA-256 over a sorted manifest of each .admx and en-US .adml file: its
            path relative to the store, lower case, and its own SHA-256. Other languages are not
            read. A missing directory, or one holding no .admx file, is a refusal.

            With PolicyName and RegistryKey, only some definitions are built (project decision 396):
            those named, and those whose ADMX holds one of the keys, so every claim on a key is
            kept. Validate reads a store this way; building all 5,730 of a test domain's took 8 seconds.

        .PARAMETER Path
            The PolicyDefinitions directory.

        .PARAMETER PolicyName
            The definitions to build, each '<ADMX file>:<policy name>', ignoring case.

        .PARAMETER RegistryKey
            The registry keys whose claims to keep, ignoring case.

        .EXAMPLE
            $store = Get-CentralStore -Path '\\DC01\SYSVOL\contoso.com\Policies\PolicyDefinitions'

            Loads the domain's central store.

        .LINK
            docs/adr/0008-registry-setting-declarations.md
    #>
    [CmdletBinding(DefaultParameterSetName = 'All')]
    [OutputType('GpoHammer.CentralStore')]
    param (
        # The PolicyDefinitions directory.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The definitions to build.
        [Parameter(Mandatory, ParameterSetName = 'Some')]
        [AllowEmptyCollection()]
        [string[]]$PolicyName,

        # The registry keys whose claims to keep.
        [Parameter(Mandatory, ParameterSetName = 'Some')]
        [AllowEmptyCollection()]
        [string[]]$RegistryKey
    )

    process {
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
            $text = "Central store '$Path' does not exist"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreAdr)
        }

        $root = (Resolve-Path -LiteralPath $Path).ProviderPath
        $admxFiles = @(Get-ChildItem -LiteralPath $root -Filter '*.admx' -File |
                Sort-Object -Property { $_.BaseName.ToUpperInvariant() })

        if ($admxFiles.Count -eq 0) {
            $text = "Central store '$root' holds no .admx file"
            throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreAdr)
        }

        $languageDir = @(Get-ChildItem -LiteralPath $root -Directory |
                Where-Object -FilterScript { $_.Name -eq $script:CentralStoreLanguage })
        $admlFiles = @{}

        if ($languageDir.Count -eq 1) {
            foreach ($file in Get-ChildItem -LiteralPath $languageDir[0].FullName -Filter '*.adml' -File) {
                $admlFiles[$file.BaseName.ToUpperInvariant()] = $file
            }
        }

        # Pass 1: parse every file, so a category in one file can be named by a policy in another.
        $stringPath = "//*[local-name()='stringTable']/*[local-name()='string']"
        $presentationPath = "//*[local-name()='presentationTable']/*[local-name()='presentation']"
        $namespacePath = "/*/*[local-name()='policyNamespaces']/*"
        $documents = foreach ($file in $admxFiles) {
            $admx = [System.Xml.XmlDocument]::new()
            $admx.Load($file.FullName)
            $strings = $null
            $presentations = [Dictionary[string, System.Xml.XmlElement]]::new([StringComparer]::Ordinal)
            $adml = $admlFiles[$file.BaseName.ToUpperInvariant()]

            if ($null -ne $adml) {
                $resources = [System.Xml.XmlDocument]::new()
                $resources.Load($adml.FullName)
                $strings = [Dictionary[string, string]]::new([StringComparer]::Ordinal)

                foreach ($stringNode in $resources.SelectNodes($stringPath)) {
                    $strings[$stringNode.GetAttribute('id')] = $stringNode.InnerText
                }

                foreach ($presentationNode in $resources.SelectNodes($presentationPath)) {
                    $presentations[$presentationNode.GetAttribute('id')] = $presentationNode
                }
            }

            $namespace = ''
            $prefixes = @{}

            foreach ($namespaceNode in $admx.SelectNodes($namespacePath)) {
                $prefixes[$namespaceNode.GetAttribute('prefix')] = $namespaceNode.GetAttribute('namespace')

                if ($namespaceNode.LocalName -eq 'target') {
                    $namespace = $namespaceNode.GetAttribute('namespace')
                }
            }

            [pscustomobject]@{
                File          = $file
                Admx          = $admx
                Strings       = $strings
                Presentations = $presentations
                Namespace     = $namespace
                Prefixes      = $prefixes
            }
        }

        $categories = @{}
        $categoryPath = "/*/*[local-name()='categories']/*[local-name()='category']"

        foreach ($document in $documents) {
            foreach ($categoryNode in $document.Admx.SelectNodes($categoryPath)) {
                $parent = $categoryNode.SelectSingleNode(($script:AdmxChild -f 'parentCategory'))
                $categories["$($document.Namespace):$($categoryNode.GetAttribute('name'))"] = [pscustomobject]@{
                    Display  = $categoryNode.GetAttribute('displayName')
                    Parent   = if ($null -ne $parent) { $parent.GetAttribute('ref') } else { '' }
                    Document = $document
                }
            }
        }

        # Pass 2: one definition per policy, in store order (file name, then position in file).
        $policies = [Dictionary[string, object]]::new($script:CentralStoreCompare)
        $claims = [Dictionary[string, List[object]]]::new($script:CentralStoreCompare)
        $listClaims = [Dictionary[string, List[object]]]::new($script:CentralStoreCompare)
        $policyPath = "/*/*[local-name()='policies']/*[local-name()='policy']"
        $rank = 0
        $isSome = $PSCmdlet.ParameterSetName -eq 'Some'
        $named = [HashSet[string]]::new($script:CentralStoreCompare)
        $wantedName = [HashSet[string]]::new([string[]]@($PolicyName), $script:CentralStoreCompare)
        $wantedKey = [HashSet[string]]::new([string[]]@($RegistryKey), $script:CentralStoreCompare)

        foreach ($document in $documents) {
            foreach ($policyNode in $document.Admx.SelectNodes($policyPath)) {
                $rank++
                $admxName = $document.File.BaseName + ':' + $policyNode.GetAttribute('name')

                if (-not $named.Add($admxName)) {
                    $text = "Central store defines ADMX policy '$admxName' twice"
                    throw [GpoHammerException]::new($text, 'Precondition', $script:CentralStoreAdr)
                }

                # Every key a definition claims is the policy's or one written in its ADMX.
                $isWanted = -not $isSome -or $wantedName.Contains($admxName)

                if (-not $isWanted -and $wantedKey.Count -gt 0) {
                    foreach ($keyNode in $policyNode.SelectNodes('descendant-or-self::*/@key')) {
                        $isWanted = $isWanted -or $wantedKey.Contains($keyNode.Value)
                    }
                }

                if (-not $isWanted) {
                    continue
                }

                $definitionArgs = @{
                    Node     = $policyNode
                    Document = $document
                    Category = $categories
                    Rank     = $rank
                }
                $definition = Get-AdmxPolicyDefinition @definitionArgs
                $policies[$definition.Name] = $definition

                foreach ($claim in $definition.Claim) {
                    $index = if ($claim.List) { $listClaims } else { $claims }
                    $claimKey = if ($claim.List) { $claim.Key } else { $claim.Key + '\' + $claim.ValueName }

                    if (-not $index.ContainsKey($claimKey)) {
                        $index[$claimKey] = [List[object]]::new()
                    }

                    if (-not $index[$claimKey].Contains($definition)) {
                        $index[$claimKey].Add($definition)
                    }
                }
            }
        }

        $manifest = [List[string]]::new()
        $fileList = [List[object]]::new()

        foreach ($file in @($admxFiles) + @($admlFiles.Values)) {
            $relative = [System.IO.Path]::GetRelativePath($root, $file.FullName).Replace('\', '/')
            $fileHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            $manifest.Add($relative.ToLowerInvariant() + "`t" + $fileHash)
            $fileList.Add([pscustomobject]@{
                    Path             = $relative.ToLowerInvariant()
                    Length           = $file.Length
                    LastWriteTimeUtc = $file.LastWriteTimeUtc
                    Hash             = $fileHash
                })
        }

        $manifest.Sort([StringComparer]::Ordinal)
        $manifestBytes = [System.Text.Encoding]::UTF8.GetBytes(($manifest -join "`n"))
        $storeHash = [System.Security.Cryptography.SHA256]::HashData($manifestBytes)

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.CentralStore'
            Path       = $root
            Hash       = [System.Convert]::ToHexString($storeHash)
            Language   = $script:CentralStoreLanguage
            File       = @($fileList | Sort-Object -Property 'Path')
            Policy     = $policies
            Claim      = $claims
            ListClaim  = $listClaims
        }
    }
}


function Get-AdmxPolicyDefinition {
    <#
        .SYNOPSIS
            Reads one ADMX policy node into an ADMX policy definition.

        .DESCRIPTION
            Returns the policy's name, class, key, value forms, elements, enabled and disabled
            lists, client extension, en-US name (Label), display text ('<category> > ... >
            <name>'), en-US help text (Explain) and store rank; the presentation's lines in the
            dialog's order (Presentation: each { Text } for a text line, '' when blank, or
            { Element } naming the element a control shows, once); the registry names it claims; and
            Unsupported, the reasons its shape is outside the captured set (ADR-0008 rule 8), empty
            when it is supported.

            Support is per state: UnsupportedEnabled and UnsupportedDisabled hold the reasons that
            rule out each state, and Unsupported is their union. A stated value, a list and what an
            element writes rule out the state that writes them; a reason about the policy as a whole
            (no display text, writing nothing, one stated value without the other) rules out both.

            The display walk follows parent categories across files through each file's namespace
            prefixes. A category the store does not define contributes its reference text and
            ends the walk.

        .PARAMETER Node
            The policy element.

        .PARAMETER Document
            The parsed file the policy is in.

        .PARAMETER Category
            Every category in the store, keyed '<namespace>:<name>'.

        .PARAMETER Rank
            The policy's position in store order.

        .EXAMPLE
            $definition = Get-AdmxPolicyDefinition -Node $node -Document $doc -Category $all -Rank 7

            Returns the definition of the seventh policy in the store.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxPolicyDefinition')]
    param (
        # The policy element.
        [Parameter(Mandatory)]
        [System.Xml.XmlElement]$Node,

        # The parsed file the policy is in.
        [Parameter(Mandatory)]
        [pscustomobject]$Document,

        # Every category in the store.
        [Parameter(Mandatory)]
        [hashtable]$Category,

        # The policy's position in store order.
        [Parameter(Mandatory)]
        [int]$Rank
    )

    process {
        # Each reason in the order found, and the states it rules out (ADR-0008 rule 8: support is
        # per state). One about the policy as a whole rules out both.
        $reasons = [List[string]]::new()
        $reasonState = @{ Enabled = [List[string]]::new(); Disabled = [List[string]]::new() }
        $addReason = {
            param ([string]$Reason, [string[]]$RuledOut = @('Enabled', 'Disabled'))

            $reasons.Add($Reason)

            foreach ($ruledOutState in $RuledOut) {
                $reasonState[$ruledOutState].Add($Reason)
            }
        }
        $key = $Node.GetAttribute('key')
        $valueName = $Node.GetAttribute('valueName')
        $enabledValue = $null
        $disabledValue = $null

        $valueNode = $Node.SelectSingleNode(($script:AdmxChild -f 'enabledValue'))
        if ($null -ne $valueNode) {
            $enabledValue = Get-AdmxValue -Node $valueNode
        }

        $valueNode = $Node.SelectSingleNode(($script:AdmxChild -f 'disabledValue'))
        if ($null -ne $valueNode) {
            $disabledValue = Get-AdmxValue -Node $valueNode
        }

        if ($null -ne $enabledValue -and $enabledValue.Kind -notin 'Decimal', 'String') {
            & $addReason -Reason "a policy value of kind '$($enabledValue.Kind)'" -RuledOut 'Enabled'
        }

        if ($null -ne $disabledValue -and $disabledValue.Kind -notin 'Decimal', 'String') {
            & $addReason -Reason "a policy value of kind '$($disabledValue.Kind)'" -RuledOut 'Disabled'
        }

        if (($null -eq $enabledValue) -ne ($null -eq $disabledValue)) {
            & $addReason -Reason 'an enabled value without a disabled value, or the reverse'
        }

        if ($valueName -eq '' -and $null -ne $enabledValue) {
            & $addReason -Reason 'an enabled value with no value name'
        }

        # The presentation's controls, by the element each one shows, and its lines in order.
        $controls = @{}
        $lines = [List[object]]::new()

        if ($Node.GetAttribute('presentation') -match '^\$\(presentation\.(?<id>[^)]+)\)$' -and
            $Document.Presentations.ContainsKey($Matches['id'])) {
            foreach ($control in $Document.Presentations[$Matches['id']].ChildNodes) {
                if ($control -isnot [System.Xml.XmlElement]) {
                    continue
                }

                if ($control.LocalName -eq 'text') {
                    # GPMC shows a blank line as a gap; any other line as written.
                    $lineText = $control.InnerText

                    if ($lineText.Trim() -eq '') {
                        $lineText = ''
                    }

                    $lines.Add([pscustomobject]@{ Text = $lineText; Element = $null })
                } elseif ($control.GetAttribute('refId') -ne '') {
                    if (-not $controls.ContainsKey($control.GetAttribute('refId'))) {
                        $controls[$control.GetAttribute('refId')] = $control
                    }

                    $lines.Add([pscustomobject]@{ Text = $null; Element = $control.GetAttribute('refId') })
                }
            }
        }

        $elements = [List[object]]::new()
        $container = $Node.SelectSingleNode(($script:AdmxChild -f 'elements'))

        if ($null -ne $container) {
            foreach ($child in $container.ChildNodes) {
                if ($child -is [System.Xml.XmlElement]) {
                    $elementArgs = @{
                        Node         = $child
                        PolicyKey    = $key
                        String       = $Document.Strings
                        Presentation = $controls[$child.GetAttribute('id')]
                    }
                    $elements.Add((Get-AdmxElement @elementArgs))
                }
            }
        }

        # A control line names its element as the ADMX spells it; one naming no element, or an
        # element already shown, shows nothing GPMC can bind, so it is left out.
        $presentation = [List[object]]::new()
        $shown = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($line in $lines) {
            if ($null -eq $line.Element) {
                $presentation.Add($line)
            } else {
                $bound = @($elements | Where-Object -FilterScript { $_.Id -eq $line.Element })

                if ($bound.Count -gt 0 -and $shown.Add($bound[0].Id)) {
                    $presentation.Add([pscustomobject]@{ Text = $null; Element = $bound[0].Id })
                }
            }
        }

        # An element writes its values when Enabled; when Disabled only a deletion, a clear record or
        # a boolean's false value, so only the reasons it lists as UnsupportedDisabled rule that out.
        foreach ($element in $elements) {
            foreach ($reason in $element.Unsupported) {
                $elementState = @('Enabled')

                if ($element.UnsupportedDisabled -contains $reason) {
                    $elementState = @('Enabled', 'Disabled')
                }

                & $addReason -Reason "element '$($element.Id)': $reason" -RuledOut $elementState
            }
        }

        $lists = @{}

        foreach ($listName in 'enabledList', 'disabledList') {
            $listNode = $Node.SelectSingleNode(($script:AdmxChild -f $listName))
            $items = [List[object]]::new()
            # The enabled list is written only when Enabled, the disabled list only when Disabled.
            $listState = if ($listName -eq 'enabledList') { 'Enabled' } else { 'Disabled' }
            $article = if ($listName -match '^[aeiou]') { 'an' } else { 'a' }

            if ($null -ne $listNode) {
                if ($listNode.GetAttribute('defaultKey') -ne '') {
                    & $addReason -Reason "$article $listName with a default key" -RuledOut $listState
                }

                foreach ($item in $listNode.SelectNodes(($script:AdmxChild -f 'item'))) {
                    $itemValue = Get-AdmxValue -Node $item.SelectSingleNode(($script:AdmxChild -f 'value'))

                    if ($itemValue.Kind -notin 'Decimal', 'Delete', 'String') {
                        $listReason = "$article $listName value of kind '$($itemValue.Kind)'"
                        & $addReason -Reason $listReason -RuledOut $listState
                    }

                    $itemKey = $key

                    if ($item.GetAttribute('key') -ne '') {
                        $itemKey = $item.GetAttribute('key')
                    }

                    $items.Add([pscustomobject]@{
                            Key       = $itemKey
                            ValueName = $item.GetAttribute('valueName')
                            Value     = $itemValue
                        })
                }
            }

            $lists[$listName] = @($items)
        }

        if ($valueName -eq '' -and $elements.Count -eq 0 -and
            $lists['enabledList'].Count -eq 0 -and $lists['disabledList'].Count -eq 0) {
            & $addReason -Reason 'a policy that writes no registry value'
        }

        # Display: the policy's own text, then each parent category in front of it.
        $display = & $script:AdmxText -Reference $Node.GetAttribute('displayName') -String $Document.Strings
        $label = $display
        $explain = & $script:AdmxText -Reference $Node.GetAttribute('explainText') -String $Document.Strings

        if ($display -eq '') {
            & $addReason -Reason "no $script:CentralStoreLanguage display text"
        } else {
            $parts = [List[string]]::new()
            $parts.Add($display)
            $parent = $Node.SelectSingleNode(($script:AdmxChild -f 'parentCategory'))
            $ref = if ($null -ne $parent) { $parent.GetAttribute('ref') } else { '' }
            $from = $Document
            $depth = 0

            while ($ref -ne '' -and $depth -lt 32) {
                $depth++
                $prefix, $local = if ($ref.Contains(':')) { $ref.Split(':', 2) } else { '', $ref }
                $namespace = if ($prefix -eq '') { $from.Namespace } else { $from.Prefixes[$prefix] }
                $found = $Category["${namespace}:$local"]

                if ($null -eq $found) {
                    $parts.Insert(0, $ref)
                    $ref = ''
                } else {
                    $text = & $script:AdmxText -Reference $found.Display -String $found.Document.Strings
                    $parts.Insert(0, $(if ($text -eq '') { $local } else { $text }))
                    $ref = $found.Parent
                    $from = $found.Document
                }
            }

            $display = $parts -join ' > '
        }

        $claim = [List[object]]::new()

        if ($valueName -ne '') {
            $claim.Add([pscustomobject]@{ Key = $key; ValueName = $valueName; List = $false })
        }

        foreach ($element in $elements) {
            # An element on the policy's own value is that value, claimed once (GPMC writes it once:
            # probes 23 to 26). Captured for an enum or a REG_DWORD decimal, with no stated values.
            $ownValue = $valueName -ne '' -and $element.Kind -ne 'list' -and
            $script:CentralStoreCompare.Equals($element.Key, $key) -and
            $script:CentralStoreCompare.Equals($element.ValueName, $valueName)

            if ($ownValue -and ($element.Kind -notin 'enum', 'decimal' -or $element.StoreAsText)) {
                $shape = if ($element.StoreAsText) { 'decimal stored as text' } else { $element.Kind }
                $ownReason = "element '$($element.Id)' of kind '$shape' on the policy's own value"
                & $addReason -Reason $ownReason -RuledOut 'Enabled'
            }

            # Each stated value meets the element in its own state.
            $statedState = @(
                if ($null -ne $enabledValue) { 'Enabled' }
                if ($null -ne $disabledValue) { 'Disabled' }
            )

            if ($ownValue -and $statedState.Count -gt 0) {
                $besideReason = "an enabled or disabled value beside element '$($element.Id)', which " +
                'writes the same value'
                & $addReason -Reason $besideReason -RuledOut $statedState
            }

            if ($element.Kind -eq 'list') {
                $claim.Add([pscustomobject]@{ Key = $element.Key; ValueName = ''; List = $true })
            } elseif ($element.ValueName -ne '' -and -not $ownValue) {
                $claim.Add([pscustomobject]@{ Key = $element.Key; ValueName = $element.ValueName; List = $false })
            }

            foreach ($item in $element.Item) {
                foreach ($entry in $item.ValueList) {
                    $claim.Add([pscustomobject]@{ Key = $entry.Key; ValueName = $entry.ValueName; List = $false })
                }
            }
        }

        foreach ($item in @($lists['enabledList']) + @($lists['disabledList'])) {
            $claim.Add([pscustomobject]@{ Key = $item.Key; ValueName = $item.ValueName; List = $false })
        }

        [pscustomobject]@{
            PSTypeName          = 'GpoHammer.AdmxPolicyDefinition'
            Name                = $Document.File.BaseName + ':' + $Node.GetAttribute('name')
            Rank                = $Rank
            Class               = $Node.GetAttribute('class')
            Key                 = $key
            ValueName           = $valueName
            EnabledValue        = $enabledValue
            DisabledValue       = $disabledValue
            Element             = @($elements)
            Presentation        = @($presentation)
            EnabledList         = $lists['enabledList']
            DisabledList        = $lists['disabledList']
            ClientExtension     = $Node.GetAttribute('clientExtension')
            Label               = $label
            Display             = $display
            Explain             = $explain
            Claim               = @($claim)
            Unsupported         = @($reasons | Select-Object -Unique)
            UnsupportedEnabled  = @($reasonState['Enabled'] | Select-Object -Unique)
            UnsupportedDisabled = @($reasonState['Disabled'] | Select-Object -Unique)
        }
    }
}


function Get-AdmxElement {
    <#
        .SYNOPSIS
            Reads one ADMX element node.

        .DESCRIPTION
            Returns the element's id, label, GPMC's default, kind, key (its own, or the policy
            key), value name, client extension, validation limits and kind-specific shape: enum
            items with their en-US text, value and value list; list naming and additivity; boolean
            true and false values.
            Unsupported lists every shape this element has that no GPMC capture covers
            (ADR-0008 rule 8); UnsupportedDisabled those of them a Disabled policy writes too (a
            boolean's false value of another kind, a boolean's value list).

            List naming: explicitValue="true" uses the names given; a valuePrefix attribute that
            is present numbers the entries from 1, each name being the prefix and the number (an
            empty prefix leaves the number alone; probe 34 holds TCID1, TCID2); neither makes each
            entry's data its name (docs/reference/admx-probes.md, probes 13, 15, 16 and 20).

        .PARAMETER Node
            The element node, a child of the policy's <elements>.

        .PARAMETER PolicyKey
            The policy's key, used when the element has none.

        .PARAMETER String
            The file's en-US ADML string table, or nothing.

        .PARAMETER Presentation
            The ADML presentation control that shows the element (its refId is the element's id),
            or nothing. It gives Label, and Default, the value GPMC fills in when the policy is
            enabled: a text box's defaultValue, a decimal box's number, a check box's
            defaultChecked, a drop-down list's defaultItem as the item's text, or a combo box's
            default. Default is null when the control states none. It also gives Control (the
            control's name, '' when none shows the element), a combo box's Suggestion texts in
            ADML order and NoSort, and a decimal box's Step: its spinStep, else 1, or null when
            spin="false" (PRD-0030).

        .EXAMPLE
            $element = Get-AdmxElement -Node $node -PolicyKey $key -String $strings -Presentation $null

            Returns the element's definition.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxElement')]
    param (
        # The element node.
        [Parameter(Mandatory)]
        [System.Xml.XmlElement]$Node,

        # The policy's key.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$PolicyKey,

        # The file's en-US ADML string table.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$String,

        # The presentation control that shows the element.
        [Parameter()]
        [AllowNull()]
        [System.Xml.XmlElement]$Presentation
    )

    process {
        $kind = $Node.LocalName
        $reasons = [List[string]]::new()
        # The reasons that also rule out a Disabled policy: what it writes when Disabled.
        $disabledReasons = [List[string]]::new()
        $key = if ($Node.GetAttribute('key') -ne '') { $Node.GetAttribute('key') } else { $PolicyKey }
        $items = [List[object]]::new()
        $trueValue = $null
        $falseValue = $null
        $limits = @{}

        # A longDecimal's limits are QWORDs; every other limit is a DWORD. One that does not fit
        # leaves the element unsupported rather than failing the whole store.
        foreach ($limit in 'minValue', 'maxValue', 'maxLength', 'maxStrings') {
            $limits[$limit] = $null

            if ($Node.HasAttribute($limit)) {
                $limitText = $Node.GetAttribute($limit)
                $wide = [uint64]0
                $narrow = [uint32]0

                if ($kind -eq 'longDecimal' -and [uint64]::TryParse($limitText, [ref]$wide)) {
                    $limits[$limit] = $wide
                } elseif ($kind -ne 'longDecimal' -and [uint32]::TryParse($limitText, [ref]$narrow)) {
                    $limits[$limit] = $narrow
                } else {
                    $reasons.Add("a $limit of '$limitText'")
                }
            }
        }

        if ($kind -notin $script:AdmxElementKinds) {
            $reasons.Add("element kind '$kind'")
        }

        if ($Node.GetAttribute('soft') -eq 'true') {
            $reasons.Add('a soft element')
        }

        if ($kind -in 'multiText', 'list' -and $Node.GetAttribute('expandable') -eq 'true') {
            $reasons.Add("an expandable $kind")
        }

        if ($kind -eq 'boolean') {
            foreach ($child in $Node.ChildNodes) {
                if ($child -isnot [System.Xml.XmlElement]) {
                    continue
                }

                switch ($child.LocalName) {
                    'trueValue' { $trueValue = Get-AdmxValue -Node $child }
                    'falseValue' { $falseValue = Get-AdmxValue -Node $child }
                    default {
                        $reasons.Add("a boolean with a $($child.LocalName)")
                        $disabledReasons.Add("a boolean with a $($child.LocalName)")
                    }
                }
            }

            # A Disabled policy writes the false value too.
            if ($null -ne $trueValue -and $trueValue.Kind -ne 'Decimal') {
                $reasons.Add("a boolean value of kind '$($trueValue.Kind)'")
            }

            if ($null -ne $falseValue -and $falseValue.Kind -ne 'Decimal') {
                $reasons.Add("a boolean value of kind '$($falseValue.Kind)'")
                $disabledReasons.Add("a boolean value of kind '$($falseValue.Kind)'")
            }
        }

        if ($kind -eq 'enum') {
            foreach ($itemNode in $Node.SelectNodes(($script:AdmxChild -f 'item'))) {
                $text = & $script:AdmxText -Reference $itemNode.GetAttribute('displayName') -String $String
                $itemValue = Get-AdmxValue -Node $itemNode.SelectSingleNode(($script:AdmxChild -f 'value'))
                $listNode = $itemNode.SelectSingleNode(($script:AdmxChild -f 'valueList'))
                $valueList = [List[object]]::new()

                if ($itemValue.Kind -notin 'Decimal', 'String') {
                    $reasons.Add("an enum item value of kind '$($itemValue.Kind)'")
                }

                if ($null -ne $listNode) {
                    if ($listNode.GetAttribute('defaultKey') -ne '') {
                        $reasons.Add('an enum value list with a default key')
                    }

                    foreach ($entry in $listNode.SelectNodes(($script:AdmxChild -f 'item'))) {
                        $entryValue = Get-AdmxValue -Node $entry.SelectSingleNode(($script:AdmxChild -f 'value'))

                        if ($entryValue.Kind -ne 'Decimal') {
                            $reasons.Add("an enum value list entry of kind '$($entryValue.Kind)'")
                        }

                        $entryKey = $key

                        if ($entry.GetAttribute('key') -ne '') {
                            $entryKey = $entry.GetAttribute('key')
                        }

                        $valueList.Add([pscustomobject]@{
                                Key       = $entryKey
                                ValueName = $entry.GetAttribute('valueName')
                                Value     = $entryValue
                            })
                    }
                }

                $items.Add([pscustomobject]@{ Text = $text; Value = $itemValue; ValueList = @($valueList) })
            }
        }

        $label = ''
        $default = $null
        $control = ''
        $suggestions = [List[string]]::new()
        $step = $null

        if ($null -ne $Presentation) {
            $control = $Presentation.LocalName
            $labelNode = $Presentation.SelectSingleNode(($script:AdmxChild -f 'label'))
            $label = if ($null -ne $labelNode) {
                $labelNode.InnerText.Trim()
            } else {
                $Presentation.InnerText.Trim()
            }

            switch ($Presentation.LocalName) {
                'textBox' {
                    $defaultNode = $Presentation.SelectSingleNode(($script:AdmxChild -f 'defaultValue'))
                    if ($null -ne $defaultNode) {
                        $default = $defaultNode.InnerText
                    }
                }
                'comboBox' {
                    $defaultNode = $Presentation.SelectSingleNode(($script:AdmxChild -f 'default'))
                    if ($null -ne $defaultNode) {
                        $default = $defaultNode.InnerText
                    }

                    foreach ($suggestionNode in $Presentation.SelectNodes(($script:AdmxChild -f 'suggestion'))) {
                        $suggestions.Add($suggestionNode.InnerText)
                    }
                }
                'decimalTextBox' {
                    # Some presentations state an empty defaultValue; that is no default.
                    $number = [uint32]0
                    if ([uint32]::TryParse($Presentation.GetAttribute('defaultValue'), [ref]$number)) {
                        $default = $number
                    }

                    # The box spins unless spin="false", by spinStep, else by 1 (Microsoft's ADML schema).
                    if ($Presentation.GetAttribute('spin') -ne 'false') {
                        $step = [uint32]1
                        $spinStep = $Presentation.GetAttribute('spinStep')

                        if ([uint32]::TryParse($spinStep, [ref]$number) -and $number -gt 0) {
                            $step = $number
                        }
                    }
                }
                'checkBox' {
                    $default = $Presentation.GetAttribute('defaultChecked') -eq 'true'
                }
                'dropdownList' {
                    $index = -1
                    if ([int]::TryParse($Presentation.GetAttribute('defaultItem'), [ref]$index) -and
                        $index -ge 0 -and $index -lt $items.Count) {
                        $default = $items[$index].Text
                    }
                }
            }
        }

        [pscustomobject]@{
            PSTypeName          = 'GpoHammer.AdmxElement'
            Id                  = $Node.GetAttribute('id')
            Label               = $label
            Default             = $default
            Control             = $control
            Suggestion          = @($suggestions)
            NoSort              = $null -ne $Presentation -and $Presentation.GetAttribute('noSort') -eq 'true'
            Step                = $step
            Kind                = $kind
            Key                 = $key
            ValueName           = $Node.GetAttribute('valueName')
            ClientExtension     = $Node.GetAttribute('clientExtension')
            Required            = $Node.GetAttribute('required') -eq 'true'
            Expandable          = $Node.GetAttribute('expandable') -eq 'true'
            StoreAsText         = $Node.GetAttribute('storeAsText') -eq 'true'
            MinValue            = $limits['minValue']
            MaxValue            = $limits['maxValue']
            MaxLength           = $limits['maxLength']
            MaxStrings          = $limits['maxStrings']
            TrueValue           = $trueValue
            FalseValue          = $falseValue
            Item                = @($items)
            Additive            = $Node.GetAttribute('additive') -eq 'true'
            ExplicitValue       = $Node.GetAttribute('explicitValue') -eq 'true'
            NumberedName        = $Node.HasAttribute('valuePrefix')
            ValuePrefix         = $Node.GetAttribute('valuePrefix')
            Unsupported         = @($reasons)
            UnsupportedDisabled = @($disabledReasons)
        }
    }
}


function Get-AdmxValue {
    <#
        .SYNOPSIS
            Reads an ADMX value: a decimal, a string or a delete.

        .DESCRIPTION
            Takes the node that wraps the value (enabledValue, disabledValue, trueValue,
            falseValue, or an item's value) and returns its kind and content. Any other kind, such
            as longDecimal, is returned with that kind so the caller can mark the policy
            unsupported. An absent node is kind 'Missing'.

        .PARAMETER Node
            The wrapping node, or nothing when the value is absent.

        .EXAMPLE
            $value = Get-AdmxValue -Node $policy.SelectSingleNode("*[local-name()='enabledValue']")

            Returns Kind 'Decimal' and Decimal 1 for <enabledValue><decimal value="1" /></enabledValue>.
    #>
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxValue')]
    param (
        # The wrapping node.
        [Parameter(Mandatory)]
        [AllowNull()]
        [System.Xml.XmlNode]$Node
    )

    process {
        $child = $null

        if ($null -ne $Node) {
            # Strict mode refuses an index past the end, so an empty node is tested, not indexed.
            $children = @($Node.ChildNodes | Where-Object -FilterScript { $_ -is [System.Xml.XmlElement] })

            if ($children.Count -gt 0) {
                $child = $children[0]
            }
        }

        $kind = 'Missing'
        $decimal = [uint32]0
        $string = ''

        if ($null -ne $child) {
            switch ($child.LocalName) {
                'decimal' {
                    $kind = 'Decimal'
                    $decimal = [uint32]::Parse($child.GetAttribute('value'))
                }
                'string' {
                    $kind = 'String'
                    $string = $child.InnerText
                }
                'delete' { $kind = 'Delete' }
                default { $kind = $child.LocalName }
            }
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdmxValue'
            Kind       = $kind
            Decimal    = $decimal
            String     = $string
        }
    }
}
