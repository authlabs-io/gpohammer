# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ADMX catalog - decisions 330 and 332.
#
# The Administrative Templates part of the settings catalog, built from the central store a domain
# holds rather than shipped: one entry per policy and side, naming the policy as a declaration does
# and as GPMC shows it, with each element's type, limits and the value GPMC fills in. The CLI writes
# it as JSON Lines (src/cli/SettingsCatalog.ps1); this file builds it and changes nothing.

$script:AdmxCatalogSide = @{
    Machine = @('computer')
    User    = @('user')
    Both    = @('computer', 'user')
}
$script:AdmxCatalogGpmc = @{
    computer = 'Computer Configuration > Policies > Administrative Templates > '
    user     = 'User Configuration > Policies > Administrative Templates > '
}
$script:AdmxCatalogAbout = @(
    'Administrative Templates policies from the central store. A policy is declared under'
    'computer.policies or user.policies as {policy, display, state, elements}; when its state is'
    'Enabled every element is required, and when Disabled it takes none.'
) -join ' '


function ConvertTo-AdmxCatalog {
    <#
        .SYNOPSIS
            Builds the ADMX catalog from a central store.

        .DESCRIPTION
            Returns one GpoHammer.AdmxCatalog with Header and Entry (project decision 332).

            Header names the kind (admx-catalog), the store's path, language and hash, the build
            time, the number of entries, and each file the store read (path, size, write time,
            SHA-256), so a later search can tell the store changed.

            Entry holds one entry per policy and side, in store order, computer before user for a
            policy of class Both. An entry has id (the declaration's RFC 9535 JSONPath, project
            decision 330), side, policy, label (GPMC's name), display (what a declaration's display
            holds), gpmc (the full GPMC path), node, description (the help text), unsupported
            (import's reasons, in either state, empty when import takes it), states (Enabled,
            Disabled, both or neither: the states no reason rules out), presentation (the dialog's lines in
            order, each { text } or { element }) and elements, in the dialog's order and then any
            element it does not show (PRD-0030). Each element has id, element, label (the
            presentation's, else the element id), type (the shape a declaration holds), the
            settings catalog's fields for what the dialog offers (maxLength; values and freeText
            for a combo box; maxItems; minimum, maximum and step; a drop-down's values; entryName
            and duplicates for a list), default when GPMC fills one in, and whenLeftOut.

        .PARAMETER CentralStore
            The central store, from Get-CentralStore.

        .PARAMETER Built
            When the catalog was built. Defaults to now.

        .EXAMPLE
            $catalog = ConvertTo-AdmxCatalog -CentralStore (Get-CentralStore -Path $storePath)

            Returns the store's ADMX catalog, ready to write as JSON Lines.

        .LINK
            docs/decisions/0332-admx-catalog-commands.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.AdmxCatalog')]
    param (
        # The central store.
        [Parameter(Mandatory)]
        [ValidateNotNull()]
        [object]$CentralStore,

        # When the catalog was built.
        [Parameter()]
        [datetime]$Built = [datetime]::UtcNow
    )

    process {
        $entries = [System.Collections.Generic.List[object]]::new()

        foreach ($definition in ($CentralStore.Policy.Values | Sort-Object -Property 'Rank')) {
            foreach ($side in $script:AdmxCatalogSide[[string]$definition.Class]) {
                $entries.Add((& $script:AdmxCatalogEntry -Definition $definition -Side $side))
            }
        }

        $files = foreach ($file in @($CentralStore.File)) {
            [ordered]@{
                path             = $file.Path
                length           = $file.Length
                lastWriteTimeUtc = $file.LastWriteTimeUtc.ToUniversalTime().ToString('o')
                hash             = $file.Hash
            }
        }

        $header = [ordered]@{
            kind     = 'admx-catalog'
            about    = $script:AdmxCatalogAbout
            store    = $CentralStore.Path
            language = $CentralStore.Language
            hash     = $CentralStore.Hash
            built    = $Built.ToUniversalTime().ToString('o')
            policies = $entries.Count
            files    = @($files)
        }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.AdmxCatalog'
            Header     = $header
            Entry      = $entries.ToArray()
        }
    }
}


# One policy on one side, as an ADMX catalog entry: the ordered dictionary ConvertTo-AdmxCatalog
# describes. The policy name always sits in a single-quoted RFC 9535 string with \ and ' escaped, and
# an element id that is not a plain name is written ['<id>'].
$script:AdmxCatalogEntry = {
    [CmdletBinding()]
    param ([object]$Definition, [string]$Side)

    $quoted = $Definition.Name.Replace('\', '\\').Replace("'", "\'")
    $id = "`$.$Side.policies[?@.policy=='$quoted']"

    # The dialog's order: the elements its controls show, then any it does not, in ADMX order.
    $shown = @($Definition.Presentation | Where-Object -FilterScript { $null -ne $_.Element } |
            ForEach-Object -Process { $_.Element })
    $inDialogOrder = @(foreach ($elementId in $shown) {
            $Definition.Element | Where-Object -FilterScript { $_.Id -eq $elementId }
        }) + @($Definition.Element | Where-Object -FilterScript { $_.Id -notin $shown })

    $elements = foreach ($element in $inDialogOrder) {
        $elementPath = if ($element.Id -match '^[A-Za-z_][A-Za-z0-9_]*$') {
            ".elements.$($element.Id)"
        } else {
            ".elements['$($element.Id.Replace('\', '\\').Replace("'", "\'"))']"
        }

        $described = [ordered]@{
            id      = $id + $elementPath
            element = $element.Id
            label   = if ([string]::IsNullOrEmpty($element.Label)) { $element.Id } else { $element.Label }
        }

        switch ($element.Kind) {
            'text' {
                $described['type'] = 'string'

                if ($null -ne $element.MaxLength) {
                    $described['maxLength'] = $element.MaxLength
                }

                if ($element.Control -eq 'comboBox') {
                    $described['values'] = @(& $script:AdmxCatalogSuggestion -Element $element)
                    $described['freeText'] = $true
                }
            }
            'multiText' {
                $described['type'] = 'list'
                # Plan refuses an Enabled policy's option left empty (decision 427).
                $described['minItems'] = 1

                if ($null -ne $element.MaxStrings) {
                    $described['maxItems'] = $element.MaxStrings
                }

                if ($null -ne $element.MaxLength) {
                    $described['maxLength'] = $element.MaxLength
                }
            }
            'decimal' {
                $described['type'] = 'integer'
                # Unstated limits are what the engine enforces: any DWORD.
                $described['minimum'] = 0
                $described['maximum'] = [uint32]::MaxValue

                if ($null -ne $element.MinValue) {
                    $described['minimum'] = $element.MinValue
                }

                if ($null -ne $element.MaxValue) {
                    $described['maximum'] = $element.MaxValue
                }

                if ($null -ne $element.Step) {
                    $described['step'] = $element.Step
                }
            }
            'boolean' {
                $described['type'] = 'boolean'
            }
            'enum' {
                # A drop-down's value is its item's display text (ADR-0008 rule 12).
                $described['type'] = 'choice'
                $described['values'] = @($element.Item | ForEach-Object -Process {
                        [ordered]@{ value = $_.Text; label = $_.Text }
                    })
            }
            'list' {
                if ($element.ExplicitValue) {
                    $described['type'] = 'map'
                    $described['entryName'] = 'given'
                    $described['minProperties'] = 1
                } elseif ($element.NumberedName) {
                    $described['type'] = 'list'
                    $described['minItems'] = 1
                    $described['entryName'] = 'numbered'
                    $described['duplicates'] = 'kept'
                } else {
                    $described['type'] = 'list'
                    $described['minItems'] = 1
                    $described['entryName'] = 'value'
                    $described['duplicates'] = 'refused'
                }
            }
            default {
                $described['type'] = [string]$element.Kind
            }
        }

        if ($null -ne $element.Default) {
            $described['default'] = $element.Default
        }

        # An Enabled policy needs every element (PRD-0004 decision 2).
        $described['whenLeftOut'] = [ordered]@{ required = $true }
        $described
    }

    $presentation = foreach ($line in @($Definition.Presentation)) {
        if ($null -eq $line.Element) {
            [ordered]@{ text = $line.Text }
        } else {
            [ordered]@{ element = $line.Element }
        }
    }

    # The states a declaration can take: those no uncaptured shape rules out (ADR-0008 rule 8).
    $offered = @(
        if (@($Definition.UnsupportedEnabled).Count -eq 0) { 'Enabled' }
        if (@($Definition.UnsupportedDisabled).Count -eq 0) { 'Disabled' }
    )

    [ordered]@{
        id           = $id
        side         = $Side
        policy       = $Definition.Name
        label        = $Definition.Label
        display      = $Definition.Display
        gpmc         = $script:AdmxCatalogGpmc[$Side] + $Definition.Display
        node         = "$Side.policies.admin-templates"
        description  = $Definition.Explain
        unsupported  = @($Definition.Unsupported)
        states       = $offered
        presentation = @($presentation)
        elements     = @($elements)
    }
}

# A combo box's suggestions as the settings catalog's values, in the order GPMC lists them: as the
# ADML gives them under noSort="true", else sorted by language, ignoring case, as GPMC's dialog
# showed (project decision 425): a_b before aa, co-op before coal, an accented letter beside its
# own, item10 before item9. Texts equal but for case keep their ADML order (a stable sort).
$script:AdmxCatalogSuggestion = {
    [CmdletBinding()]
    param ([object]$Element)

    $texts = [System.Collections.Generic.List[string]]::new()
    $byLanguage = [System.Globalization.CultureInfo]::InvariantCulture.CompareInfo
    $ignoreCase = [System.Globalization.CompareOptions]::IgnoreCase

    # Each text goes after every one not above it, so equal texts keep their order.
    foreach ($suggestion in @($Element.Suggestion)) {
        $at = $texts.Count

        while (-not $Element.NoSort -and $at -gt 0 -and
            $byLanguage.Compare($texts[$at - 1], $suggestion, $ignoreCase) -gt 0) {
            $at--
        }

        $texts.Insert($at, $suggestion)
    }

    foreach ($text in $texts) {
        [ordered]@{ value = $text; label = $text }
    }
}
