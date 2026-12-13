# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The reference definition command - decision 572 item 10. It turns one GPO definition into a chosen
# reference GPO: the settings go (git keeps them), the version numbers and the WMI filter are read from
# the domain. It reads Active Directory and writes only the definition file and the bindings file.

$script:ReferenceDefinitionAdr = 'docs/adr/0004-gpo-identity.md'

# The definition the GPO bound to Id has, by name, or null.
$script:ReferenceDefinitionName = {
    [CmdletBinding()]
    param ([object]$Set, [guid]$Id)

    foreach ($pair in $Set.Bindings.Gpo.GetEnumerator()) {
        if ([guid]$pair.Value -eq $Id) {
            [string]$pair.Key
        }
    }
}

# The chosen reference's content for one definition: its name kept, the version numbers and the WMI filter
# definition name as the domain holds them now, the note given, and a refused one's block kept as history.
$script:ReferenceDefinitionContent = {
    [CmdletBinding()]
    param ([object]$Container, [System.Collections.IDictionary]$Held, [string]$Note, [string]$FilterName)

    $block = [ordered]@{ kind = 'chosen' }

    if ($Note.Length -gt 0) {
        $block['note'] = $Note
    }

    if ($FilterName.Length -gt 0) {
        $block['wmiFilter'] = $FilterName
    }

    $block['version'] = & $script:ImportContentVersion -Container $Container
    $before = $Held['reference']

    if ($before -is [System.Collections.IDictionary] -and $before.Contains('refused')) {
        $block['refused'] = $before['refused']
    }

    [ordered]@{ kind = 'gpo'; name = [string]$Held['name']; reference = $block }
}


function Set-ReferenceDefinition {
    <#
        .SYNOPSIS
            Turns GPO definitions into chosen reference GPOs, GPOs left alone on purpose.

        .DESCRIPTION
            Reads the GPO the definition is bound to from the domain, and rewrites the definition
            as a chosen reference GPO: its identity, an optional note, the WMI filter definition the
            GPO points at (left out when no WMI filter definition is bound to that filter), and the
            GPO's version numbers. The definition's settings are dropped, and any certificate or
            script file only they named. A refused reference keeps its refused parts as history, and is
            then a chosen one in every way.

            The domain is only read, once, and the folder is written once. Emits one
            GpoHammer.ImportFile (Kind gpo, Action Edited) per definition, in the order given, nothing
            with -WhatIf. Refused, as the import is: a definition policy/ does not hold or does not
            bind, one that is a chosen reference already, a name given twice, a GPO the domain does not
            hold. One refused name writes nothing for any of them.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location.

        .PARAMETER Name
            The GPO definitions, by definition name. Several names are converted in one call.

        .PARAMETER Note
            Why the GPO is left alone, kept in the definition.

        .PARAMETER Domain
            The domain's DNS name, whose PDC emulator is read. Left out, the signed-in user's
            domain (USERDNSDOMAIN).

        .PARAMETER OverridePdcEmulator
            A domain controller to read in place of the PDC emulator.

        .EXAMPLE
            $written = Set-ReferenceDefinition -Path './policy' -Name 'team-b-browser' -Note 'Team B owns it'

            Leaves that GPO alone: plan tracks its links and its version, and apply never writes it.

        .EXAMPLE
            $written = Set-ReferenceDefinition -Path './policy' -Name 'team-b-browser', 'team-c-dock'

            Leaves both GPOs alone in one domain read and one write.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.ImportFile')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The GPO definitions.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string[]]$Name,

        # Why the GPO is left alone.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Note,

        # The domain's DNS name.
        [Parameter()]
        [string]$Domain = $env:UserDnsDomain,

        # A DC to use in place of the PDC emulator.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $existing = Get-DeclarationSet -Path $full
        $ordinal = [System.StringComparer]::Ordinal
        $chosen = [System.Collections.Generic.HashSet[string]]::new($ordinal)
        $ids = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)

        # Every name is checked before the domain is read: the first refusal throws and nothing is written.
        foreach ($each in $Name) {
            if (-not $chosen.Add($each)) {
                $text = "GPO definition '$each' is named twice"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ReferenceDefinitionAdr)
            }

            if (-not $existing.Gpo.ContainsKey($each)) {
                $text = "policy/ holds no GPO definition named '$each'"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ReferenceDefinitionAdr)
            }

            if (-not $existing.Bindings.Gpo.ContainsKey($each)) {
                $text = "GPO definition '$each' is bound to no GPO; apply or import it first"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ReferenceDefinitionAdr)
            }

            $heldReference = $existing.Gpo[$each].Content['reference']

            if ($heldReference -is [System.Collections.IDictionary] -and $heldReference['kind'] -ceq 'chosen') {
                $text = "GPO definition '$each' is a chosen reference GPO already"
                throw [GpoHammerException]::new($text, 'Precondition', $script:ReferenceDefinitionAdr)
            }

            $ids[$each] = [guid]$existing.Bindings.Gpo[$each]
        }

        $dcFile = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
        $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
        $domainName = & $script:SettingsFileDomain -Path $dcFile -Domain $givenDomain

        if ([string]::IsNullOrEmpty($domainName)) {
            $domainName = $Domain
        }

        if ([string]::IsNullOrEmpty($domainName)) {
            $text = 'No domain is named and the signed-in user has none; pass -Domain with the domain''s DNS' +
            ' name'
            throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md')
        }

        $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
        $server = (Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName).Name
        $null = Test-Prerequisite -Server $server
        # Refusals are collected, not thrown: a refused GPO is the one this command is mostly run on.
        $snapshot = Get-DomainSnapshot -Server $server -DistinguishedName ([string[]]@()) -CollectRefusal
        $containers = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)

        # Every GPO is checked before any content is built, so a missing one refuses the whole call.
        foreach ($each in $Name) {
            $wanted = $ids[$each]
            $found = @($snapshot.GroupPolicyContainer | Where-Object -FilterScript { [guid]$_.Id -eq $wanted })

            if ($found.Count -eq 0) {
                $text = "The domain holds no GPO {$($wanted.ToString().ToUpperInvariant())}, which '$each' is " +
                'bound to'
                throw [GpoHammerException]::new($text, 'Precondition', $script:ReferenceDefinitionAdr)
            }

            $containers[$each] = $found[0]
        }

        $changed = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)

        foreach ($each in $Name) {
            $filterName = ''
            $filterId = & $script:ImportContentFilterId -Container $containers[$each]

            if ($null -ne $filterId) {
                foreach ($pair in $existing.Bindings.WmiFilter.GetEnumerator()) {
                    if ([guid]$pair.Value -eq $filterId) {
                        $filterName = [string]$pair.Key
                    }
                }

                if ($filterName.Length -eq 0) {
                    $warning = "GPO '$each' points at a WMI filter no definition is bound to; the reference " +
                    'names none'
                    Write-Information -MessageData $warning -InformationAction Continue
                }
            }

            $contentArgs = @{
                Container  = $containers[$each]
                Held       = $existing.Gpo[$each].Content
                Note       = if ($PSBoundParameters.ContainsKey('Note')) { $Note } else { '' }
                FilterName = $filterName
            }
            $changed[$each] = & $script:ReferenceDefinitionContent @contentArgs
        }

        $quoted = ($Name | ForEach-Object -Process { "'$_'" }) -join ', '
        $action = "Write GPO definition $quoted as a chosen reference GPO"

        if ($PSCmdlet.ShouldProcess($full, $action)) {
            $content = [pscustomobject]@{
                PSTypeName       = 'GpoHammer.DeclarationSetContent'
                Gpo              = $changed
                WmiFilter        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                LinkOrder        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                GpoBinding       = $existing.Bindings.Gpo
                WmiFilterBinding = $existing.Bindings.WmiFilter
                CertificateFile  = [ordered]@{}
                ScriptFile       = [ordered]@{}
            }
            # Confirmed by this command's own ShouldProcess. The writer drops a certificate or script file
            # no definition names now, and Set-BindingsFile moves the bindings to the reference section.
            $set = Set-DeclarationSet -Path $full -Content $content -Existing -Confirm:$false

            foreach ($each in $Name) {
                [pscustomobject]@{
                    PSTypeName = 'GpoHammer.ImportFile'
                    Path       = $set.Gpo[$each].Path
                    Kind       = 'gpo'
                    Action     = 'Edited'
                }
            }
        }
    }
}
