# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The SID lookup adapter - ADR-0009 rule 4. The security template value layer is pure (rule 8); it
# takes a SID-to-name map, and this is where the map's names come from. The order is the rule's:
#   1. a SID in the domain: AD by objectSid, as NetBIOS name + '\' + sAMAccountName;
#   2. a group in the domain's CN=Builtin container: 'BUILTIN\' + CN;
#   3. a well-known SID outside any domain, from src/data/well-known-sids.json, in English, so neither
#      a PC lacking a Windows feature nor one in another language changes it (decisions 527, 528);
#   4. anything else: what Windows translates it to.
# A domain SID that AD does not hold is dead and goes no further: the directory is the authority for
# its own domain, as in the reference run. The reference shape is
# docs/reference/scripts/Test-DomainTemplateLayer.ps1, which ran over the whole domain on 2026-10-17.

$script:NtAccountNameAdr = 'docs/adr/0002-runtime-and-stack.md'

# Well-known SIDs outside any domain (decisions 527, 528): named from here, after the directory and
# before Windows, so neither whether one is dead nor its spelling depends on the PC.
$script:NtAccountNameWellKnown = [System.Collections.Generic.Dictionary[string, string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)

foreach ($wellKnown in (Get-Content -Raw -LiteralPath (
            Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\well-known-sids.json'
        ) | ConvertFrom-Json).names.PSObject.Properties) {
    $script:NtAccountNameWellKnown[$wellKnown.Name] = [string]$wellKnown.Value
}

# Why Windows could not translate: Translate throws a Win32Exception, not an unmapped value, when the
# trust to the value's domain fails (measured in the cross-domain lab, project decision 440).
$script:NtAccountNameTrustDown = 'Windows cannot translate {0}: {1}; the trust to its domain may be down'

# Windows' translation of a collection of identity references, the collection itself. A spec
# replaces it to fail as a broken trust does.
$script:NtAccountNameTranslate = {
    [CmdletBinding()]
    param ($References, [type]$Wanted)

    , $References.Translate($Wanted, $false)
}

# Rule 4's lookups the other way, for a scheduled task's accounts (project decision 174): each name's
# SID, from AD by sAMAccountName when it names the domain, from the CN=Builtin container when it
# names BUILTIN, else from Windows; $null when none holds it. A name in the domain that AD does not
# hold goes no further, as a domain SID does not.
$script:NtAccountNameSidOf = {
    [CmdletBinding()]
    param ([string]$Server, [string[]]$Name)

    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    $distinct = @(foreach ($value in $Name) {
            if ($seen.Add($value)) {
                $value
            }
        })
    $found = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
    $outside = [System.Collections.Generic.List[string]]::new()

    if ($distinct.Count -gt 0) {
        try {
            $domain = Get-ADDomain -Server $Server -ErrorAction Stop
            $builtinQuery = @{
                Server      = $Server
                SearchBase  = "CN=Builtin,$($domain.DistinguishedName)"
                Filter      = '*'
                Properties  = @('objectSid', 'cn')
                ErrorAction = 'Stop'
            }
            $builtin = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

            foreach ($object in @(Get-ADObject @builtinQuery)) {
                if ($null -ne $object.objectSid) {
                    $builtin[[string]$object.cn] = $object.objectSid.Value
                }
            }

            foreach ($value in $distinct) {
                $slash = $value.IndexOf('\')
                $prefix = if ($slash -ge 0) { $value.Substring(0, $slash) } else { '' }
                $account = $value.Substring($slash + 1)

                if ($prefix -ieq $domain.NetBIOSName) {
                    $nameQuery = @{
                        Server      = $Server
                        Filter      = "sAMAccountName -eq '$($account.Replace("'", "''"))'"
                        Properties  = @('objectSid')
                        ErrorAction = 'Stop'
                    }
                    $objects = @(Get-ADObject @nameQuery)
                    $found[$value] = @($null, $null)

                    if ($objects.Count -gt 0) {
                        $found[$value] = @($objects[0].objectSid.Value, 'Directory')
                    }
                } elseif ($prefix -ieq 'BUILTIN' -and $builtin.ContainsKey($account)) {
                    $found[$value] = @($builtin[$account], 'Builtin')
                } else {
                    $outside.Add($value)
                }
            }
        } catch {
            $text = "Cannot look up NT account names on '$Server' through Active Directory Web Services"
            $text += ' (TCP 9389)'
            throw [GpoHammerException]::new($text, 'Precondition', $script:NtAccountNameAdr, $_.Exception)
        }
    }

    if ($outside.Count -gt 0) {
        # As for a SID: forceSuccess $false hands an unmapped name back unchanged instead of throwing.
        $references = [System.Security.Principal.IdentityReferenceCollection]::new()

        foreach ($value in $outside) {
            $references.Add([System.Security.Principal.NTAccount]::new($value))
        }

        try {
            $wantedType = [System.Security.Principal.SecurityIdentifier]
            $translated = & $script:NtAccountNameTranslate -References $references -Wanted $wantedType
        } catch [System.ComponentModel.Win32Exception] {
            $cause = $_.Exception.GetBaseException().Message
            $text = $script:NtAccountNameTrustDown -f ($outside -join ', '), $cause
            throw [GpoHammerException]::new($text, 'Precondition', $script:NtAccountNameAdr, $_.Exception)
        }

        for ($index = 0; $index -lt $outside.Count; $index++) {
            $result = $translated[$index]
            $found[$outside[$index]] = @($null, $null)

            if ($result -is [System.Security.Principal.SecurityIdentifier]) {
                $found[$outside[$index]] = @($result.Value, 'Windows')
            }
        }
    }

    foreach ($value in $distinct) {
        [pscustomobject]@{
            PSTypeName = 'GpoHammer.NtAccountName'
            Sid        = $found[$value][0]
            Name       = $value
            Source     = $found[$value][1]
        }
    }
}

function Get-NtAccountName {
    <#
        .SYNOPSIS
            Looks up the NT account name of each SID, in ADR-0009 rule 4's order.

        .DESCRIPTION
            Emits one GpoHammer.NtAccountName per distinct SID (ignoring case), in the order first
            asked. Name and Source are both $null for a dead SID. Every SID asked about gets an
            answer, because the value layer refuses a SID that is missing from its map.

            Reads the domain and its CN=Builtin container once per call, then one AD query per
            domain SID. Every directory read goes to -Server. A SID in the well-known table
            (src/data/well-known-sids.json) is named from it, with Source WellKnown. Windows
            translates the rest through the local machine, which asks its own domain controller;
            only SIDs outside the domain reach it.

        .PARAMETER Server
            The domain controller to read: the PDC emulator, as every run uses (ADR-0005 rule 1).

        .PARAMETER Sid
            The SIDs to name, in 'S-1-...' form without the template's '*'.

        .PARAMETER Name
            The names to find instead, each 'DOMAIN\account' as a scheduled task holds it. Emits one
            GpoHammer.NtAccountName per distinct name (ignoring case), with Sid and Source both
            $null for a name nothing holds (project decision 174).

        .EXAMPLE
            Get-NtAccountName -Server $pdc -Name @('CONTOSO\svc-backup', 'BUILTIN\Administrators')

            Finds the SID of each scheduled task account, as plan's domain read does.

        .EXAMPLE
            $names = @{}
            $sids = @(Get-Principal -SecurityTemplate $template | ForEach-Object -MemberName Sid)
            Get-NtAccountName -Server $pdc -Sid $sids | ForEach-Object { $names[$_.Sid] = $_.Name }

            Builds the map that Get-SecurityTemplateSetting -NtAccountName takes.

        .LINK
            docs/adr/0009-security-template-settings.md
    #>

    # No SupportsShouldProcess: a lookup changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Sid')]
    [OutputType('GpoHammer.NtAccountName')]
    param (
        # The PDC emulator.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The SIDs to name.
        [Parameter(Mandatory, ParameterSetName = 'Sid')]
        [AllowEmptyCollection()]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string[]]$Sid,

        # The names to find, each 'DOMAIN\account' as a scheduled task holds it.
        [Parameter(Mandatory, ParameterSetName = 'Name')]
        [AllowEmptyCollection()]
        [string[]]$Name
    )

    process {
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        $distinct = @(
            foreach ($value in $Sid) {
                if ($seen.Add($value)) {
                    $value
                }
            }
        )

        $found = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
        $outside = [System.Collections.Generic.List[string]]::new()

        if ($distinct.Count -gt 0) {
            try {
                $domain = Get-ADDomain -Server $Server -ErrorAction Stop
                $domainPrefix = $domain.DomainSID.Value + '-'

                $builtinQuery = @{
                    Server      = $Server
                    SearchBase  = "CN=Builtin,$($domain.DistinguishedName)"
                    Filter      = '*'
                    Properties  = @('objectSid', 'cn')
                    ErrorAction = 'Stop'
                }
                $builtin = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

                foreach ($object in @(Get-ADObject @builtinQuery)) {
                    if ($null -ne $object.objectSid) {
                        $builtin[$object.objectSid.Value] = 'BUILTIN\' + $object.cn
                    }
                }

                foreach ($value in $distinct) {
                    if ($value.StartsWith($domainPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $sidQuery = @{
                            Server      = $Server
                            Filter      = "objectSid -eq '$value'"
                            Properties  = @('sAMAccountName')
                            ErrorAction = 'Stop'
                        }
                        $objects = @(Get-ADObject @sidQuery)
                        $accountName = $null
                        $source = $null

                        if ($objects.Count -gt 0) {
                            $accountName = $domain.NetBIOSName + '\' + $objects[0].sAMAccountName
                            $source = 'Directory'
                        }

                        $found[$value] = @($accountName, $source)
                    } elseif ($builtin.ContainsKey($value)) {
                        $found[$value] = @($builtin[$value], 'Builtin')
                    } elseif ($script:NtAccountNameWellKnown.ContainsKey($value)) {
                        $found[$value] = @($script:NtAccountNameWellKnown[$value], 'WellKnown')
                    } else {
                        $outside.Add($value)
                    }
                }
            } catch {
                $text = "Cannot look up NT account names on '$Server' through Active Directory Web Services"
                $text += ' (TCP 9389)'
                throw [GpoHammerException]::new($text, 'Precondition', $script:NtAccountNameAdr, $_.Exception)
            }
        }

        if ($outside.Count -gt 0) {
            # .NET because no cmdlet translates a SID. The collection form with forceSuccess $false
            # hands an unmapped SID back unchanged instead of throwing; it throws only when the trust
            # to the SID's domain fails (project decision 440).
            $references = [System.Security.Principal.IdentityReferenceCollection]::new()

            foreach ($value in $outside) {
                $references.Add([System.Security.Principal.SecurityIdentifier]::new($value))
            }

            try {
                $wantedType = [System.Security.Principal.NTAccount]
                $translated = & $script:NtAccountNameTranslate -References $references -Wanted $wantedType
            } catch [System.ComponentModel.Win32Exception] {
                $cause = $_.Exception.GetBaseException().Message
                $text = $script:NtAccountNameTrustDown -f ($outside -join ', '), $cause
                throw [GpoHammerException]::new($text, 'Precondition', $script:NtAccountNameAdr, $_.Exception)
            }

            for ($index = 0; $index -lt $outside.Count; $index++) {
                $result = $translated[$index]

                if ($result -is [System.Security.Principal.NTAccount]) {
                    $found[$outside[$index]] = @($result.Value, 'Windows')
                } else {
                    $found[$outside[$index]] = @($null, $null)
                }
            }
        }

        foreach ($value in $distinct) {
            [pscustomobject]@{
                PSTypeName = 'GpoHammer.NtAccountName'
                Sid        = $value
                Name       = $found[$value][0]
                Source     = $found[$value][1]
            }
        }

        if ($PSCmdlet.ParameterSetName -ceq 'Name') {
            & $script:NtAccountNameSidOf -Server $Server -Name $Name
        }
    }
}
