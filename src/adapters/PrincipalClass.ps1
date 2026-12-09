# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The principal class lookup - project decision 119 items 2 and 26. A GPO blueprint names each
# principal placeholder by its account's class (group01, user01, computer01), and a definition holds
# only { sid, name }, so export asks the directory. The AD cmdlets return only the most specific
# objectClass, and the chain would need ADSI (COM, ADR-0002), so that class is mapped by a table with
# the chain's result: a managed service account is a subclass of computer, an inetOrgPerson of user.
# Measured in a test domain 2026-10-23 (docs/reference/live-probes.md, Blueprint survey).
#
# A principal of another domain, in the forest or across a trust, is asked of that domain's own
# directory (project decision 436): Windows names it (LSA, which reaches across trusts), the DC
# locator finds a domain controller of the domain its name gives, and that one holds its class. The
# Global Catalog was not used: it holds no trusted forest's accounts (measured in the cross-domain lab).

$script:PrincipalClassAdr = 'docs/adr/0002-runtime-and-stack.md'

$script:PrincipalClassOf = @{
    'group'                               = 'group'
    'user'                                = 'user'
    'inetOrgPerson'                       = 'user'
    'computer'                            = 'computer'
    'msDS-ManagedServiceAccount'          = 'computer'
    'msDS-GroupManagedServiceAccount'     = 'computer'
    'msDS-DelegatedManagedServiceAccount' = 'computer'
}

# What Windows translates a value to: an NT account name's SID (-ToSid), or a SID's NT account name,
# each as text; $null when it cannot. forceSuccess $false hands an unmapped value back unchanged, for
# an unknown domain too, instead of throwing (measured in the cross-domain lab); it throws when the
# trust to the value's domain fails, refused here (project decision 440). A spec replaces it.
$script:PrincipalClassTranslate = {
    [CmdletBinding()]
    param ([string]$Value, [bool]$ToSid)

    $references = [System.Security.Principal.IdentityReferenceCollection]::new()

    if ($ToSid) {
        $references.Add([System.Security.Principal.NTAccount]::new($Value))
        $wanted = [System.Security.Principal.SecurityIdentifier]
    } else {
        $references.Add([System.Security.Principal.SecurityIdentifier]::new($Value))
        $wanted = [System.Security.Principal.NTAccount]
    }

    try {
        $translated = $references.Translate($wanted, $false)[0]
    } catch [System.ComponentModel.Win32Exception] {
        $text = $script:NtAccountNameTrustDown -f $Value, $_.Exception.GetBaseException().Message
        throw [GpoHammerException]::new($text, 'Precondition', $script:PrincipalClassAdr, $_.Exception)
    }

    if ($translated -is $wanted) {
        $translated.Value
    }
}


function Get-PrincipalClass {
    <#
        .SYNOPSIS
            Looks up whether each principal is a group, a user or a computer.

        .DESCRIPTION
            Emits one GpoHammer.PrincipalClass (Key, Class, Sid, Name) per distinct SID, then per
            distinct name, each ignoring case, in the order first asked. Class is group, user or
            computer, or $null for an account no directory holds, or of any other class. Sid and
            Name are the account's SID and NT account name (NetBIOS name, '\', sAMAccountName), as
            import writes a principal (project decision 119 item 27.4); both $null when none is
            found.

            A SID of the domain, or outside any domain, is found by objectSid; a name by
            sAMAccountName, after the domain's own NetBIOS name and its backslash are taken off.
            Reads the domain once per call, then one AD query per key looked up, each from -Server.

            A SID of another domain, or a name with another domain's prefix, is asked of that
            domain (decision 436): Windows translates it to its NT account name (and a name to its
            SID first), a domain controller with Active Directory Web Services is found for the
            name's domain by the DC locator, once per domain, and that one is asked by objectSid.
            The Name is Windows' spelling. One Windows cannot translate (no such account, a domain
            neither in the forest nor trusted, or a trust that is down) has no class.

            Refused with a GpoHammerException, Category Precondition, when a directory cannot be
            read (Active Directory Web Services, TCP 9389), or no domain controller of a domain
            Windows named can be found, with the cause as the inner exception.

        .PARAMETER Server
            The domain controller to read: the PDC emulator, as every run uses (ADR-0005 rule 1).

        .PARAMETER Sid
            The SIDs, in 'S-1-...' form.

        .PARAMETER Name
            The principals held as a bare name, as the definition holds them.

        .EXAMPLE
            $found = Get-PrincipalClass -Server $pdc -Sid 'S-1-5-21-1-2-3-1112' -Name 'svc_backup'

            Returns each one's class, for ConvertTo-GpoBlueprint -PrincipalClass, and its SID and
            name, for Import-GpoBlueprint.

        .LINK
            docs/decisions/0119-gpo-blueprints.md
    #>

    # No SupportsShouldProcess: a lookup changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.PrincipalClass')]
    param (
        # The PDC emulator.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The SIDs to look up.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string[]]$Sid,

        # The bare names to look up.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]]$Name
    )

    process {
        $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
        $seen = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
        $keys = [System.Collections.Generic.List[object]]::new()

        foreach ($value in $Sid) {
            if ($seen.Add($value)) {
                $keys.Add([pscustomobject]@{ Key = $value; Bare = $false })
            }
        }

        foreach ($value in $Name) {
            if ($seen.Add($value)) {
                $keys.Add([pscustomobject]@{ Key = $value; Bare = $true })
            }
        }

        if ($keys.Count -gt 0) {
            $failText = "Cannot look up principal classes on '$Server' through Active Directory Web Services"

            try {
                $domain = Get-ADDomain -Server $Server -ErrorAction Stop
                $own = $domain.NetBIOSName + '\'
                $ownSid = [string]$domain.DomainSID + '-'
                $controllerOf = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)

                foreach ($one in $keys) {
                    $filter = $null
                    $sidAsked = $null
                    $target = $Server
                    $foreignName = $null

                    if ($one.Bare) {
                        $account = $one.Key

                        if ($account.StartsWith($own, [System.StringComparison]::OrdinalIgnoreCase)) {
                            $account = $account.Substring($own.Length)
                        }

                        $slash = $account.IndexOf('\')

                        if ($slash -lt 0) {
                            $filter = "sAMAccountName -eq '$($account.Replace("'", "''"))'"
                        } elseif ($slash -eq $account.LastIndexOf('\')) {
                            $sidAsked = & $script:PrincipalClassTranslate -Value $account -ToSid $true
                        }
                    } else {
                        $sidAsked = $one.Key
                    }

                    if ($null -ne $sidAsked) {
                        $filter = "objectSid -eq '$sidAsked'"
                        $anyCase = [System.StringComparison]::OrdinalIgnoreCase
                        $inDomain = $sidAsked.StartsWith('S-1-5-21-', $anyCase)

                        if ($inDomain -and -not $sidAsked.StartsWith($ownSid, $anyCase)) {
                            $filter = $null
                            $foreignName = & $script:PrincipalClassTranslate -Value $sidAsked -ToSid $false

                            if ($null -ne $foreignName) {
                                $prefix = $foreignName.Substring(0, [Math]::Max(0, $foreignName.IndexOf('\')))

                                if (-not $controllerOf.ContainsKey($prefix)) {
                                    $failText = "Cannot find a domain controller of '$prefix' with" +
                                    ' Active Directory Web Services'
                                    $locateArgs = @{ DomainName = $prefix; Discover = $true; Service = 'ADWS' }
                                    $controller = Get-ADDomainController @locateArgs -ErrorAction Stop
                                    $controllerOf[$prefix] = [string]@($controller.HostName)[0]
                                }

                                $target = $controllerOf[$prefix]
                                $filter = "objectSid -eq '$sidAsked'"
                            }
                        }
                    }

                    $class = $null
                    $sidFound = $null
                    $nameFound = $null

                    if ($null -ne $filter) {
                        $failText = "Cannot look up principal classes on '$target' through Active Directory Web" +
                        ' Services'
                        $queryArgs = @{
                            Server      = $target
                            Filter      = $filter
                            Properties  = @('objectSid', 'sAMAccountName')
                            ErrorAction = 'Stop'
                        }
                        $objects = @(Get-ADObject @queryArgs)

                        if ($objects.Count -gt 0) {
                            $class = $script:PrincipalClassOf[[string]$objects[0].ObjectClass]
                            $sidFound = [string]$objects[0].objectSid.Value
                            $nameFound = $own + $objects[0].sAMAccountName

                            if ($null -ne $foreignName) {
                                $nameFound = $foreignName
                            }
                        }
                    }

                    [pscustomobject]@{
                        PSTypeName = 'GpoHammer.PrincipalClass'
                        Key        = $one.Key
                        Class      = $class
                        Sid        = $sidFound
                        Name       = $nameFound
                    }
                }
            } catch {
                $text = $failText + ' (TCP 9389)'
                throw [GpoHammerException]::new($text, 'Precondition', $script:PrincipalClassAdr, $_.Exception)
            }
        }
    }
}
