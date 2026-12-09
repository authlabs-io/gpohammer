# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The modeling subject read - PRD-0037, project decision 469 item 3. A modeling report is for one
# computer or user; this reads that object from AD: its SID, the OUs above it, and every group in its
# token. tokenGroups is a constructed attribute, so it is read by a base-scope search of the object's
# DN (a search by Identity is refused it; live-probes, "The modeling report's measurements").

$script:ModelingSubjectAdr = 'docs/adr/0006-output-and-errors.md'
$script:ModelingSubjectServerTrustAccount = 0x2000

# The DN's components, split at each comma that is not escaped.
$script:ModelingSubjectPart = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    [regex]::Split($DistinguishedName, '(?<!\\),')
}

# A site's distinguished name, for a modeling report's -Site: its place in the configuration partition's
# Sites container, found from the server's root DSE. The site is not read; a link order on it is.
$script:ModelingSubjectSiteScope = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Site)

    try {
        $rootDse = Get-ADRootDSE -Server $Server -ErrorAction Stop
    } catch {
        $text = "Cannot read the scopes from '$Server' through Active Directory Web Services (TCP 9389):" +
        " $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingSubjectAdr, $_.Exception)
    }

    'CN={0},CN=Sites,{1}' -f $Site, [string]$rootDse.configurationNamingContext
}

function Get-ModelingSubject {
    <#
        .SYNOPSIS
            Reads the computer or user a modeling report is for.

        .DESCRIPTION
            Emits one GpoHammer.ModelingSubject: Kind, Name (sAMAccountName, a computer's without
            the trailing '$'), DistinguishedName, Domain, Sid, GroupSid (every tokenGroups SID, then
            Everyone S-1-1-0 and Authenticated Users S-1-5-11, then Enterprise Domain Controllers
            S-1-5-9 for a domain controller), IsDomainController, and Path (the domain's DN, then each
            OU above the object from the top down; a CN container is not a scope).

            -Name is a sAMAccountName (a computer's '$' is added) or a distinguished name. Refused with
            a GpoHammerException, Category Precondition, when no object or more than one is found,
            when a distinguished name is in another domain, or when the directory cannot be read
            (Active Directory Web Services, TCP 9389), the cause as the inner exception.

        .PARAMETER Name
            A sAMAccountName or a distinguished name.

        .PARAMETER Kind
            Computer or User.

        .PARAMETER Server
            The domain controller to read.

        .PARAMETER Domain
            The domain's DNS name.

        .EXAMPLE
            $subject = Get-ModelingSubject -Name 'PC01' -Kind Computer -Server $pdc -Domain $dns

        .LINK
            docs/adr/0006-output-and-errors.md
    #>

    # No SupportsShouldProcess: a lookup changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ModelingSubject')]
    param (
        # A sAMAccountName or a distinguished name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('Computer', 'User')]
        [string]$Kind,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Domain
    )

    process {
        $kindWord = $Kind.ToLowerInvariant()
        $domainDn = (@($Domain.Split('.') | ForEach-Object -Process { "DC=$_" })) -join ','
        $byDn = $Name -match '^(CN|OU|DC)=.+,DC='

        if ($byDn) {
            $suffix = ',' + $domainDn
            $anyCase = [System.StringComparison]::OrdinalIgnoreCase

            if (-not $Name.EndsWith($suffix, $anyCase)) {
                $parts = @(& $script:ModelingSubjectPart $Name | Where-Object -FilterScript { $_ -match '^DC=' })
                $other = ($parts | ForEach-Object -Process { $_.Substring(3) }) -join '.'
                $text = "$Name is in $other, not ${Domain}: model it from that domain's repo."
                throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingSubjectAdr)
            }
        }

        $properties = @('objectSid', 'sAMAccountName', 'userAccountControl', 'objectClass')
        $objects = @()
        $tokens = @()

        try {
            if ($byDn) {
                $oneQuery = @{
                    Server      = $Server
                    Identity    = $Name
                    Properties  = $properties
                    ErrorAction = 'Stop'
                }
                $objects = @(Get-ADObject @oneQuery)
            } else {
                $account = $Name

                if ($Kind -eq 'Computer' -and -not $account.EndsWith('$')) {
                    $account += '$'
                }

                $escaped = $account.Replace("'", "''")
                $classFilter = if ($Kind -eq 'Computer') {
                    "objectClass -eq 'computer'"
                } else {
                    "objectClass -eq 'user' -and objectCategory -eq 'person'"
                }
                $nameQuery = @{
                    Server      = $Server
                    Filter      = "sAMAccountName -eq '$escaped' -and $classFilter"
                    Properties  = $properties
                    ErrorAction = 'Stop'
                }
                $objects = @(Get-ADObject @nameQuery)
            }

            if ($objects.Count -eq 1) {
                $tokenQuery = @{
                    Server      = $Server
                    SearchBase  = [string]$objects[0].DistinguishedName
                    SearchScope = 'Base'
                    Filter      = '*'
                    Properties  = @('tokenGroups')
                    ErrorAction = 'Stop'
                }
                $tokens = @(Get-ADObject @tokenQuery)
            }
        } catch {
            $text = "Cannot read '$Name' from '$Server' through Active Directory Web Services (TCP 9389)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingSubjectAdr, $_.Exception)
        }

        if ($objects.Count -eq 0) {
            $text = "No $kindWord named $Name in $Domain."
            throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingSubjectAdr)
        }

        if ($objects.Count -gt 1) {
            $text = "More than one $kindWord named $Name in $Domain."
            throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingSubjectAdr)
        }

        $object = $objects[0]
        $dn = [string]$object.DistinguishedName
        $groupSid = [System.Collections.Generic.List[string]]::new()

        if ($tokens.Count -gt 0) {
            $values = @($tokens[0].tokenGroups)

            # One SID as a bare byte array unrolls to its bytes.
            if ($values.Count -gt 0 -and $values[0] -is [byte]) {
                $values = @(, [byte[]]$values)
            }

            foreach ($token in $values) {
                if ($token -is [byte[]]) {
                    $groupSid.Add([System.Security.Principal.SecurityIdentifier]::new($token, 0).Value)
                } else {
                    $groupSid.Add([string]$token)
                }
            }
        }

        $isController = $Kind -eq 'Computer' -and
        (([int]$object.userAccountControl -band $script:ModelingSubjectServerTrustAccount) -ne 0)
        $groupSid.Add('S-1-1-0')
        $groupSid.Add('S-1-5-11')

        if ($isController) {
            $groupSid.Add('S-1-5-9')
        }

        $account = [string]$object.sAMAccountName

        if ($Kind -eq 'Computer' -and $account.EndsWith('$')) {
            $account = $account.Substring(0, $account.Length - 1)
        }

        # The object's own part is the first; the rest, bottom up, are the containers above it.
        $above = @(& $script:ModelingSubjectPart $dn | Select-Object -Skip 1)
        $ous = @($above | Where-Object -FilterScript { $_ -match '^OU=' })
        [array]::Reverse($ous)
        $path = [System.Collections.Generic.List[string]]::new()
        $path.Add($domainDn)

        for ($at = 0; $at -lt $ous.Count; $at++) {
            $head = @($ous[0..$at])
            [array]::Reverse($head)
            $path.Add((@($head) + $domainDn) -join ',')
        }

        [pscustomobject]@{
            PSTypeName         = 'GpoHammer.ModelingSubject'
            Kind               = $Kind
            Name               = $account
            DistinguishedName  = $dn
            Domain             = $Domain
            Sid                = [string]$object.objectSid.Value
            GroupSid           = [string[]]$groupSid
            IsDomainController = $isController
            Path               = [string[]]$path
        }
    }
}
