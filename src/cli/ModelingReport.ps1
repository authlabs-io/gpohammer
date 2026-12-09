# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The modeling report command - PRD-0037; decision 469 items 1 and 2. It reads the policy repo, the
# computer and the user, and each scope the walk covers, then composes them with ConvertTo-ModelingReport;
# ConvertTo-ModelingReportMarkdown renders the result. It is not a run: it writes nothing and is not a
# mode of GPOHammer.ps1.

$script:ModelingReportCommandAdr = 'docs/adr/0006-output-and-errors.md'

# A report that holds only the refusal that stopped it (decision 86: a refused run carries nothing else).
$script:ModelingReportRefused = {
    [CmdletBinding()]
    param ([object]$Refusal)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ModelingReport'
        Computer   = $null
        User       = $null
        Site       = $null
        Loopback   = $null
        Gpo        = [object[]]@()
        Setting    = [object[]]@()
        Difference = [object[]]@()
        Note       = [string[]]@()
        Refusal    = $Refusal
    }
}

# One read of the repo and the domain, then the report: Computer and User are names or $null.
$script:ModelingReportRead = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Computer, [string]$User, [string]$Site, [string]$Domain,
        [string]$Override, [bool]$DomainGiven)

    if ([string]::IsNullOrEmpty($Computer) -and [string]::IsNullOrEmpty($User)) {
        $text = 'Name a computer, a user or both: pass -Computer, -User or both. The model is for one of them'
        throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingReportCommandAdr)
    }

    # The domain setting (decision 521): a settings file that names a domain, names this run's; the
    # run's own default (the signed-in user's) does not count as one the user gave.
    $dcFile = Join-Path -Path $Path -ChildPath $script:SettingsFileLeaf
    $givenDomain = if ($DomainGiven) { $Domain } else { '' }
    $domainName = & $script:SettingsFileDomain -Path $dcFile -Domain $givenDomain

    if ([string]::IsNullOrEmpty($domainName)) {
        $domainName = $Domain
    }

    if ([string]::IsNullOrEmpty($domainName)) {
        $text = 'No domain is named and the signed-in user has none; pass -Domain with the domain''s DNS name'
        throw [GpoHammerException]::new($text, 'Precondition', $script:ModelingReportCommandAdr)
    }

    $set = Get-DeclarationSet -Path $Path
    $dcName = & $script:SettingsFileController -Path $dcFile -Override $Override
    $pdc = Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName
    $server = $pdc.Name

    $subjectArgs = @{ Server = $server; Domain = $pdc.Domain }
    $computerSubject = $null
    $userSubject = $null

    if (-not [string]::IsNullOrEmpty($Computer)) {
        $computerSubject = Get-ModelingSubject -Name $Computer -Kind 'Computer' @subjectArgs
    }

    if (-not [string]::IsNullOrEmpty($User)) {
        $userSubject = Get-ModelingSubject -Name $User -Kind 'User' @subjectArgs
    }

    # The scopes the walk covers, each once: the site, then the domain and the OUs of each subject.
    $siteScope = $null
    $walked = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if (-not [string]::IsNullOrEmpty($Site)) {
        $siteScope = & $script:ModelingSubjectSiteScope -Server $server -Site $Site

        if ($seen.Add($siteScope)) {
            $walked.Add($siteScope)
        }
    }

    foreach ($subject in @($computerSubject, $userSubject)) {
        foreach ($scope in @(if ($null -ne $subject) { $subject.Path })) {
            if ($seen.Add($scope)) {
                $walked.Add($scope)
            }
        }
    }

    # Binding reads only the GPO containers and the WMI filters of the domain (decision 469 follow-up);
    # the full snapshot's GPT templates cost most of a minute and the report needs none of them.
    $needed = [pscustomobject]@{
        GroupPolicyContainer = @(Get-GroupPolicyContainer -Server $server)
        WmiFilter            = @(Get-WmiFilter -Server $server)
    }
    $bound = @(Get-Binding -DeclarationSet $set -DomainSnapshot $needed)

    $binding = @{}

    foreach ($one in $bound) {
        if ($one.Kind -ceq 'gpo' -and $null -ne $one.Id) {
            $binding[[string]$one.Definition] = [guid]$one.Id
        }
    }

    $linkOrder = @{}

    foreach ($declaration in $set.LinkOrder.Values) {
        $linkOrder[[string]$declaration.Content['scope']] = $declaration.Content
    }

    # Rows are read only for the definitions a repo link order links at a walked scope.
    $linked = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

    foreach ($declaration in $set.LinkOrder.Values) {
        if (-not $seen.Contains([string]$declaration.Content['scope'])) {
            continue
        }

        foreach ($link in @($declaration.Content['links'])) {
            if ($link -is [System.Collections.IDictionary] -and $link.Contains('gpo')) {
                $null = $linked.Add([string]$link['gpo'])
            }
        }
    }

    $definition = @{}
    $row = @{}

    foreach ($name in @($set.Gpo.Keys)) {
        $definition[[string]$name] = $set.Gpo[$name].Content

        if (-not $linked.Contains([string]$name)) {
            continue
        }

        $readArgs = @{
            Content    = $set.Gpo[$name].Content
            Definition = [string]$name
            PolicyPath = $Path
            Source     = $null
        }
        $row[[string]$name] = [object[]]@(& $script:SettingsReportRead @readArgs)
    }

    # The live link orders, one read of the walked scopes, keyed by the DN that was walked.
    $live = @{}
    $read = @(Get-Scope -Server $server -DistinguishedName $walked.ToArray())

    for ($index = 0; $index -lt $walked.Count; $index++) {
        $live[$walked[$index]] = $read[$index].LinkOrder
    }

    $reportArgs = @{
        LinkOrder = $linkOrder
        Gpo       = $definition
        Row       = $row
        Binding   = $binding
        Computer  = $computerSubject
        User      = $userSubject
        Site      = if ([string]::IsNullOrEmpty($Site)) { $null } else { $Site }
        SiteScope = $siteScope
        Live      = $live
    }
    ConvertTo-ModelingReport @reportArgs
}

function Get-ModelingReport {
    <#
        .SYNOPSIS
            Models what Group Policy would apply to a computer, a user or both, from the policy repo.

        .DESCRIPTION
            Reads the declaration set in the policy folder, the computer and the user from Active
            Directory, the live link order of each scope the walk covers, and each GPO definition's
            settings rows, and emits one GpoHammer.ModelingReport: per side the GPOs in
            precedence order and those dropped with the reason, the settings that win, how the repo's
            links differ from the domain's, and notes on what is not modelled. Pipe it to
            ConvertTo-ModelingReportMarkdown for a page to read.

            It models what would apply, from the repo's declarations: not what did apply, which is
            `gpresult /h` run on the machine. A WMI filter is not evaluated; a GPO with one is modelled
            as applying and marked. Nothing is written to the domain or the repo.

            -Computer and -User are each a sAMAccountName or a distinguished name in the domain; give
            either or both. With both, the computer's loopback setting shapes the user's side. -Site
            names the computer's site, which Active Directory does not hold; left out, site links are
            not modelled and the report says so.

            A refusal is on the result's Refusal (Category Precondition): neither a computer nor a
            user named, no domain named, an object not found or in another domain, a site that does not
            exist, or a directory that cannot be read. What Get-DeclarationSet refuses, and a GPO the
            repo and the domain do not agree on, are refused likewise. A refused result carries nothing
            else.

        .PARAMETER Path
            The policy folder, the one holding gpos/.

        .PARAMETER Computer
            The computer, by name or distinguished name.

        .PARAMETER User
            The user, by name or distinguished name.

        .PARAMETER Site
            The computer's Active Directory site, by name.

        .PARAMETER Domain
            The domain's DNS name; the signed-in user's domain when left out.

        .PARAMETER OverridePdcEmulator
            A domain controller to read from in place of the PDC emulator.

        .EXAMPLE
            Get-ModelingReport -Path './policy' -Computer 'PC01' -User 'jdoe' |
                ConvertTo-ModelingReportMarkdown

            Models what applies to jdoe signed in on PC01, as a page to paste into a ticket.

        .EXAMPLE
            Get-ModelingReport -Path './policy' -Computer 'PC01' -Site 'Default-First-Site-Name'

            Models the computer's side with the site's links first.
    #>

    # No SupportsShouldProcess: a read changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.ModelingReport')]
    param (
        # The policy folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The computer.
        [Parameter()]
        [string]$Computer,

        # The user.
        [Parameter()]
        [string]$User,

        # The computer's site.
        [Parameter()]
        [string]$Site,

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
        $readArgs = @{
            Path        = $full
            Computer    = $Computer
            User        = $User
            Site        = $Site
            Domain      = $Domain
            Override    = $OverridePdcEmulator
            DomainGiven = $PSBoundParameters.ContainsKey('Domain')
        }

        # The one catch that does not rethrow (ADR-0006 rule 3b): a refusal becomes the result. Every
        # other exception passes through untouched.
        try {
            & $script:ModelingReportRead @readArgs
        } catch [GpoHammerException] {
            & $script:ModelingReportRefused -Refusal (New-RefusalRecord -Exception $_.Exception)
        }
    }
}
