# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Making policy/gpohammer.yaml, or changing its mode - project decision 408 item 6. The settings file
# is required (item 2), so this is how a folder gets one besides the domain import. The default mode
# is by place: folder for a plain folder, git-pr when a git repo holds policy/; git-push is only ever
# asked for.

# The default mode for a policy/ folder, and why: emits the mode, then the reason.
$script:SettingsFileSetDefault = {
    [CmdletBinding()]
    param ([string]$Path)

    if (& $script:CleanTreeGateInRepository -Path $Path) {
        'git-pr'
        'the default, as a git repo holds policy/'
    } else {
        'folder'
        'the default, as no git repo holds policy/'
    }
}


function Set-SettingsFile {
    <#
        .SYNOPSIS
            Makes policy/gpohammer.yaml, or changes the working mode it declares.

        .DESCRIPTION
            Writes policy/gpohammer.yaml (kind: settings, domain, workingMode) with the mode -WorkingMode
            names. Without one, a file that has a mode keeps it; otherwise the mode is the default
            for where policy/ is: git-pr when a .git folder or file is in policy/ or a folder above
            it, folder when none is. git-push is only ever
            asked for. The file is read back after it is written.

            The file also declares domain, the DNS name of the one domain the folder manages: the one
            -Domain names, else the one the file has. A file with neither is refused before anything is
            written, so this is also how a folder made before the domain setting is fixed: the file is
            read without its required domain, its other settings kept.

            The file also declares reapplyInterval: the one -ReapplyInterval names,
            else the one the file has, else PT24H.

            The file may also declare centralStore: the one -CentralStore names, else
            the one the file has, else none (no line is written). The same holds for -ApplyGroup,
            written as applyGroup: sid and name. The same holds for -Role (manage or mirror;
            a mirror keeps a copy of the domain and never applies, and cannot work in git-pr mode)
            and -MirrorInterval; a line is written only for a role other than manage and an
            interval other than PT1H.

            Emits one GpoHammer.SettingsFileWrite: Path, the file in full; WorkingMode, the mode it
            now declares; ReapplyInterval, the interval it now declares; CentralStore, the folder it
            now declares, '' for none; Action, Written (the file
            is new), Edited (its mode or interval changed, or a file the reader refused was
            rewritten) or Unchanged (nothing written); Reason, why that mode: 'asked for', 'already
            set', or the default and where policy/ is.

            Refused with a GpoHammerException, Category Precondition: a policy/ folder that does
            not exist, or no domain named by -Domain or the file. Category Schema: a -Domain that is not a
            DNS name, and a -ReapplyInterval that is not an ISO 8601 duration in
            whole days and hours, at least an hour, before anything is written. A file the reader
            refuses is written again whole, keeping a mode and an interval the schema takes; when
            it holds no such mode and -WorkingMode is not given, its refusal passes through.

            Under -WhatIf nothing is written and nothing is emitted.

        .PARAMETER Path
            The policy/ folder. A relative path is taken from the current location.

        .PARAMETER Domain
            The DNS name of the domain this folder manages (child.contoso.com). Left out, the file's own;
            a file with none is refused.

        .PARAMETER WorkingMode
            folder, git-push or git-pr. Left out, the file's mode, or the default by place.

        .PARAMETER ReapplyInterval
            An ISO 8601 duration in whole days and hours, at least an hour (PT24H, P7D). Left out,
            the file's interval, or PT24H.

        .PARAMETER CentralStore
            A folder holding ADMX files, for validate and Export-AdmxCatalog to read when the domain
            has no central store. A relative path is taken from the folder that holds policy/. Left
            out, the file's own, or none.

        .PARAMETER Role
            manage or mirror. Left out, the file's own, or manage.

        .PARAMETER MirrorInterval
            An ISO 8601 duration in whole days and hours, at least an hour, between a mirror's
            copies. Left out, the file's own, or PT1H.

        .PARAMETER OverridePdcEmulator
            A domain controller's name, fully qualified or short, for every command on this folder to
            use in place of the PDC emulator. Left out, the file's own, or none (no line is written).

        .PARAMETER ApplyGroup
            The apply group, an object with its Sid and its Name ('CONTOSO\GPOHammer-Apply'),
            written as applyGroup. Left out, the file's own, or none. No run
            parameter overrides it.

        .EXAMPLE
            $made = Set-SettingsFile -Path 'C:\gpo\policy' -Domain 'contoso.com'

            Makes the settings file for the domain contoso.com; $made.WorkingMode is folder when no git
            repo holds the folder.

        .EXAMPLE
            $null = Set-SettingsFile -Path './policy' -WorkingMode 'git-push' -Domain 'contoso.com'

            Changes the folder's mode to git-push.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.SettingsFileWrite')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The domain to declare.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,

        # The mode to declare.
        [Parameter()]
        [ValidateSet('folder', 'git-push', 'git-pr')]
        [string]$WorkingMode,

        # The re-apply interval to declare.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$ReapplyInterval,

        # The folder of ADMX files to declare.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$CentralStore,

        # The apply group to declare.
        [Parameter()]
        [PSTypeName('GpoHammer.Principal')]
        [object]$ApplyGroup,

        # The role to declare.
        [Parameter()]
        [ValidateSet('manage', 'mirror')]
        [string]$Role,

        # The mirror interval to declare.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$MirrorInterval,

        # The domain controller to declare.
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$OverridePdcEmulator
    )

    process {
        $full = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)

        if (-not (Test-Path -LiteralPath $full -PathType Container)) {
            $text = "'$full' is not a folder; the settings file goes in policy/"
            throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsFileAdr)
        }

        $intervalAsked = $PSBoundParameters.ContainsKey('ReapplyInterval')

        if ($intervalAsked -and -not (& $script:SettingsFileIsInterval -Value $ReapplyInterval)) {
            $text = "-ReapplyInterval '$ReapplyInterval' is not " +
            "$($script:SettingsFileIntervalRule.description); nothing was written"
            throw [GpoHammerException]::new($text, 'Schema', $script:SettingsFileAdr)
        }

        $domainAsked = $PSBoundParameters.ContainsKey('Domain')

        if ($domainAsked -and $Domain -cnotmatch $script:SettingsFileDomainRule.pattern) {
            $text = "-Domain '$Domain' is not $($script:SettingsFileDomainRule.description); " +
            'nothing was written'
            throw [GpoHammerException]::new($text, 'Schema', $script:SettingsFileAdr)
        }

        $mirrorAsked = $PSBoundParameters.ContainsKey('MirrorInterval')

        if ($mirrorAsked -and -not (& $script:SettingsFileIsInterval -Value $MirrorInterval)) {
            $text = "-MirrorInterval '$MirrorInterval' is not " +
            "$($script:SettingsFileIntervalRule.description); nothing was written"
            throw [GpoHammerException]::new($text, 'Schema', $script:SettingsFileAdr)
        }

        $file = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
        $exists = Test-Path -LiteralPath $file -PathType Leaf
        $held = $null
        $heldInterval = $null
        $heldStore = ''
        $heldGroup = $null
        $heldRole = $script:SettingsFileRoleDefault
        $heldMirror = $script:SettingsFileMirrorIntervalDefault
        $heldDc = ''
        $heldDomain = ''
        $isClean = $true
        $asked = $PSBoundParameters.ContainsKey('WorkingMode')

        if ($exists) {
            # A mode and an interval the schema takes are kept from a file the reader refuses, so a
            # file made before decision 410 gains its interval and keeps its mode.
            $heldRead = & $script:SettingsFileReadAll -Path $file -Collect $true
            $isClean = $heldRead.Errors.Count -eq 0

            if ($null -ne $heldRead.Parsed) {
                $heldMode = $heldRead.Parsed.Content['workingMode']
                $givenInterval = $heldRead.Parsed.Content['reapplyInterval']

                if ($heldMode -is [string] -and $script:SettingsFileWorkingMode -ccontains $heldMode) {
                    $held = $heldMode
                }

                if (& $script:SettingsFileIsInterval -Value $givenInterval) {
                    $heldInterval = $givenInterval
                }

                $givenStore = $heldRead.Parsed.Content['centralStore']

                if ($givenStore -is [string] -and $givenStore.Length -gt 0) {
                    $heldStore = $givenStore
                }

                $givenRole = $heldRead.Parsed.Content['role']

                if ($givenRole -is [string] -and $givenRole -cin 'manage', 'mirror') {
                    $heldRole = $givenRole
                }

                $givenMirror = $heldRead.Parsed.Content['mirrorInterval']

                if (& $script:SettingsFileIsInterval -Value $givenMirror) {
                    $heldMirror = $givenMirror
                }

                $givenDomain = $heldRead.Parsed.Content['domain']

                if ($givenDomain -is [string] -and $givenDomain -cmatch $script:SettingsFileDomainRule.pattern) {
                    $heldDomain = $givenDomain
                }

                $givenDc = $heldRead.Parsed.Content['overridePdcEmulator']

                if ($givenDc -is [string] -and $givenDc.Length -gt 0) {
                    $heldDc = $givenDc
                }

                $givenGroup = $heldRead.Parsed.Content['applyGroup']

                if ($isClean -and $null -ne $givenGroup) {
                    $groupSid = [string]$givenGroup['sid']
                    $heldGroup = New-Principal -Sid $groupSid -Name ([string]$givenGroup['name'])
                }
            }

            if ($null -eq $held -and -not $asked) {
                # No mode to keep and none asked for: the reader's refusal passes through.
                $null = Get-SettingsFile -Path $file
            }
        }

        $mode = $WorkingMode
        $reason = 'asked for'

        if (-not $asked -and $null -ne $held) {
            $mode = $held
            $reason = 'already set'
        } elseif (-not $asked) {
            $mode, $reason = & $script:SettingsFileSetDefault -Path $full
        }

        $interval = $ReapplyInterval

        if (-not $intervalAsked -and $null -ne $heldInterval) {
            $interval = $heldInterval
        } elseif (-not $intervalAsked) {
            $interval = $script:SettingsFileIntervalDefault
        }

        $store = $heldStore

        if ($PSBoundParameters.ContainsKey('CentralStore')) {
            $store = $CentralStore
        }

        $group = $heldGroup

        if ($PSBoundParameters.ContainsKey('ApplyGroup')) {
            $group = $ApplyGroup
        }

        $roleNow = $heldRole

        if ($PSBoundParameters.ContainsKey('Role')) {
            $roleNow = $Role
        }

        $mirrorNow = $heldMirror

        if ($mirrorAsked) {
            $mirrorNow = $MirrorInterval
        }

        $domainNow = $heldDomain

        if ($domainAsked) {
            $domainNow = $Domain
        }

        if ($domainNow.Length -eq 0) {
            $text = "'$file' names no domain and -Domain was not given; pass -Domain with the DNS name of the " +
            'domain this folder manages; nothing was written'
            throw [GpoHammerException]::new($text, 'Precondition', $script:SettingsFileAdr)
        }

        $dcNow = $heldDc

        if ($PSBoundParameters.ContainsKey('OverridePdcEmulator')) {
            $dcNow = $OverridePdcEmulator
        }

        if ($roleNow -ceq 'mirror' -and $mode -ceq 'git-pr') {
            $text = 'a mirror cannot work in git-pr mode (it never applies, so it has no pull request); ' +
            'nothing was written'
            throw [GpoHammerException]::new($text, 'Schema', $script:SettingsFileAdr)
        }

        $groupKey = & $script:SettingsFilePrincipalKey -Principal $group
        $heldGroupKey = & $script:SettingsFilePrincipalKey -Principal $heldGroup
        $action = 'Unchanged'

        if (-not $exists) {
            $action = 'Written'
        } elseif (-not $isClean -or $held -cne $mode -or $heldInterval -cne $interval -or
            $heldStore -cne $store -or $heldGroupKey -cne $groupKey -or $heldRole -cne $roleNow -or
            $heldMirror -cne $mirrorNow -or $heldDc -cne $dcNow -or $heldDomain -cne $domainNow) {
            $action = 'Edited'
        }

        $isWritten = $action -cne 'Unchanged'
        $what = "Set workingMode: $mode, reapplyInterval: $interval"

        if (-not $isWritten -or $PSCmdlet.ShouldProcess($file, $what)) {
            if ($isWritten) {
                $writeArgs = @{
                    Cmdlet              = $PSCmdlet
                    Path                = $file
                    WorkingMode         = $mode
                    Interval            = $interval
                    CentralStore        = $store
                    ApplyGroup          = $group
                    Role                = $roleNow
                    MirrorInterval      = $mirrorNow
                    OverridePdcEmulator = $dcNow
                    Domain              = $domainNow
                }
                $null = & $script:SettingsFileWrite @writeArgs
            }

            [pscustomobject]@{
                PSTypeName      = 'GpoHammer.SettingsFileWrite'
                Path            = $file
                WorkingMode     = $mode
                ReapplyInterval = $interval
                CentralStore    = $store
                Action          = $action
                Reason          = $reason
            }
        }
    }
}
