# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

using namespace System.Collections.Generic

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Redirected folders - PRD-0016, decisions 234-237 and 241.
#
# The value layer over the fdeploy ini codec: each folder fdeploy1.ini holds as a redirected folder,
# in the words of its Properties dialog in GPMC (decision 234), and each group's choice of where it
# goes as a redirection target. Pure: names come from the SID-to-name map the adapter built (ADR-0009
# rule 8). The file does not store which target GPMC meant; it is read from the path's shape, as GPMC
# reads it. Every folder's KNOWNFOLDERID and leaf comes from src/data/redirected-folders.json.
#
# Flags, decoded against MS-GPFR 2.2.2.2.1 and the captures: 0x1 Move the contents, 0x2 Follow the
# Documents folder (alone), 0x4 Not configured (alone, a GPMC leftover, decision 235), 0x8 advanced
# mode, 0x210 Grant the user exclusive rights (two bits GPMC sets together), 0x20 redirect back to
# the local userprofile on policy removal, 0x1000 a FullPath, 0x2000 the local userprofile. 0x800,
# 0x4000 and 0x8000 are refused by name, any other bit as unknown (decision 236).

$script:RedirectedFolderAdr = 'docs/adr/0003-declaration-model.md'
$script:RedirectedFolderPrincipalAdr = 'docs/adr/0009-security-template-settings.md'
$script:RedirectedFolderPart = 'user.folderRedirection'
$script:RedirectedFolderData = Get-Content -Raw -LiteralPath (
    Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'data\redirected-folders.json'
) | ConvertFrom-Json
$script:RedirectedFolderKey = [string[]]@($script:RedirectedFolderData.folders | ForEach-Object -MemberName key)
$script:RedirectedFolderDocumentsId = @($script:RedirectedFolderData.folders | Where-Object -FilterScript {
        $_.key -ceq $script:RedirectedFolderData.documents
    })[0].id
$script:RedirectedFolderEveryone = 'S-1-1-0'
$script:RedirectedFolderHome = '%HOMESHARE%%HOMEPATH%'
$script:RedirectedFolderPerUser = '\%USERNAME%\'
$script:RedirectedFolderSetting = @('basic', 'advanced', 'followTheDocumentsFolder')
$script:RedirectedFolderLocation = @(
    'createAFolderForEachUserUnderTheRootPath', 'redirectToTheFollowingLocation',
    'redirectToTheUsersHomeDirectory', 'redirectToTheLocalUserprofileLocation'
)
$script:RedirectedFolderRemoval = @(
    'leaveTheFolderInTheNewLocation', 'redirectTheFolderBackToTheLocalUserprofileLocation'
)
$script:RedirectedFolderBit = @{
    Move          = 0x1
    Follow        = 0x2
    NotConfigured = 0x4
    Advanced      = 0x8
    Exclusive     = 0x210
    Removal       = 0x20
    FullPath      = 0x1000
    Local         = 0x2000
}
# The bits no probe produced, refused by name (decision 236).
$script:RedirectedFolderRefusedBit = @(
    [pscustomobject]@{ Bit = 0x800; Name = 'Do Not Inherit Flags (0x800), which no probe produced' }
    [pscustomobject]@{ Bit = 0x4000; Name = 'Exclude Folders (0x4000), which no probe produced' }
)
# Also apply redirection policy to Windows 2000: a leftover the folder is read without (decision 526).
$script:RedirectedFolderDownlevelBit = 0x8000
$script:RedirectedFolderKnownBits = 0x323f
$script:RedirectedFolderDownlevelLeftover = 'GPMC ticked Also apply redirection policy to Windows 2000 (0x8000);' +
' apply writes the folder without it'
$script:RedirectedFolderLeftover = 'GPMC leaves a folder set back to Not configured as Flags=4 in fdeploy1.ini,' +
' or =4 in a Windows 2000 fdeploy.ini; apply removes it'
$script:RedirectedFolderStubLeftover = 'fdeploy.ini with no redirected folder; apply deletes it'

# Why a held folder's dead groups are a cleanup (decision 241), or nothing when it has none: an
# advanced folder's target with no name is a group whose SID resolves to no account.
$script:RedirectedFolderDeadReason = {
    [CmdletBinding()]
    param ([object]$RedirectedFolder)

    $deadSids = @(foreach ($target in $RedirectedFolder.RedirectionTarget) {
            if ($RedirectedFolder.Setting -ceq 'advanced' -and $null -eq $target.Name) {
                $target.Sid
            }
        })

    if ($deadSids.Count -gt 0) {
        "group $($deadSids -join ', ') resolves to no account; apply removes it"
    }
}

# A folder's data row, by its key or its KNOWNFOLDERID; null when it is neither.
$script:RedirectedFolderRow = {
    [CmdletBinding()]
    param ([string]$Key, [string]$Id)

    $rows = @($script:RedirectedFolderData.folders | Where-Object -FilterScript {
            ($Key.Length -gt 0 -and $_.key -ceq $Key) -or ($Id.Length -gt 0 -and $_.id -ceq $Id)
        })

    if ($rows.Count -gt 0) {
        $rows[0]
    }
}

# One redirection target. Sid is upper-case; Name is null for Everyone in a basic folder.
$script:RedirectedFolderTarget = {
    [CmdletBinding()]
    param ([string]$Sid, [object]$Name, [string]$Location, [object]$RootPath)

    [pscustomobject]@{
        PSTypeName           = 'GpoHammer.RedirectionTarget'
        Sid                  = $Sid
        Name                 = $Name
        TargetFolderLocation = $Location
        RootPath             = $RootPath
    }
}

# One redirected folder.
$script:RedirectedFolderObject = {
    [CmdletBinding()]
    param (
        [object]$Row, [string]$Setting, [object[]]$Target, [object]$Grant, [object]$Move, [object]$Removal,
        [bool]$Downlevel = $false
    )

    [pscustomobject]@{
        PSTypeName                      = 'GpoHammer.RedirectedFolder'
        Folder                          = $Row.key
        Name                            = $Row.name
        Id                              = $Row.id
        Setting                         = $Setting
        RedirectionTarget               = @($Target)
        GrantTheUserExclusiveRights     = $Grant
        MoveTheContentsToTheNewLocation = $Move
        PolicyRemoval                   = $Removal
        Downlevel                       = $Downlevel
    }
}

# A redirected folder as fdeploy1.ini writes it: one GpoHammer.FdeployIniFolder, its sections in
# its targets' order.
$script:RedirectedFolderSection = {
    [CmdletBinding()]
    param ([object]$RedirectedFolder)

    $bit = $script:RedirectedFolderBit
    $row = & $script:RedirectedFolderRow -Key $RedirectedFolder.Folder
    $sections = [List[object]]::new()
    $section = {
        param ([string]$Sid, [int]$Flags, [object]$FullPath, [object]$RelativePath, [object]$ParentFolder)

        [pscustomobject]@{
            PSTypeName   = 'GpoHammer.FdeployIniSection'
            Sid          = $Sid.ToLowerInvariant()
            Flags        = $Flags
            FullPath     = $FullPath
            RelativePath = $RelativePath
            ParentFolder = $ParentFolder
        }
    }

    switch ($RedirectedFolder.Setting) {
        'notConfigured' {
            $sections.Add((& $section -Sid $script:RedirectedFolderEveryone -Flags $bit.NotConfigured))
        }
        'followTheDocumentsFolder' {
            $followArgs = @{
                Sid          = $script:RedirectedFolderEveryone
                Flags        = $bit.Follow
                RelativePath = $row.followLeaf
                ParentFolder = $script:RedirectedFolderDocumentsId
            }
            $sections.Add((& $section @followArgs))
        }
        default {
            $flags = 0

            if ($RedirectedFolder.GrantTheUserExclusiveRights) {
                $flags = $flags -bor $bit.Exclusive
            }

            if ($RedirectedFolder.MoveTheContentsToTheNewLocation) {
                $flags = $flags -bor $bit.Move
            }

            if ($RedirectedFolder.PolicyRemoval -ceq 'redirectTheFolderBackToTheLocalUserprofileLocation') {
                $flags = $flags -bor $bit.Removal
            }

            if ($RedirectedFolder.Setting -ceq 'advanced') {
                $flags = $flags -bor $bit.Advanced
            }

            foreach ($target in $RedirectedFolder.RedirectionTarget) {
                $fullPath = switch ($target.TargetFolderLocation) {
                    'createAFolderForEachUserUnderTheRootPath' {
                        $target.RootPath + $script:RedirectedFolderPerUser + $row.leaf
                    }
                    'redirectToTheFollowingLocation' { $target.RootPath }
                    'redirectToTheUsersHomeDirectory' { $script:RedirectedFolderHome }
                    default { $null }
                }
                $where = if ($null -eq $fullPath) { $bit.Local } else { $bit.FullPath }
                $sections.Add((& $section -Sid $target.Sid -Flags ($flags -bor $where) -FullPath $fullPath))
            }
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.FdeployIniFolder'
        Id         = $row.id
        Section    = $sections.ToArray()
    }
}

# What plan compares a folder by: the sections it writes, in order. A path typed under "Redirect to
# the following location" that has the per-user shape writes what "Create a folder for each user"
# writes, and is the same folder.
$script:RedirectedFolderWritten = {
    [CmdletBinding()]
    param ([object]$RedirectedFolder)

    $written = & $script:RedirectedFolderSection -RedirectedFolder $RedirectedFolder
    (@(foreach ($one in $written.Section) {
            "$($one.Sid)|$($one.Flags)|$($one.FullPath)|$($one.RelativePath)|$($one.ParentFolder)"
        })) -join ';'
}

# A GPO definition's redirected folders; none when it has no UserRedirectedFolder (a definition
# built before PRD-0016, as a spec's fake may be).
$script:RedirectedFolderOf = {
    [CmdletBinding()]
    param ([object]$Definition)

    $found = $Definition.PSObject.Properties['UserRedirectedFolder']

    if ($null -ne $found) {
        foreach ($one in @($found.Value)) {
            if ($null -ne $one) {
                $one
            }
        }
    }
}

# Every SID a GPO definition's content declares as a redirection group, for plan's lookup: read
# leniently, since load refuses what is malformed.
$script:RedirectedFolderDeclaredSid = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $block = if ($Content['user'] -is $map) { $Content['user']['folderRedirection'] } else { $null }

    if ($block -is $map) {
        foreach ($key in @($block.Keys)) {
            $folder = $block[$key]
            $groups = if ($folder -is $map) { $folder['securityGroupMembership'] } else { $null }

            foreach ($one in @(if ($null -ne $groups) { $groups })) {
                $group = if ($one -is $map) { $one['group'] } else { $null }
                $sid = if ($group -is $map) { $group['sid'] } else { $null }

                if ($sid -is [string] -and $sid -match '^S-1-\d+(-\d+)+$') {
                    $sid.ToUpperInvariant()
                }
            }
        }
    }
}

# ADR-0009 rule 4 on the declared redirection groups: each is named as the directory names it, and a
# dead one declared is refused, never stripped (decision 241).
$script:RedirectedFolderCheck = {
    [CmdletBinding()]
    param ([object[]]$RedirectedFolder, [System.Collections.IDictionary]$NtAccountName, [string]$Gpo)

    foreach ($folder in @($RedirectedFolder | Where-Object -FilterScript { $_.Setting -ceq 'advanced' })) {
        foreach ($target in $folder.RedirectionTarget) {
            $sid = $target.Sid
            $checkWhere = "GPO $Gpo $script:RedirectedFolderPart.$($folder.Folder) group $($target.Name) ($sid)"

            if (-not $NtAccountName.Contains($sid)) {
                $text = "No name lookup result for $sid"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:RedirectedFolderPrincipalAdr, 'fdeploy.name-lookup', $null)
            }

            $known = $NtAccountName[$sid]

            if ([string]::IsNullOrEmpty($known)) {
                $text = "$checkWhere resolves to no account; a declared SID is never removed silently"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:RedirectedFolderPrincipalAdr, 'fdeploy.guard-principal', $null)
            }

            if (-not [string]::Equals($known, $target.Name, [StringComparison]::OrdinalIgnoreCase)) {
                $text = "$checkWhere is named '$known', the declaration says '$($target.Name)'"
                throw [GpoHammerException]::new(
                    $text, 'Precondition', $script:RedirectedFolderPrincipalAdr, 'fdeploy.guard-principal', $null)
            }
        }
    }
}

# Import's user.folderRedirection block: each folder in GPMC's tree order, in its dialog's words, or
# $null when there is none to declare. A Not configured leftover (decision 235) and a dead group
# (decision 241) are left out and added to Cleanup, given one; an advanced folder whose every group
# is dead is left out.
$script:RedirectedFolderContent = {
    [CmdletBinding()]
    param ([object[]]$RedirectedFolder, [List[object]]$Cleanup)

    $block = [ordered]@{}
    $where = {
        param ([object]$Target)

        $placed = [ordered]@{ targetFolderLocation = $Target.TargetFolderLocation }

        if ($null -ne $Target.RootPath) {
            $placed.rootPath = $Target.RootPath
        }

        $placed
    }

    foreach ($folder in @($RedirectedFolder)) {
        $leftover = $folder.Setting -ceq 'notConfigured'
        $reason = if ($leftover) {
            $script:RedirectedFolderLeftover
        } else {
            & $script:RedirectedFolderDeadReason -RedirectedFolder $folder
        }

        if ($null -ne $reason -and $null -ne $Cleanup) {
            $Cleanup.Add([pscustomobject]@{
                    PSTypeName = 'GpoHammer.Cleanup'
                    Part       = "$script:RedirectedFolderPart.$($folder.Folder)"
                    Subject    = $folder.Name
                    Reason     = $reason
                })
        }

        if ($leftover) {
            continue
        }

        $liveTargets = @(foreach ($target in $folder.RedirectionTarget) {
                if ($folder.Setting -cne 'advanced' -or $null -ne $target.Name) {
                    $target
                }
            })

        if ($folder.Setting -ceq 'advanced' -and $liveTargets.Count -eq 0) {
            continue
        }

        $entry = [ordered]@{ setting = $folder.Setting }

        switch ($folder.Setting) {
            'basic' {
                foreach ($pair in (& $where -Target $folder.RedirectionTarget[0]).GetEnumerator()) {
                    $entry[$pair.Key] = $pair.Value
                }
            }
            'advanced' {
                $entry.securityGroupMembership = @(foreach ($target in $liveTargets) {
                        $member = [ordered]@{ group = [ordered]@{ sid = $target.Sid; name = $target.Name } }

                        foreach ($pair in (& $where -Target $target).GetEnumerator()) {
                            $member[$pair.Key] = $pair.Value
                        }

                        $member
                    })
            }
        }

        if ($folder.Setting -cne 'followTheDocumentsFolder') {
            $entry.grantTheUserExclusiveRights = $folder.GrantTheUserExclusiveRights
            $entry.moveTheContentsToTheNewLocation = $folder.MoveTheContentsToTheNewLocation
            $entry.policyRemoval = $folder.PolicyRemoval
        }

        $block[$folder.Folder] = $entry
    }

    if ($block.Count -gt 0) {
        $block
    }
}

# The declared redirected folders of a GPO definition's content, in declared order; none when
# user.folderRedirection is absent.
$script:RedirectedFolderDeclared = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content)

    $map = [System.Collections.IDictionary]
    $block = if ($Content['user'] -is $map) { $Content['user']['folderRedirection'] } else { $null }

    @(if ($block -is $map) {
            foreach ($key in @($block.Keys)) {
                New-RedirectedFolder -Folder ([string]$key) -Declaration $block[$key]
            }
        })
}


function Get-RedirectedFolder {
    <#
        .SYNOPSIS
            Reads each folder an fdeploy ini holds as a redirected folder, in GPMC's words.

        .DESCRIPTION
            Emits one GpoHammer.RedirectedFolder per folder in the file, in the order GPMC's tree
            lists the folders (src/data/redirected-folders.json), not the file's order, which GPMC
            does not keep: Folder (the key), Name (GPMC's), Id (the KNOWNFOLDERID), Setting (basic,
            advanced, followTheDocumentsFolder, or notConfigured for a Flags=4 leftover),
            RedirectionTarget, GrantTheUserExclusiveRights, MoveTheContentsToTheNewLocation and
            PolicyRemoval (each null for a following or Not configured folder).

            RedirectionTarget is one GpoHammer.RedirectionTarget per section, in the file's order:
            Sid (upper-case), Name (the directory's; null for a basic folder's Everyone, and for a
            group whose SID resolves to no account, a cleanup, decision 241),
            TargetFolderLocation and RootPath. A FullPath of %HOMESHARE%%HOMEPATH% on Documents is
            the user's home directory; one ending \%USERNAME%\ and the folder's leaf is a folder for
            each user under the path before it; any other is the following location, as typed.

            Also apply redirection policy to Windows 2000 (0x8000) on any section is a leftover
            the folder is read without: Downlevel is true (false for every other folder), and so
            is it for AppData(Roaming)'s ExcludeFolders when it lists the seven folders GPMC adds
            with 0x8000 (decision 526). A Not configured follower of Documents (Flags=4 and a
            ParentFolder) reads as notConfigured. Errors name fdeploy.ini when the FdeployIni's
            VersionZero is true.

            Refused with a GpoHammerException:
              - Codec: a KNOWNFOLDERID that is not one of the thirteen folders; a flag bit no probe
                produced (0x800, 0x4000, by name) or an unknown one; any other ExcludeFolders; Follow or Not
                configured with any other bit, another section or a path; exclusive rights' two
                bits apart; neither or both of a path and the local userprofile; a FullPath with
                0x2000 or none with 0x1000; a basic folder that is not one Everyone section; an
                advanced folder with a section lacking 0x8; sections of one folder whose Settings
                tab flags differ; following for any folder but Pictures, Music and Videos, or a
                RelativePath or ParentFolder other than GPMC's;
              - Precondition: a group SID with no name lookup result.

        .PARAMETER FdeployIni
            The GPO's decoded fdeploy1.ini, from Get-FdeployIni.

        .PARAMETER NtAccountName
            SID (upper-case) to name for every SID the file holds.

        .EXAMPLE
            $folders = @(Get-RedirectedFolder -FdeployIni $gpt.FdeployIni -NtAccountName $names)

            Returns the GPO's redirected folders.

        .LINK
            docs/prd/0016-folder-redirection.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RedirectedFolder')]
    param (
        # The decoded fdeploy1.ini.
        [Parameter(Mandatory)]
        [PSTypeName('GpoHammer.FdeployIni')]
        [object]$FdeployIni,

        # SID to name.
        [Parameter(Mandatory)]
        [System.Collections.IDictionary]$NtAccountName
    )

    process {
        $bit = $script:RedirectedFolderBit
        $adr = $script:FdeployIniAdr
        $nameAdr = $script:RedirectedFolderPrincipalAdr
        $everyone = $script:RedirectedFolderEveryone.ToLowerInvariant()
        $documentsKey = $script:RedirectedFolderData.documents
        $read = @{}

        # ConvertTo-FdeployIni's output has no VersionZero; Get-FdeployIni's has.
        $versionZeroProperty = $FdeployIni.PSObject.Properties['VersionZero']
        $iniName = 'fdeploy1.ini'

        if ($null -ne $versionZeroProperty -and $versionZeroProperty.Value -eq $true) {
            $iniName = 'fdeploy.ini'
        }

        foreach ($held in $FdeployIni.Folder) {
            $row = & $script:RedirectedFolderRow -Id $held.Id

            if ($null -eq $row) {
                $text = "$iniName holds folder $($held.Id), which is not one of the thirteen folders GPMC" +
                ' redirects'
                throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.folder-unknown', $null)
            }

            $readWhere = "$iniName folder $($row.name)"
            $downlevel = $false
            $readSections = [List[object]]::new()

            # 0x8000 on any section is a leftover: the section is read without it (decision 526).
            foreach ($section in @($held.Section)) {
                $stripped = $section.Flags -band (-bnot $script:RedirectedFolderDownlevelBit)

                if ($stripped -ne $section.Flags) {
                    $downlevel = $true
                }

                $excludeProperty = $section.PSObject.Properties['ExcludeFolders']

                if ($null -ne $excludeProperty -and $null -ne $excludeProperty.Value) {
                    $listed = @($excludeProperty.Value)
                    $expected = @($script:RedirectedFolderData.downlevelExcludeFolders)
                    $sameSet = $row.key -ceq 'appDataRoaming' -and $stripped -ne $section.Flags -and
                    $listed.Count -eq $expected.Count -and
                    @($listed | Where-Object -FilterScript { $_ -cnotin $expected }).Count -eq 0

                    if (-not $sameSet) {
                        $joined = $listed -join ';'
                        $text = "$readWhere section $($section.Sid) has ExcludeFolders=$joined; only" +
                        " AppData(Roaming)'s with Also apply redirection policy to Windows 2000 (0x8000) and the" +
                        ' seven folders GPMC adds with it is read'
                        throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.exclude-folders', $null)
                    }
                }

                $copy = $section.PSObject.Copy()
                $copy.Flags = $stripped
                $readSections.Add($copy)
            }

            $sections = $readSections.ToArray()
            $first = $sections[0]
            $alone = $sections.Count -eq 1 -and $first.Sid -ceq $everyone -and $null -eq $first.FullPath

            foreach ($section in $sections) {
                foreach ($refused in $script:RedirectedFolderRefusedBit) {
                    if (($section.Flags -band $refused.Bit) -ne 0) {
                        $text = "$readWhere has $($refused.Name)"
                        throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.flag-bits', $null)
                    }
                }

                if (($section.Flags -band (-bnot $script:RedirectedFolderKnownBits)) -ne 0) {
                    $text = "$readWhere has Flags=$($section.Flags.ToString('x')), with a bit MS-GPFR and the" +
                    ' probes do not name'
                    throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.flag-bits', $null)
                }
            }

            # Not configured stands alone, or on Pictures, Music and Videos with Documents as its parent.
            $followerShape = $null -ne $row.PSObject.Properties['followLeaf'] -and
            $first.ParentFolder -ceq $script:RedirectedFolderDocumentsId
            $parentOk = $null -eq $first.ParentFolder -or $followerShape

            $isNotConfigured = $first.Flags -eq $bit.NotConfigured -and $alone -and
            $null -eq $first.RelativePath -and $parentOk

            if ($isNotConfigured) {
                $notArgs = @{ Row = $row; Setting = 'notConfigured'; Target = @(); Downlevel = $downlevel }
                $read[$row.key] = & $script:RedirectedFolderObject @notArgs
                continue
            }

            if ($first.Flags -eq $bit.Follow -and $alone) {
                $isFollow = $null -ne $row.PSObject.Properties['followLeaf'] -and
                $first.RelativePath -ceq $row.followLeaf -and
                $first.ParentFolder -ceq $script:RedirectedFolderDocumentsId

                if (-not $isFollow) {
                    $text = "$readWhere follows the Documents folder with RelativePath '$($first.RelativePath)'" +
                    " and ParentFolder '$($first.ParentFolder)'; GPMC follows only Pictures (My Pictures)," +
                    ' Music (My Music) and Videos (My Videos), under Documents'
                    throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.folder-shape', $null)
                }

                $followed = @{
                    Row = $row; Setting = 'followTheDocumentsFolder'; Target = @(); Downlevel = $downlevel
                }
                $read[$row.key] = & $script:RedirectedFolderObject @followed
                continue
            }

            $settingsBits = $bit.Exclusive -bor $bit.Move -bor $bit.Removal -bor $bit.Advanced
            $targets = [List[object]]::new()

            foreach ($section in $sections) {
                $flags = $section.Flags
                $sectionWhere = "$readWhere section $($section.Sid)"
                $shape = $null

                if (($flags -band ($bit.Follow -bor $bit.NotConfigured)) -ne 0) {
                    $shape = 'Follow (0x2) and Not configured (0x4) stand alone in one Everyone section'
                } elseif ($null -ne $section.RelativePath) {
                    $shape = 'a RelativePath is written only when following the Documents folder'
                } elseif (@(0, $bit.Exclusive) -notcontains ($flags -band $bit.Exclusive)) {
                    $shape = 'Grant the user exclusive rights sets 0x10 and 0x200 together'
                } elseif (($flags -band $bit.FullPath) -ne 0 -and ($flags -band $bit.Local) -ne 0) {
                    $shape = 'a path (0x1000) and the local userprofile (0x2000) are one choice'
                } elseif (($flags -band $bit.FullPath) -ne 0 -and $null -eq $section.FullPath) {
                    $shape = '0x1000 names a FullPath, and there is none'
                } elseif (($flags -band $bit.Local) -ne 0 -and $null -ne $section.FullPath) {
                    $shape = 'the local userprofile (0x2000) has no FullPath'
                } elseif (($flags -band ($bit.FullPath -bor $bit.Local)) -eq 0) {
                    $shape = 'neither a path (0x1000) nor the local userprofile (0x2000) is set'
                } elseif (($flags -band $settingsBits) -ne ($first.Flags -band $settingsBits)) {
                    $shape = "its Settings tab and mode flags differ from section $($first.Sid)'s"
                }

                if ($null -ne $shape) {
                    $text = "$sectionWhere has Flags=$($flags.ToString('x')): $shape"
                    throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.section-shape', $null)
                }

                $sid = $section.Sid.ToUpperInvariant()
                $path = $section.FullPath
                $location = 'redirectToTheLocalUserprofileLocation'
                $root = $null

                if ($null -ne $path) {
                    $location = 'redirectToTheFollowingLocation'
                    $root = $path
                    $tail = $script:RedirectedFolderPerUser + $row.leaf

                    if ($path -ceq $script:RedirectedFolderHome -and $row.key -ceq $documentsKey) {
                        $location = 'redirectToTheUsersHomeDirectory'
                        $root = $null
                    } elseif ($path.Length -gt $tail.Length -and
                        $path.EndsWith($tail, [StringComparison]::Ordinal)) {
                        $location = 'createAFolderForEachUserUnderTheRootPath'
                        $root = $path.Substring(0, $path.Length - $tail.Length)
                    }
                }

                $name = $null

                if (($flags -band $bit.Advanced) -ne 0) {
                    if (-not $NtAccountName.Contains($sid)) {
                        $text = "No name lookup result for $sid"
                        throw [GpoHammerException]::new(
                            $text, 'Precondition', $nameAdr, 'fdeploy.name-lookup', $null)
                    }

                    # A dead group is read with no name: import and plan list it as a cleanup (decision 241).
                    if (-not [string]::IsNullOrEmpty($NtAccountName[$sid])) {
                        $name = $NtAccountName[$sid]
                    }
                }

                $targetArgs = @{ Sid = $sid; Name = $name; Location = $location; RootPath = $root }
                $targets.Add((& $script:RedirectedFolderTarget @targetArgs))
            }

            $setting = 'advanced'

            if (($first.Flags -band $bit.Advanced) -eq 0) {
                if ($sections.Count -ne 1 -or $first.Sid -cne $everyone) {
                    $text = "$readWhere is basic (no 0x8) but holds sections for" +
                    " $(@($sections.Sid) -join ', '); a basic folder is one section for Everyone"
                    throw [GpoHammerException]::new($text, 'Codec', $adr, 'fdeploy.basic-shape', $null)
                }

                $setting = 'basic'
            }

            $removal = if (($first.Flags -band $bit.Removal) -ne 0) {
                'redirectTheFolderBackToTheLocalUserprofileLocation'
            } else {
                'leaveTheFolderInTheNewLocation'
            }
            $objectArgs = @{
                Row       = $row
                Setting   = $setting
                Target    = $targets.ToArray()
                Grant     = ($first.Flags -band $bit.Exclusive) -ne 0
                Move      = ($first.Flags -band $bit.Move) -ne 0
                Removal   = $removal
                Downlevel = $downlevel
            }
            $read[$row.key] = & $script:RedirectedFolderObject @objectArgs
        }

        foreach ($key in $script:RedirectedFolderKey) {
            if ($read.ContainsKey($key)) {
                $read[$key]
            }
        }
    }
}


function New-RedirectedFolder {
    <#
        .SYNOPSIS
            Builds one redirected folder from its declaration, in GPMC's dialog words.

        .DESCRIPTION
            Returns one GpoHammer.RedirectedFolder, as Get-RedirectedFolder reads one. A basic
            folder's target is one GpoHammer.RedirectionTarget for Everyone (S-1-1-0, Name null);
            an advanced folder's are its securityGroupMembership, in the order declared, each
            group's SID upper-cased.

            Refused, Category Schema, naming the folder: a folder key that is not one of the
            thirteen; a setting that is not basic, advanced or followTheDocumentsFolder; a key the
            setting does not take, or one it needs left out (a basic or advanced folder needs all
            three of grantTheUserExclusiveRights, moveTheContentsToTheNewLocation and
            policyRemoval); following for any folder but Pictures, Music and Videos; the home
            directory for any folder but Documents; a rootPath for the home
            directory or the local userprofile, or none for the other two; a rootPath with a line
            break; the same group twice.

        .PARAMETER Folder
            The folder's key under user.folderRedirection.

        .PARAMETER Declaration
            The folder's declaration, a dictionary.

        .EXAMPLE
            $desktop = New-RedirectedFolder -Folder 'desktop' -Declaration $content.user.folderRedirection.desktop

            Returns the declared Desktop folder.

        .LINK
            docs/prd/0016-folder-redirection.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.RedirectedFolder')]
    param (
        # The folder's key.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Folder,

        # The folder's declaration.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$Declaration
    )

    process {
        $adr = $script:RedirectedFolderAdr
        $newWhere = "$script:RedirectedFolderPart.$Folder"
        $row = & $script:RedirectedFolderRow -Key $Folder
        $map = [System.Collections.IDictionary]

        if ($null -eq $row) {
            $text = "$newWhere is not a folder GPMC redirects: $($script:RedirectedFolderKey -join ', ')"
            throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
        }

        if ($Declaration -isnot $map) {
            $text = "$newWhere is not a mapping"
            throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
        }

        $setting = $Declaration['setting']

        if ($script:RedirectedFolderSetting -cnotcontains $setting) {
            $text = "$newWhere has setting '$setting', not $($script:RedirectedFolderSetting -join ', ')"
            throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
        }

        $tab = @('grantTheUserExclusiveRights', 'moveTheContentsToTheNewLocation', 'policyRemoval')
        $allowed = switch ($setting) {
            'basic' { @('setting', 'targetFolderLocation', 'rootPath') + $tab }
            'advanced' { @('setting', 'securityGroupMembership') + $tab }
            default { @('setting') }
        }

        foreach ($key in @($Declaration.Keys)) {
            if ($allowed -cnotcontains [string]$key) {
                $text = "$newWhere has '$key', which a $setting folder does not take"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
            }
        }

        if ($setting -ceq 'followTheDocumentsFolder') {
            if ($null -eq $row.PSObject.Properties['followLeaf']) {
                $text = "$newWhere follows the Documents folder: GPMC offers it for Pictures, Music and" +
                ' Videos alone'
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
            }

            & $script:RedirectedFolderObject -Row $row -Setting $setting -Target @()
        } else {
            foreach ($key in $tab) {
                if (-not $Declaration.Contains($key)) {
                    $text = "$newWhere has no $key; a $setting folder declares each Settings tab choice"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }
            }

            foreach ($key in @('grantTheUserExclusiveRights', 'moveTheContentsToTheNewLocation')) {
                if ($Declaration[$key] -isnot [bool]) {
                    $text = "$newWhere.$key is not true or false"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }
            }

            if ($script:RedirectedFolderRemoval -cnotcontains $Declaration['policyRemoval']) {
                $text = "$newWhere.policyRemoval is '$($Declaration['policyRemoval'])', not" +
                " $($script:RedirectedFolderRemoval -join ' or ')"
                throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
            }

            # One target: its location and root path, checked against what GPMC offers this folder.
            $placeTarget = {
                param ([System.Collections.IDictionary]$Place, [string]$PlaceWhere, [string]$Sid, [object]$Name)

                $location = $Place['targetFolderLocation']
                $root = $Place['rootPath']

                if ($script:RedirectedFolderLocation -cnotcontains $location) {
                    $text = "$PlaceWhere has targetFolderLocation '$location', not" +
                    " $($script:RedirectedFolderLocation -join ', ')"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }

                if ($location -ceq 'redirectToTheUsersHomeDirectory' -and
                    $row.key -cne $script:RedirectedFolderData.documents) {
                    $text = "$PlaceWhere redirects to the user's home directory, which GPMC offers for Documents" +
                    ' alone'
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }

                $needsRoot = $location -cin $script:RedirectedFolderLocation[0, 1]

                if ($needsRoot -and ($root -isnot [string] -or $root.Length -eq 0)) {
                    $text = "$PlaceWhere has no rootPath; $location needs one"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }

                if (-not $needsRoot -and $Place.Contains('rootPath')) {
                    $text = "$PlaceWhere has a rootPath, which $location does not take"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }

                if ($needsRoot -and ($root.Contains("`r") -or $root.Contains("`n"))) {
                    $text = "$PlaceWhere.rootPath holds a line break"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }

                $rootPath = if ($needsRoot) { $root } else { $null }
                & $script:RedirectedFolderTarget -Sid $Sid -Name $Name -Location $location -RootPath $rootPath
            }

            $targets = [List[object]]::new()

            if ($setting -ceq 'basic') {
                $placeArgs = @{
                    Place      = $Declaration
                    PlaceWhere = $newWhere
                    Sid        = $script:RedirectedFolderEveryone
                }
                $targets.Add((& $placeTarget @placeArgs))
            } else {
                $groups = @(if ($null -ne $Declaration['securityGroupMembership']) {
                        $Declaration['securityGroupMembership']
                    })
                $seen = [HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

                if ($groups.Count -eq 0) {
                    $text = "$newWhere is advanced with no securityGroupMembership"
                    throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                }

                for ($index = 0; $index -lt $groups.Count; $index++) {
                    $one = $groups[$index]
                    $groupWhere = "$newWhere.securityGroupMembership[$($index + 1)]"

                    if ($one -isnot $map) {
                        $text = "$groupWhere is not a mapping"
                        throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                    }

                    foreach ($key in @($one.Keys)) {
                        if (@('group', 'targetFolderLocation', 'rootPath') -cnotcontains [string]$key) {
                            $text = "$groupWhere has '$key', which a group's target does not take"
                            throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                        }
                    }

                    $group = $one['group']
                    $sid = if ($group -is $map) { $group['sid'] } else { $null }
                    $name = if ($group -is $map) { $group['name'] } else { $null }

                    if ($sid -isnot [string] -or $sid -notmatch '^S-1-\d+(-\d+)+$' -or $name -isnot [string] -or
                        $name.Length -eq 0) {
                        $text = "$groupWhere.group is not a principal: { sid, name }"
                        throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                    }

                    if (-not $seen.Add($sid)) {
                        $text = "$groupWhere repeats group $name ($sid); one target per group"
                        throw [GpoHammerException]::new($text, 'Schema', $adr, 'fdeploy.guard-declare', $null)
                    }

                    $placeArgs = @{
                        Place      = $one
                        PlaceWhere = $groupWhere
                        Sid        = $sid.ToUpperInvariant()
                        Name       = $name
                    }
                    $targets.Add((& $placeTarget @placeArgs))
                }
            }

            $objectArgs = @{
                Row     = $row
                Setting = $setting
                Target  = $targets.ToArray()
                Grant   = $Declaration['grantTheUserExclusiveRights']
                Move    = $Declaration['moveTheContentsToTheNewLocation']
                Removal = $Declaration['policyRemoval']
            }
            & $script:RedirectedFolderObject @objectArgs
        }
    }
}


function ConvertTo-FdeployIni {
    <#
        .SYNOPSIS
            Renders redirected folders as the fdeploy ini apply writes.

        .DESCRIPTION
            Returns one GpoHammer.FdeployIni, Path empty: a folder per redirected folder, in the
            order given (apply writes them in definition order), each with a section per target
            in its order. A basic folder's section is Everyone's; flags are the Settings tab's
            choices, 0x8 for an advanced folder, and 0x1000 with the FullPath its target writes
            or 0x2000 for the local userprofile. A folder following the Documents folder is
            Flags=2 with GPMC's RelativePath and ParentFolder. Set-FdeployIni encodes it.

            Refused, Category Precondition: the same folder twice.

        .PARAMETER RedirectedFolder
            The folders, from New-RedirectedFolder.

        .EXAMPLE
            $bytes = Set-FdeployIni -Folder (ConvertTo-FdeployIni -RedirectedFolder $declared).Folder

            Encodes a definition's folders.

        .LINK
            docs/prd/0016-folder-redirection.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.FdeployIni')]
    param (
        # The redirected folders.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RedirectedFolder')]
        [object[]]$RedirectedFolder
    )

    process {
        $seen = [HashSet[string]]::new([StringComparer]::Ordinal)
        $folders = @(foreach ($one in $RedirectedFolder) {
                if (-not $seen.Add($one.Folder)) {
                    $text = "ConvertTo-FdeployIni was given folder $($one.Folder) twice"
                    throw [GpoHammerException]::new(
                        $text, 'Precondition', $script:RedirectedFolderAdr, 'fdeploy.guard-compare', $null)
                }

                & $script:RedirectedFolderSection -RedirectedFolder $one
            })

        [pscustomobject]@{ PSTypeName = 'GpoHammer.FdeployIni'; Path = ''; Folder = $folders }
    }
}


function Compare-RedirectedFolder {
    <#
        .SYNOPSIS
            Compares a GPO's redirected folders with its definition's, as drift items.

        .DESCRIPTION
            Emits GpoHammer.DriftItem objects, Part user.folderRedirection.<folder> and Subject
            the folder's GPMC name, in GPMC's tree order: Add for a folder only declared, Remove
            for one only held, Change for one whose sections differ. Folders are compared by the
            sections they write, in their targets' order, so a following location typed in the
            per-user shape is the same folder as one created for each user. A held Not configured
            folder (Flags=4) the definition leaves out is a Remove whose Cleanup says so
            (decision 235); so is a Change or Remove of a held folder with a dead group (decision
            241).

            A held folder with Downlevel true is a Change even when its sections match, its
            Cleanup naming the leftover (decision 526).

            Then the stub, Part user.folderRedirection and Subject fdeploy.ini: an Add when any
            folder is declared and the GPO has no stub; a Remove, with its Cleanup, when none is
            declared and it has one; a Change when a folder is declared and the stub is not the
            one GPMC writes (another file that holds no setting), which apply writes over; its
            Current reads fdeploy.ini in the Windows 2000 format when the stub's VersionZero is true.

        .PARAMETER Gpo
            The GPO, by definition name, for the drift items.

        .PARAMETER Current
            The GPO's redirected folders, from Get-RedirectedFolder.

        .PARAMETER Desired
            The definition's redirected folders, from New-RedirectedFolder.

        .PARAMETER FdeployStub
            The GPO's fdeploy.ini, a GpoHammer.FdeployStub, or null when it has none.

        .EXAMPLE
            $compareArgs = @{ Gpo = 'prd_user_redirect'; Current = $held; Desired = $declared }
            $drift = Compare-RedirectedFolder @compareArgs -FdeployStub $gpt.FdeployStub

            Returns one item per folder that differs.

        .LINK
            docs/prd/0016-folder-redirection.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding()]
    [OutputType('GpoHammer.DriftItem')]
    param (
        # The GPO, by definition name.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Gpo,

        # The GPO's redirected folders.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RedirectedFolder')]
        [object[]]$Current,

        # The definition's redirected folders.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.RedirectedFolder')]
        [object[]]$Desired,

        # The GPO's fdeploy.ini stub, or null.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object]$FdeployStub
    )

    process {
        $heldByKey = @{}
        $wantedByKey = @{}

        foreach ($one in $Current) {
            $heldByKey[$one.Folder] = $one
        }

        foreach ($one in $Desired) {
            $wantedByKey[$one.Folder] = $one
        }

        foreach ($key in $script:RedirectedFolderKey) {
            $held = $heldByKey[$key]
            $wanted = $wantedByKey[$key]

            if ($null -eq $held -and $null -eq $wanted) {
                continue
            }

            $itemArgs = @{
                Kind       = 'gpo'
                Definition = $Gpo
                Part       = "$script:RedirectedFolderPart.$key"
                Subject    = if ($null -ne $held) { $held.Name } else { $wanted.Name }
                Current    = $held
                Desired    = $wanted
            }

            if ($null -eq $held) {
                New-DriftItem @itemArgs -Action Add
            } elseif ($null -eq $wanted) {
                $reason = & $script:RedirectedFolderDeadReason -RedirectedFolder $held

                if ($held.Setting -ceq 'notConfigured') {
                    $reason = $script:RedirectedFolderLeftover
                }

                New-DriftItem @itemArgs -Action Remove -Cleanup $reason
            } elseif ($held.Downlevel -or (& $script:RedirectedFolderWritten -RedirectedFolder $held) -cne
                (& $script:RedirectedFolderWritten -RedirectedFolder $wanted)) {
                $deadReason = & $script:RedirectedFolderDeadReason -RedirectedFolder $held

                if ($held.Downlevel -and $null -eq $deadReason) {
                    $deadReason = $script:RedirectedFolderDownlevelLeftover
                }

                New-DriftItem @itemArgs -Action Change -Cleanup $deadReason
            }
        }

        $stubArgs = @{
            Kind       = 'gpo'
            Definition = $Gpo
            Part       = $script:RedirectedFolderPart
            Subject    = 'fdeploy.ini'
        }

        if (@($Desired).Count -gt 0 -and $null -eq $FdeployStub) {
            New-DriftItem @stubArgs -Action Add -Current $null -Desired 'fdeploy.ini stub'
        } elseif (@($Desired).Count -eq 0 -and $null -ne $FdeployStub) {
            $removeArgs = @{
                Current = 'fdeploy.ini stub'
                Desired = $null
                Cleanup = $script:RedirectedFolderStubLeftover
            }
            New-DriftItem @stubArgs -Action Remove @removeArgs
        } elseif (@($Desired).Count -gt 0 -and -not $FdeployStub.Gpmc) {
            $changeArgs = @{
                Current = 'fdeploy.ini stub GPMC did not write'
                Desired = 'fdeploy.ini stub'
            }
            $zeroProperty = $FdeployStub.PSObject.Properties['VersionZero']

            if ($null -ne $zeroProperty -and $zeroProperty.Value -eq $true) {
                $changeArgs['Current'] = 'fdeploy.ini in the Windows 2000 format'
            }

            New-DriftItem @stubArgs -Action Change @changeArgs
        }
    }
}
