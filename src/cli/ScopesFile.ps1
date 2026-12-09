# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The scopes sync - PRD-0033, project decisions 403, 404 and 405.
#
# Import-ScopesFile reads every scope from the PDC emulator, rewrites policy/scopes.yaml, and writes,
# renames or removes the link order files the changes imply. A runner's workflow calls it and opens a
# pull request when git shows a diff (decision 403), so like import it never calls exit and returns a
# refusal on its result. A scope is managed only by a link order file (decision 404): a new scope gets
# one only under a managed parent.

$script:ScopesFileImportAdr = 'docs/adr/0003-declaration-model.md'

# ADR-0006 rule 7: each outcome's exit code, as import's.
$script:ScopesFileImportExitCode = @{
    Imported = 0
    Refused  = 4
}

$script:ScopesFileImportRerun = 'run Import-ScopesFile'

# The words a plan's note uses for each change (decision 405 item 12).
$script:ScopesFileImportVerb = @{
    Created = 'was created'
    Renamed = 'was renamed to'
    Moved   = 'was moved to'
    Deleted = 'was deleted'
}

# For plan and apply: the scopes file against every scope the PDC emulator holds, { Every, Change },
# read once per run for the stale note and the follow (decision 413). $null when policy/ holds no
# scopes file (decision 405 item 13): then nothing more is read.
$script:ScopesFileImportCompare = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Server)

    $file = Join-Path -Path $Path -ChildPath $script:ScopesFileLeaf

    if (Test-Path -LiteralPath $file -PathType Leaf) {
        $recorded = Get-ScopesFile -Path $file
        $every = [object[]]@(Get-Scope -Server $Server -Every)
        [pscustomobject]@{
            Every  = $every
            Change = [object[]]@(Compare-ScopesFile -ScopesFile $recorded -Scope $every)
        }
    }
}

# One line of plan's and apply's note per scope created, renamed, moved or deleted since the scopes
# file was written (decision 405 item 12), from the changes the compare above found.
$script:ScopesFileImportStale = {
    [CmdletBinding()]
    param ([object[]]$Change = @())

    foreach ($scopeChange in $Change) {
        if ($scopeChange.Change -cne 'Followed') {
            $what = "'$($scopeChange.From)' $($script:ScopesFileImportVerb[$scopeChange.Change])"

            if ($scopeChange.Change -ceq 'Created') {
                $what = "'$($scopeChange.To)' $($script:ScopesFileImportVerb['Created'])"
            } elseif ($scopeChange.Change -cne 'Deleted') {
                $what += " '$($scopeChange.To)'"
            }

            "policy/$($script:ScopesFileLeaf) is stale: $what; $script:ScopesFileImportRerun"
        }
    }
}

# The note when no site was read: a domain that is not the forest root (decision 441). Every forest
# holds at least one site, so the forest root's read always has one.
$script:ScopesFileImportNoSite = {
    [CmdletBinding()]
    param ([object[]]$Scope)

    $sites = @($Scope | Where-Object -FilterScript { [string]$_.ObjectClass -ceq 'site' })

    if ($sites.Count -eq 0) {
        'No site is recorded: sites are forest-wide, and only the forest root domain''s repo records and ' +
        'manages them'
    }
}

# The GPO definition name of each GPO a definition binds, by GUID: the bindings file's, for each
# definition that exists (an orphan's binding names no file, so a link to it could not be read).
$script:ScopesFileImportNameById = {
    [CmdletBinding()]
    param ([object]$DeclarationSet)

    $byId = @{}

    foreach ($pair in $DeclarationSet.Bindings.Gpo.GetEnumerator()) {
        if ($DeclarationSet.Gpo.ContainsKey($pair.Key)) {
            $byId[[guid]$pair.Value] = [string]$pair.Key
        }
    }

    $byId
}

# A link order's content with its scope rewritten, every other key kept in place.
$script:ScopesFileImportRescoped = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Content, [string]$DistinguishedName)

    $copy = [ordered]@{}

    foreach ($key in $Content.Keys) {
        $copy[$key] = $Content[$key]
    }

    $copy['scope'] = $DistinguishedName
    $copy
}

# New-LinkOrderFileName's name, or $null where it refuses one.
$script:ScopesFileImportFileName = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    try {
        New-LinkOrderFileName -DistinguishedName $DistinguishedName
    } catch [GpoHammerException] {
        $null
    }
}

# One file the import result lists, as import's.
$script:ScopesFileImportFile = {
    [CmdletBinding()]
    param ([string]$Path, [string]$Kind, [string]$Action)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ImportFile'
        Path       = $Path
        Kind       = $Kind
        Action     = $Action
    }
}

# The text of one value as it stands at a line and 0-based column: its length, and its quote ('', '"' or '').
$script:ScopesFileImportToken = {
    [CmdletBinding()]
    param ([string]$Line, [int]$Start)

    $quote = ''
    $end = $Start

    if ($Start -lt $Line.Length -and $Line[$Start] -ceq [char]39) {
        $quote = [string][char]39
        $end = $Start + 1

        while ($end -lt $Line.Length) {
            if ($Line[$end] -ceq [char]39) {
                if ($end + 1 -lt $Line.Length -and $Line[$end + 1] -ceq [char]39) {
                    $end += 2
                    continue
                }

                break
            }

            $end++
        }

        $end++
    } elseif ($Start -lt $Line.Length -and $Line[$Start] -ceq [char]34) {
        $quote = [string][char]34
        $end = $Start + 1

        while ($end -lt $Line.Length -and $Line[$end] -cne [char]34) {
            $end += if ($Line[$end] -ceq [char]92) { 2 } else { 1 }
        }

        $end++
    } else {
        $rest = $Line.Substring($Start).TrimEnd("`r", "`n")
        $comment = [regex]::Match($rest, '\s+#')

        if ($comment.Success) {
            $rest = $rest.Substring(0, $comment.Index)
        }

        $end = $Start + $rest.TrimEnd().Length
    }

    [pscustomobject]@{ Length = [Math]::Min($end, $Line.Length) - $Start; Quote = $quote }
}

# A distinguished name written as a value, in the quoting the old value had.
$script:ScopesFileImportQuoted = {
    [CmdletBinding()]
    param ([string]$DistinguishedName, [string]$Quote)

    $single = [string][char]39
    $double = [string][char]34
    $plainUnsafe = '^[\s\-?:,\[\]{}#&*!|>''"%@`]|:\s|\s#|:$|\s$'

    if ($Quote -ceq $double) {
        $escaped = $DistinguishedName.Replace('\', '\\').Replace($double, '\' + $double)
        $double + $escaped + $double
    } elseif ($Quote -ceq $single -or $DistinguishedName -cmatch $plainUnsafe) {
        $single + $DistinguishedName.Replace($single, $single + $single) + $single
    } else {
        $DistinguishedName
    }
}

# Where a list item or pin holding the value at Line (1-based) starts and ends, as 0-based line indexes
# (End exclusive); $null when the value is not written as a block list item or a pin's scope.
$script:ScopesFileImportItem = {
    [CmdletBinding()]
    param ([string[]]$Line, [int]$At, [int]$Column, [bool]$Pin)

    $before = $Line[$At].Substring(0, $Column)
    $pattern = '^(\s*)-\s+$'

    if ($Pin) {
        $pattern = '^(\s*)(-\s+)?scope:\s*$'
    }

    $head = [regex]::Match($before, $pattern)
    $start = $At
    $dashAt = -1
    $span = $null

    if ($head.Success -and $Pin -and -not $head.Groups[2].Success) {
        while ($start -gt 0 -and $dashAt -lt 0) {
            $start--
            $found = [regex]::Match($Line[$start], '^(\s*)-\s')

            if ($found.Success) {
                $dashAt = $found.Groups[1].Length
            }
        }
    } elseif ($head.Success) {
        $dashAt = $head.Groups[1].Length
    }

    if ($dashAt -ge 0) {
        $end = $At + 1

        for ($next = $At + 1; $next -lt $Line.Count; $next++) {
            $text = $Line[$next].TrimEnd("`r", "`n")

            if ($text.Trim().Length -eq 0 -or $text.TrimStart().StartsWith('#')) {
                continue
            }

            if ($text.Length - $text.TrimStart().Length -le $dashAt) {
                break
            }

            $end = $next + 1
        }

        $span = [pscustomobject]@{ Start = $start; End = $end }
    }

    $span
}

# policy/teams.yaml edited as text for the scope changes: each old distinguished name rewritten in place,
# a deleted scope's list item (or pin) removed. $null when the file is absent or nothing in it changes.
$script:ScopesFileImportTeams = {
    [CmdletBinding()]
    param ([string]$Path, [object[]]$Change, [bool]$Writing)

    $teams = $null
    $pinList = @()
    $teamList = @()

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $teams = Get-TeamsFile -Path $Path
        $pinList = @($teams.Pins)
        $teamList = @($teams.Teams)
    }

    $target = @{}

    foreach ($one in $Change) {
        if ($one.Change -cne 'Created') {
            $key = & $script:ScopesFileKey -DistinguishedName ([string]$one.From)

            if ($null -ne $key) {
                $target[$key] = if ($one.Change -ceq 'Deleted') { $null } else { [string]$one.To }
            }
        }
    }

    $found = [System.Collections.Generic.List[object]]::new()

    foreach ($pin in $pinList) {
        $found.Add([pscustomobject]@{ Value = $pin.Scope; Pin = $true; Where = 'a pin' })
    }

    foreach ($team in $teamList) {
        foreach ($listName in 'Scopes', 'Exclude') {
            foreach ($value in $team.$listName) {
                $where = "team $($team.Name.Value) $($listName.ToLowerInvariant())"
                $found.Add([pscustomobject]@{ Value = $value; Pin = $false; Where = $where })
            }
        }
    }

    $text = ''

    if ($null -ne $teams) {
        $text = [System.IO.File]::ReadAllText($Path)
    }

    $lines = [string[]][regex]::Split($text, '(?<=\n)')
    $removed = [System.Collections.Generic.HashSet[int]]::new()
    $note = [System.Collections.Generic.List[string]]::new()
    $edited = $false

    foreach ($item in $found) {
        $key = & $script:ScopesFileKey -DistinguishedName ([string]$item.Value.Value)

        if ($null -eq $key -or -not $target.ContainsKey($key)) {
            continue
        }

        $at = $item.Value.Line - 1
        $column = $item.Value.Column - 1
        $name = [string]$item.Value.Value
        $new = $target[$key]

        if ($null -ne $new) {
            $token = & $script:ScopesFileImportToken -Line $lines[$at] -Start $column
            $written = & $script:ScopesFileImportQuoted -DistinguishedName $new -Quote $token.Quote
            $head = $lines[$at].Substring(0, $column)
            $lines[$at] = $head + $written + $lines[$at].Substring($column + $token.Length)
            $edited = $true
            continue
        }

        $span = & $script:ScopesFileImportItem -Line $lines -At $at -Column $column -Pin $item.Pin

        if ($null -eq $span) {
            $note.Add("$Path line $($at + 1): '$name' was deleted in AD but is not a list item; remove it by hand")
            continue
        }

        foreach ($index in $span.Start..($span.End - 1)) {
            $null = $removed.Add($index)
        }

        $note.Add("teams.yaml: removed the deleted scope '$name' ($($item.Where), line $($at + 1))")
        $edited = $true
    }

    $result = $null

    if ($edited) {
        $kept = for ($index = 0; $index -lt $lines.Count; $index++) {
            if (-not $removed.Contains($index)) {
                $lines[$index]
            }
        }

        if ($Writing) {
            [System.IO.File]::WriteAllText($Path, ($kept -join ''), [System.Text.UTF8Encoding]::new($false))
        }

        $result = [pscustomobject]@{ Note = [string[]]$note.ToArray() }
    }

    $result
}


function Import-ScopesFile {
    <#
        .SYNOPSIS
            Syncs policy/scopes.yaml, and the link order files it implies, with every scope in AD.

        .DESCRIPTION
            The scopes sync. Reads policy/ (Get-DeclarationSet),
            its scopes file (Get-ScopesFile) and every scope from the PDC emulator (Get-Scope
            -Every), then:
              - with no scopes file yet, only writes it: no scope is new;
              - a scope created under a managed parent (a parent with a link order file), or a
                site when any recorded site is managed, gets a link order file
                as import writes it, its links from AD or links: []. It is recorded only, with a
                note, when a link there names a GPO no definition binds (a file without that link
                would make apply remove it) or a GPO in another domain, or when its link order file
                name is taken (item 6);
              - a renamed or moved scope's link order file, and that of one whose name changed with
                an OU above it, gets its new scope:. It is renamed only when its name is the one
                import gives the old distinguished name and the new name is free; else it keeps its
                name, with a note when the new name is taken (item 7);
              - a deleted scope's link order file is removed, links or not (item 8);
              - policy/teams.yaml, when there is one, is edited as text in the same run: a renamed or
                moved scope's old name in a team's scopes, its exclude or a pin becomes the new one, and
                a deleted scope's list item or pin is removed, with a note; comments, blank lines, order
                and quoting stay;
              - policy/scopes.yaml is written whole, in tree order.
            Link order files are rewritten as import writes them, so comments in one are lost.
            Nothing in AD changes.

            Emits one GpoHammer.ImportResult (item 9): Mode Scopes; Outcome Imported or Refused, and
            ExitCode 0 or 4; Path, the policy/ folder in full; Server; File, one GpoHammer.ImportFile
            per link order file Written, Edited, Renamed (Path the new name) or Removed, then the
            teams file when edited (Kind teams, Edited), then the scopes file (Kind scopes), Written
            when new and Edited when what it records changed;
            Cleanup, empty; Note; Refusal. A GpoHammerException from any step is a refusal: the
            result carries it and no files, and no error record is written. Files written before a
            refusal stay, for git to show.

            Under -WhatIf, File and Note say what would happen and nothing is written.

        .PARAMETER Path
            The policy/ folder.

        .PARAMETER Domain
            The domain's DNS name; left out, the signed-in user's (USERDNSDOMAIN).

        .PARAMETER OverridePdcEmulator
            A DC to read from in place of the PDC emulator.

        .EXAMPLE
            $result = Import-ScopesFile -Path '.\policy'

            Records every scope; git then shows what changed since the last sync.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType('GpoHammer.ImportResult')]
    param (
        # The policy/ folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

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
        $server = $null
        $file = [System.Collections.Generic.List[object]]::new()
        $note = [System.Collections.Generic.List[string]]::new()
        $refusal = $null
        $writing = -not $WhatIfPreference

        # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the result.
        try {
            # The domain setting (decision 521): a settings file that names a domain, names this run's.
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
            $set = Get-DeclarationSet -Path $full
            $scopesPath = Join-Path -Path $full -ChildPath $script:ScopesFileLeaf
            $recorded = Get-ScopesFile -Path $scopesPath
            $every = [object[]]@(Get-Scope -Server $server -Every)
            $noSite = & $script:ScopesFileImportNoSite -Scope $every

            if ($null -ne $noSite) {
                $note.Add($noSite)
            }

            $changes = @()

            if ($recorded.Exists) {
                $changes = @(Compare-ScopesFile -ScopesFile $recorded -Scope $every)
            }

            $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
            $linksPath = Join-Path -Path $full -ChildPath 'links'
            # Each link order by its scope's canonical key, and the GUIDs of the managed scopes: a link
            # order's scope as recorded, or else as AD holds it now.
            $linkByKey = [System.Collections.Generic.Dictionary[string, object]]::new($ignoreCase)
            $idByKey = [System.Collections.Generic.Dictionary[string, guid]]::new($ignoreCase)
            $heldByKey = [System.Collections.Generic.Dictionary[string, guid]]::new($ignoreCase)
            $managed = [System.Collections.Generic.HashSet[guid]]::new()
            $taken = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

            foreach ($one in $recorded.Scope) {
                $idByKey[(& $script:ScopesFileKey -DistinguishedName $one.DistinguishedName)] = $one.Id
            }

            foreach ($one in $every) {
                $heldByKey[(& $script:ScopesFileKey -DistinguishedName ([string]$one.DistinguishedName))] = $one.Id
            }

            foreach ($linkOrder in $set.LinkOrder.Values) {
                $null = $taken.Add($linkOrder.Name)
                $key = & $script:ScopesFileKey -DistinguishedName ([string]$linkOrder.Content['scope'])

                if ($null -eq $key) {
                    continue
                }

                $linkByKey[$key] = $linkOrder
                $id = [guid]::Empty

                if ($idByKey.TryGetValue($key, [ref]$id) -or $heldByKey.TryGetValue($key, [ref]$id)) {
                    $null = $managed.Add($id)
                }
            }

            $siteManaged = @($recorded.Scope | Where-Object -FilterScript {
                    $managed.Contains($_.Id) -and
                    (& $script:ScopesFilePlace -DistinguishedName $_.DistinguishedName).Rank -eq 2
                }).Count -gt 0
            $nameById = & $script:ScopesFileImportNameById -DeclarationSet $set
            $heldById = @{}

            foreach ($one in $every) {
                $heldById[[guid]$one.Id] = $one
            }

            foreach ($change in $changes) {
                $from = [string]$change.From
                $to = [string]$change.To

                if ($change.Change -ceq 'Created') {
                    $scope = $heldById[$change.Id]
                    $isManaged = $siteManaged

                    if ([string]$scope.ObjectClass -cne 'site') {
                        $parentName = & $script:ScopesFileCompareParent -DistinguishedName $to
                        $parentKey = & $script:ScopesFileKey -DistinguishedName $parentName
                        $parentId = [guid]::Empty
                        $isManaged = $null -ne $parentKey -and
                        $heldByKey.TryGetValue($parentKey, [ref]$parentId) -and $managed.Contains($parentId)
                    }

                    if (-not $isManaged) {
                        continue
                    }

                    # A link to another domain's GPO, which import refuses, leaves the scope recorded only.
                    try {
                        $linkOrder = ConvertTo-LinkOrder -Scope $scope -DefinitionName $nameById
                    } catch [GpoHammerException] {
                        $note.Add("'$to' is recorded only: $($_.Exception.Message)")
                        continue
                    }

                    $unbound = @($linkOrder.Cleanup | Where-Object -FilterScript { $_.Subject -cmatch '^\{' })
                    $name = & $script:ScopesFileImportFileName -DistinguishedName $to

                    if ($unbound.Count -gt 0) {
                        $ids = @($unbound | ForEach-Object -Process { $_.Subject }) -join ', '
                        $note.Add("'$to' is recorded only: it links $ids, which no definition binds, and a link " +
                            'order file without that link would make apply remove it; import the GPO, then run ' +
                            'Import-ScopesFile again or write its link order file')
                        continue
                    }

                    if ($null -eq $name -or $taken.Contains($name)) {
                        $note.Add("'$to' is recorded only: its link order file name '$name' is taken or " +
                            'cannot be made; write its link order file by hand')
                        continue
                    }

                    $null = $taken.Add($name)
                    $target = Join-Path -Path $linksPath -ChildPath "$name.yaml"

                    if ($writing) {
                        $null = Set-Declaration -Path $target -Content $linkOrder.Content -Confirm:$false
                    }

                    $file.Add((& $script:ScopesFileImportFile -Path $target -Kind 'link-order' -Action 'Written'))
                    continue
                }

                $fromKey = & $script:ScopesFileKey -DistinguishedName $from
                $existing = $null

                if ($null -eq $fromKey -or -not $linkByKey.TryGetValue($fromKey, [ref]$existing)) {
                    continue
                }

                if ($change.Change -ceq 'Deleted') {
                    if ($writing) {
                        $null = Remove-Declaration -Path $existing.Path -Confirm:$false
                    }

                    $fileArgs = @{ Path = $existing.Path; Kind = 'link-order' }
                    $removed = & $script:ScopesFileImportFile @fileArgs -Action 'Removed'
                    $file.Add($removed)
                    continue
                }

                $content = & $script:ScopesFileImportRescoped -Content $existing.Content -DistinguishedName $to
                $oldName = & $script:ScopesFileImportFileName -DistinguishedName $from
                $newName = & $script:ScopesFileImportFileName -DistinguishedName $to
                $renames = $null -ne $newName -and $existing.Name -ceq $oldName -and $newName -cne $oldName

                if ($renames -and $taken.Contains($newName)) {
                    $note.Add("links/$($existing.Name).yaml keeps its name: links/$newName.yaml, the name of " +
                        "'$to', is taken")
                    $renames = $false
                }

                if ($renames) {
                    $null = $taken.Add($newName)
                    $target = Join-Path -Path (Split-Path -Path $existing.Path -Parent) -ChildPath "$newName.yaml"

                    if ($writing) {
                        $null = Set-Declaration -Path $target -Content $content -Confirm:$false
                        $null = Remove-Declaration -Path $existing.Path -Confirm:$false
                    }

                    $file.Add((& $script:ScopesFileImportFile -Path $target -Kind 'link-order' -Action 'Renamed'))
                } else {
                    if ($writing) {
                        $null = Set-Declaration -Path $existing.Path -Content $content -Force -Confirm:$false
                    }

                    $fileArgs = @{ Path = $existing.Path; Kind = 'link-order' }
                    $edited = & $script:ScopesFileImportFile @fileArgs -Action 'Edited'
                    $file.Add($edited)
                }
            }

            # teams.yaml, when there is one: the changed scopes' names rewritten, a deleted one removed.
            $teamsPath = Join-Path -Path $full -ChildPath 'teams.yaml'
            $teamsEdit = & $script:ScopesFileImportTeams -Path $teamsPath -Change $changes -Writing $writing

            if ($null -ne $teamsEdit) {
                $file.Add((& $script:ScopesFileImportFile -Path $teamsPath -Kind 'teams' -Action 'Edited'))

                foreach ($line in $teamsEdit.Note) {
                    $note.Add($line)
                }
            }

            # The scopes file: Written when new, Edited when what it records changed.
            $before = @($recorded.Scope | ForEach-Object -Process { $_.DistinguishedName + [char]0 + $_.Id })
            $after = @((& $script:ScopesFileSorted -Scope $every) | ForEach-Object -Process {
                    [string]$_.DistinguishedName + [char]0 + ([guid]$_.Id)
                })
            $action = $null

            if (-not $recorded.Exists) {
                $action = 'Written'
            } elseif (($before -join "`n") -cne ($after -join "`n")) {
                $action = 'Edited'
            }

            if ($null -ne $action) {
                if ($writing) {
                    $null = Set-ScopesFile -Path $scopesPath -Scope $every -Confirm:$false
                }

                $file.Add((& $script:ScopesFileImportFile -Path $scopesPath -Kind 'scopes' -Action $action))
            }
        } catch [GpoHammerException] {
            $refusal = New-RefusalRecord -Exception $_.Exception
            $file.Clear()
            $note.Clear()
        }

        $outcome = if ($null -ne $refusal) { 'Refused' } else { 'Imported' }

        [pscustomobject]@{
            PSTypeName = 'GpoHammer.ImportResult'
            Mode       = 'Scopes'
            Outcome    = $outcome
            ExitCode   = $script:ScopesFileImportExitCode[$outcome]
            Path       = $full
            Server     = $server
            File       = [object[]]$file.ToArray()
            Cleanup    = [object[]]@()
            Note       = [string[]]$note.ToArray()
            Refusal    = $refusal
        }
    }
}
