# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The result table - ADR-0006 rule 2; project decisions 87, 88, 90, 91, 96 and 97.
#
# The shipped script's -Output Table: lines of text made from a run result or an import result,
# which it never changes. A drift item's Current and Desired are objects that PowerShell prints as
# @{...}, so each part has its own short form here; anything without one is compact JSON, cut short.
# A refusal shows only its category: the shipped script writes its message as the error record.
# Kinds and actions are written in capitals in brackets here alone; the results keep 'gpo' and
# 'Change', so a caller's filter is unchanged (decision 97 item 4).

$script:ResultTableIndent = '    '
$script:ResultTableDetail = '        '
$script:ResultTableValues = '            '
$script:ResultTableArrow = '  ->  '
$script:ResultTableNone = '(none)'
$script:ResultTableWidth = 100
$script:ResultTableAdmxRoot = 'Administrative Templates'
$script:ResultTableAdmxSeparator = ' > '

# A kind or an action as a tag: [GPO], [WMI-FILTER], [CHANGE].
$script:ResultTableTag = {
    [CmdletBinding()]
    param ([string]$Text)

    '[' + $Text.ToUpperInvariant() + ']'
}

# One value line: the old and new values, or the value alone when they are the same.
$script:ResultTablePair = {
    [CmdletBinding()]
    param ([string]$Label, [string]$Old, [string]$New)

    $text = if ($Old -ceq $New) { $New } else { "$Old$script:ResultTableArrow$New" }

    if ([string]::IsNullOrEmpty($Label)) { $text } else { "${Label}: $text" }
}

# A count with its noun, plural unless one.
$script:ResultTableCount = {
    [CmdletBinding()]
    param ([int]$Count, [string]$Noun)

    if ($Count -eq 1) { "1 $Noun" } else { "$Count ${Noun}s" }
}

# A run result's reference GPOs (decision 572 item 8): none for a result made without the list.
$script:ResultTableReferenceRow = {
    [CmdletBinding()]
    param ([object]$Result)

    $found = $Result.PSObject.Properties['Reference']

    if ($null -ne $found) {
        @($found.Value | Where-Object -FilterScript { $null -ne $_ })
    }
}

# The summary line every run carries: how many references, and how many of each kind.
$script:ResultTableReferenceSummary = {
    [CmdletBinding()]
    param ([object[]]$Row)

    $refused = @($Row | Where-Object -Property Kind -CEQ -Value 'refused').Count
    $chosen = @($Row | Where-Object -Property Kind -CEQ -Value 'chosen').Count
    "References: $($Row.Count) ($refused refused, $chosen chosen)"
}

# One reference's lines: its kind and name, then its parts or note, version and date, then each notice.
$script:ResultTableReferenceLine = {
    [CmdletBinding()]
    param ([object]$Row)

    "[$($Row.Kind.ToUpperInvariant())] $($Row.Name)  $($Row.Definition)"

    foreach ($part in @($Row.Part)) {
        "$($part.Part) at $($part.At): $($part.Reason)"
    }

    if (-not [string]::IsNullOrEmpty($Row.Note)) {
        "note: $($Row.Note)"
    }

    $date = ''

    if (-not [string]::IsNullOrEmpty($Row.Date)) {
        $date = "; refused $($Row.Date) by GPOHammer $($Row.By)"
    }

    "version user $($Row.User), computer $($Row.Computer)$date"

    foreach ($notice in @($Row.Notice)) {
        "$($notice.Code): $($notice.Text)"
    }
}
# A GUID as SYSVOL and the bindings file spell it.
$script:ResultTableBraced = {
    [CmdletBinding()]
    param ([guid]$Id)

    '{' + $Id.ToString().ToUpperInvariant() + '}'
}

# The first line: what ran, where, and how it ended.
$script:ResultTableHeader = {
    [CmdletBinding()]
    param ([string]$Verb, [string]$Path, [string]$Preposition, [object]$Result)

    # A requirements or seed result has no Server: it names none.
    $server = if ($null -eq $Result.PSObject.Properties['Server']) { $null } else { $Result.Server }
    $where = if ([string]::IsNullOrEmpty($server)) { $Path } else { "$Path $Preposition $server" }
    $outcome = $Result.Outcome

    if ($null -ne $Result.Refusal) {
        $outcome += " ($($Result.Refusal.Category))"
    }

    # A refusal before the path is known (a central store whose domain was never found) names none.
    if ([string]::IsNullOrEmpty($where)) {
        "${Verb}: $outcome, exit $($Result.ExitCode)"
    } else {
        "$Verb of ${where}: $outcome, exit $($Result.ExitCode)"
    }
}

# Registry.pol data, as its type reads it (MS-GPREG 2.2.1).
$script:ResultTableData = {
    [CmdletBinding()]
    param ([object]$Record)

    [byte[]]$data = $Record.Data

    switch ($Record.TypeName) {
        'REG_DWORD' {
            if ($data.Length -eq 4) { [string][System.BitConverter]::ToUInt32($data, 0) }
        }
        'REG_QWORD' {
            if ($data.Length -eq 8) { [string][System.BitConverter]::ToUInt64($data, 0) }
        }
        { $_ -in 'REG_SZ', 'REG_EXPAND_SZ', 'REG_MULTI_SZ' } {
            $text = [System.Text.Encoding]::Unicode.GetString($data)
            $strings = @($text.Split([char]0) | Where-Object -FilterScript { $_.Length -gt 0 })
            @($strings | ForEach-Object -Process { "'$_'" }) -join ', '
        }
    }
}

# One side of a drift item, in its part's short form.
$script:ResultTableValue = {
    [CmdletBinding()]
    param ([string]$Part, [object]$Value)

    if ($null -eq $Value) {
        $script:ResultTableNone
    } elseif ($Part -like 'permissions.*' -and $null -ne $Value.PSObject.Properties['Level']) {
        # A principal held only as custom entries has no level.
        $shown = @(if (-not [string]::IsNullOrEmpty($Value.Level)) { [string]$Value.Level })

        if ($Value.DenyApply) {
            $shown += 'deny apply'
        }

        if ($null -ne $Value.Custom) {
            $shown += 'custom'
        }

        $shown -join ', '
    } elseif ($Part -like '*.securityTemplate' -and $null -ne $Value.PSObject.Properties['Line']) {
        [string]$Value.Line.Raw
    } elseif ($Part -like '*.certificates' -and $null -ne $Value.PSObject.Properties['Thumbprint']) {
        # A certificate (project decision 118): its file when the definition names one, its subject,
        # and an EFS agent's owner and key container.
        $text = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$Value.Der).Subject

        if (-not [string]::IsNullOrEmpty($Value.File)) {
            $text = "$($Value.File) ($text)"
        }

        if ($null -ne $Value.Owner) {
            $owner = $Value.Owner.Name

            if ([string]::IsNullOrEmpty($owner)) {
                $owner = $Value.Owner.Sid
            }
            $text += ", owner $owner"
        }

        if ($null -ne $Value.KeyProvider) {
            $text += ", key container $($Value.KeyProvider.Container)"
        }

        # The Properties dialog's settings (decision 608), each when set, in write order.
        foreach ($setting in $script:CertificateDialog) {
            $shown = $null

            if ($null -ne $Value.PSObject.Properties[$setting.Field]) {
                $shown = $Value.PSObject.Properties[$setting.Field].Value
            }

            if ($null -eq $shown) {
                continue
            }

            $word = $setting.Field.Substring(0, 1).ToLowerInvariant() + $setting.Field.Substring(1)

            if ($shown -is [bool]) {
                $text += ", $word"
            } else {
                $text += ", $word $(@($shown) -join ', ')"
            }
        }

        $text
    } elseif ($Part -like '*.preferences.driveMaps' -and $null -ne $Value.PSObject.Properties['Action']) {
        # A preference drive map (PRD-0009): its action, letter, location and label, then its targets
        # by group and apply once, which two items that differ only there would otherwise hide.
        $letter = "$($Value.Letter):"

        if ($null -eq $Value.Letter) {
            $letter = "first from $($Value.FirstAvailableFrom):"
        }

        $text = "$($Value.Action) $letter"

        if ($null -ne $Value.Location) {
            $text += " $($Value.Location)"
        }

        $text = "$text '$($Value.Label)'"
        $target = $Value.PSObject.Properties['Target']

        if ($null -ne $target -and $null -ne $target.Value -and @($target.Value.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $target.Value)
        }

        if ($null -ne $Value.PSObject.Properties['ApplyOnce'] -and $Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.registry' -and $null -ne $Value.PSObject.Properties['ValueType']) {
        # A preference registry item (PRD-0010); its subject names the key and value. Its action,
        # type and data as declared, description, then its targets and apply once as a drive map's.
        $text = [string]$Value.Action

        if ($null -ne $Value.ValueType) {
            $text += " $($Value.ValueType) $(@($Value.ValueData) -join ', ')"
        } elseif ($null -eq $Value.ValueName) {
            $text += ' the key'
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.files' -and $null -ne $Value.PSObject.Properties['DeleteFiles']) {
        # A preference managed file (PRD-0011); its subject names the destination. Its action and
        # source, the attributes set, suppress errors, description, then targets and apply once.
        $text = [string]$Value.Action

        if ($null -ne $Value.SourceFiles) {
            $text += " from $($Value.SourceFiles)"
            $labels = [ordered]@{ ReadOnly = 'read-only'; Hidden = 'hidden'; Archive = 'archive' }
            $set = @(foreach ($name in $labels.Keys) {
                    if ($Value.$name) {
                        $labels[$name]
                    }
                })

            if ($set.Count -gt 0) {
                $text += ", $($set -join ' ')"
            }
        }

        if ($Value.SuppressErrors) {
            $text += ', suppress errors'
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.folders' -and $null -ne $Value.PSObject.Properties['Path']) {
        # A preference managed folder (PRD-0011); its subject names the path. Its action, the
        # attributes set, the delete options set, description, then targets and apply once.
        $labels = [ordered]@{
            ReadOnly                                       = 'read-only'
            Hidden                                         = 'hidden'
            Archive                                        = 'archive'
            DeleteThisFolderIfEmptied                      = 'delete this folder'
            RecursivelyDeleteAllSubfoldersIfEmptied        = 'delete subfolders'
            DeleteAllFilesInTheFolders                     = 'delete files'
            AllowDeletionOfReadOnlyFilesFolders            = 'allow read-only'
            IgnoreErrorsForFilesFoldersThatCannotBeDeleted = 'ignore errors'
        }
        $set = @(foreach ($name in $labels.Keys) {
                if ($Value.$name) {
                    $labels[$name]
                }
            })
        $text = [string]$Value.Action

        if ($set.Count -gt 0) {
            $text += ", $($set -join ', ')"
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.shortcuts' -and $null -ne $Value.PSObject.Properties['ShortcutPath']) {
        # A preference shortcut (PRD-0011); its subject names the shortcut path. Its action, url for a
        # URL, its target and arguments, then each field set: start in, keys, run, icon, comment,
        # description, targets and apply once.
        $text = [string]$Value.Action

        if ($Value.TargetType -ceq 'url') {
            $text += ' url'
        }

        if (-not [string]::IsNullOrEmpty($Value.TargetPath)) {
            $text += " to $($Value.TargetPath)"
        }

        if (-not [string]::IsNullOrEmpty($Value.Arguments)) {
            $text += " $($Value.Arguments)"
        }

        if (-not [string]::IsNullOrEmpty($Value.StartIn)) {
            $text += ", in $($Value.StartIn)"
        }

        if (-not [string]::IsNullOrEmpty($Value.ShortcutKey)) {
            $text += ", $($Value.ShortcutKey)"
        }

        if ($Value.Run -cin 'minimized', 'maximized') {
            $text += ", $($Value.Run)"
        }

        if (-not [string]::IsNullOrEmpty($Value.IconFilePath)) {
            $text += ", icon $($Value.IconFilePath),$($Value.IconIndex)"
        }

        if (-not [string]::IsNullOrEmpty($Value.Comment)) {
            $text += ", comment '$($Value.Comment)'"
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.scheduledTasks' -and $null -ne $Value.PSObject.Properties['Task']) {
        # A preference scheduled task (PRD-0012); its subject names the task. Its action and type,
        # who it runs as, how many triggers, each action's command, then description, targets and
        # apply once. A delete shows none of its task, which it does not state (project decision 188).
        $text = "$($Value.Action) $($Value.Type)"

        if ($Value.Action -cne 'delete') {
            $principal = $Value.Task['principal']
            $account = if ($principal.Contains('groupId')) { $principal['groupId'] } else { $principal['userId'] }
            $text += " as $account"

            if ($Value.Task.Contains('triggers')) {
                $count = @($Value.Task['triggers']).Count
                $text += ", $count trigger$(if ($count -ne 1) { 's' })"
            }

            foreach ($action in @($Value.Task['actions'])) {
                $text += ", runs $($action['execute'])"

                if ($action['arguments'].Length -gt 0) {
                    $text += " $($action['arguments'])"
                }
            }
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.localGroups' -and $null -ne $Value.PSObject.Properties['GroupSid']) {
        # A preference local group (PRD-0013); its subject names the group. Its action, a rename, the
        # group's description, each box ticked, the current user, each member added or removed, then
        # description, targets and apply once. A delete shows only its action (project decision 197).
        $text = [string]$Value.Action

        if ($null -ne $Value.Group) {
            $group = $Value.Group

            if ($group.Contains('renameTo') -and $group['renameTo'].Length -gt 0) {
                $text += " to $($group['renameTo'])"
            }

            if ($group['description'].Length -gt 0) {
                $text += ", description '$($group['description'])'"
            }

            if ($group['deleteAllMemberUsers']) {
                $text += ', delete all member users'
            }

            if ($group['deleteAllMemberGroups']) {
                $text += ', delete all member groups'
            }

            if ($group.Contains('currentUser') -and $group['currentUser'] -cne 'doNotConfigure') {
                $text += ", $($group['currentUser']) the current user"
            }

            foreach ($member in @($group['members'])) {
                $text += ", $($member['action']) $($member['principal']['name'])"
            }
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -like '*.preferences.localUsers' -and $null -ne $Value.PSObject.Properties['BuiltInAccount']) {
        # A preference local user (PRD-0013); its subject names the user. Its action, built-in, a
        # rename, its full name and description, each box ticked and its expiry, then description,
        # targets and apply once. A delete shows only its action (project decision 197).
        $text = [string]$Value.Action

        if ($Value.BuiltInAccount.Length -gt 0) {
            $text += ' built-in'
        }

        if ($null -ne $Value.User) {
            $user = $Value.User

            if ($user['renameTo'].Length -gt 0) {
                $text += " to $($user['renameTo'])"
            }

            if ($user['fullName'].Length -gt 0) {
                $text += ", full name '$($user['fullName'])'"
            }

            if ($user['description'].Length -gt 0) {
                $text += ", description '$($user['description'])'"
            }

            foreach ($name in $script:PreferenceLocalUserFlag.Keys) {
                if ($user[$name]) {
                    $text += ", $name"
                }
            }

            if ($user['accountExpires'] -cne 'never') {
                $text += ", expires $($user['accountExpires'])"
            }
        }

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif ($Part -eq 'computer.advancedAuditPolicy' -and $null -ne $Value.PSObject.Properties['Inclusion']) {
        # An audit subcategory (PRD-0020); its subject names it.
        [string]$Value.Inclusion
    } elseif ($Part -eq 'computer.advancedAuditPolicy' -and $null -ne $Value.PSObject.Properties['Rights']) {
        # A global audit entry; its subject names its list, principal and audit.
        @($Value.Rights) -join ', '
    } elseif ($Part -like '*.preferences.*' -and
        $Value.PSObject.TypeNames[0] -ceq 'GpoHammer.PreferenceSetting') {
        # A preference setting (decision 205); its subject names its kind and name. Its action, each
        # property as written (a map's fields dotted, as a power plan's), each list entry (a name and
        # value as name=value, any other in brackets), then description, targets and apply once.
        $shown = @(if ($null -ne $Value.Action) { [string]$Value.Action })
        $shown += @(foreach ($name in $Value.Property.Keys) {
                $one = $Value.Property[$name]

                if ($one -is [System.Collections.IDictionary]) {
                    foreach ($sub in $one.Keys) { "$name.$sub=$($one[$sub])" }
                } else {
                    "$name=$one"
                }
            })
        $entries = @(if ($null -ne $Value.List) { $Value.List })
        $shown += @(foreach ($entry in $entries) {
                $fields = @($entry.Keys)

                if ($fields.Count -eq 2 -and $fields -ccontains 'name' -and $fields -ccontains 'value') {
                    "$($entry['name'])=$($entry['value'])"
                } else {
                    '[' + (@(foreach ($field in $fields) { "$field=$($entry[$field])" }) -join ', ') + ']'
                }
            })
        $text = $shown -join ', '

        if ($null -ne $Value.Description) {
            $text += " '$($Value.Description)'"
        }

        if ($null -ne $Value.Target -and @($Value.Target.Item).Count -gt 0) {
            $text += ' for ' + (& $script:PreferenceTargetShown -ItemTarget $Value.Target)
        }

        if ($Value.ApplyOnce) {
            $text += ', once'
        }

        $text
    } elseif (($Part -like '*.registry' -or $Part -like '*.certificates') -and
        $null -ne $Value.PSObject.Properties['TypeName']) {
        $read = & $script:ResultTableData -Record $Value

        if ($null -eq $read) {
            $read = @([byte[]]$Value.Data | ForEach-Object -Process { $_.ToString('X2') }) -join ' '
        }

        "$($Value.TypeName) $read"
    } elseif ($Part -like 'user.folderRedirection.*' -and
        $Value.PSObject.TypeNames[0] -ceq 'GpoHammer.RedirectedFolder') {
        # A redirected folder (PRD-0016); its subject names the folder. Its setting, each target as
        # group: location and root path, then its three choices.
        $shown = @($Value.Setting)
        $shown += @(foreach ($target in $Value.RedirectionTarget) {
                $group = if ($null -ne $target.Name) { $target.Name } else { $target.Sid }
                $where = @(@($target.TargetFolderLocation, $target.RootPath) |
                        Where-Object -FilterScript { $null -ne $_ }) -join ' '
                "${group}: $where"
            })

        if ($null -ne $Value.GrantTheUserExclusiveRights) {
            $shown += "exclusive rights $($Value.GrantTheUserExclusiveRights.ToString().ToLowerInvariant())"
            $shown += "move contents $($Value.MoveTheContentsToTheNewLocation.ToString().ToLowerInvariant())"
            $shown += [string]$Value.PolicyRemoval
        }

        $shown -join ', '
    } elseif (($Part -like 'computer.firewall.*Rules' -and
            $Value.PSObject.TypeNames[0] -cin 'GpoHammer.FirewallRule', 'GpoHammer.ConnectionSecurityRule',
            'GpoHammer.MainModeRule') -or
        ($Part -like 'computer.applocker.*.rules' -and
        $Value.PSObject.TypeNames[0] -ceq 'GpoHammer.AppLockerRule')) {
        # A firewall rule (PRD-0017), a connection security rule (PRD-0018), a main mode rule
        # (decision 568) or an AppLocker rule (PRD-0023); its subject names it, and an AppLocker
        # rule's subject holds its id too. Each other word as declared, a list joined by commas, a
        # mapping (secure, a principal tab, a custom ICMP row, an authentication form, a tunnel, a
        # key exchange) as compact JSON.
        $wordText = {
            param ([object]$Word)

            if ($Word -is [System.Collections.IDictionary]) {
                ConvertTo-Json -InputObject $Word -Compress -Depth 6
            } else {
                "$Word"
            }
        }
        $shown = @(foreach ($key in $Value.Rule.Keys) {
                $word = $Value.Rule[$key]

                if ($key -ceq 'name' -or ($key -ceq 'id' -and $Part -like 'computer.applocker.*')) {
                    continue
                }

                if ($word -is [System.Collections.IList] -and $Part -like 'computer.applocker.*') {
                    # An AppLocker rule's hashes as one JSON array, its brackets kept for one hash too.
                    "$key=$(ConvertTo-Json -InputObject @($word) -Compress -Depth 6)"
                } elseif ($word -is [System.Collections.IList]) {
                    "$key=$(@(foreach ($entry in $word) { & $wordText -Word $entry }) -join ',')"
                } else {
                    "$key=$(& $wordText -Word $word)"
                }
            })

        $shown -join ', '
    } elseif ($Part -eq 'links' -and $Value -is [System.Collections.IDictionary]) {
        # A change to a link's flags alone carries no order (LinkOrder.ps1).
        $flags = @(if ($Value.Contains('order')) { "order $($Value['order'])" })
        $flags += if ($Value['enabled']) { 'enabled' } else { 'disabled' }

        if ($Value['noOverride']) {
            $flags += 'no override'
        }

        $flags -join ', '
    } elseif ($Part -eq 'links' -and $Value -ceq ' ') {
        # GPMC's empty gPLink (project decision 115 item 5), in the words apply's write uses.
        'a single space'
    } elseif ($Value -is [string] -or $Value.GetType().IsPrimitive) {
        [string]$Value
    } elseif ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary] -and
        @($Value | Where-Object -FilterScript { $_ -isnot [string] -and -not $_.GetType().IsPrimitive }).Count -eq
        0) {
        @($Value) -join ', '
    } else {
        $json = ConvertTo-Json -InputObject $Value -Compress -Depth 8 -WarningAction SilentlyContinue

        if ($json.Length -gt $script:ResultTableWidth) {
            $json = $json.Substring(0, $script:ResultTableWidth - 3) + '...'
        }

        $json
    }
}

# An ADMX element's value as New-AdmxElementValue normalises it: text in quotes, so an empty one
# shows; a boolean as YAML writes it; a list joined; an explicit-value list as its pairs.
$script:ResultTableElement = {
    [CmdletBinding()]
    param ([object]$Value)

    if ($null -eq $Value) {
        $script:ResultTableNone
    } elseif ($Value -is [bool]) {
        if ($Value) { 'true' } else { 'false' }
    } elseif ($Value -is [string]) {
        "'$Value'"
    } elseif ($Value -is [System.Collections.IDictionary]) {
        @(foreach ($pair in $Value.GetEnumerator()) { "'$($pair.Key)' = '$($pair.Value)'" }) -join ', '
    } elseif ($Value -is [System.Collections.IEnumerable]) {
        @($Value | ForEach-Object -Process { "'$_'" }) -join ', '
    } else {
        [string]$Value
    }
}

# An ADMX policy item's subject and values (decision 97 item 1): the GPMC path and the policy's
# name, both from its display text; then its state and every element by ID, in ADMX order. A
# Current that is a list of Registry.pol records (no whole policy in the live file, decision 543
# item 2) shows as 'not a whole policy', the declared elements, then each live record.
$script:ResultTablePolicy = {
    [CmdletBinding()]
    param ([object]$Current, [object]$Desired)

    $liveRecords = @()
    $policyHeld = $Current

    if ($Current -is [System.Array]) {
        $liveRecords = $Current
        $policyHeld = $null
    }

    $either = if ($null -eq $policyHeld) { $Desired } else { $policyHeld }
    $display = [string]$either.Display
    $last = $display.LastIndexOf($script:ResultTableAdmxSeparator, [StringComparison]::Ordinal)
    $path = $script:ResultTableAdmxRoot
    $name = $display

    if ($last -ge 0) {
        $path += $script:ResultTableAdmxSeparator + $display.Substring(0, $last)
        $name = $display.Substring($last + $script:ResultTableAdmxSeparator.Length)
    }

    $ids = [System.Collections.Generic.List[string]]::new()

    foreach ($side in @($policyHeld, $Desired) | Where-Object -FilterScript { $null -ne $_ }) {
        foreach ($id in $side.Element.Keys) {
            if (-not $ids.Contains($id)) {
                $ids.Add($id)
            }
        }
    }

    $state = @(foreach ($side in $policyHeld, $Desired) {
            if ($null -eq $side) { $script:ResultTableNone } else { [string]$side.State }
        })

    if ($liveRecords.Count -gt 0) {
        $state[0] = 'not a whole policy'
    }

    $values = @(
        & $script:ResultTablePair -Label 'state' -Old $state[0] -New $state[1]

        foreach ($id in $ids) {
            $element = @(foreach ($side in $policyHeld, $Desired) {
                    & $script:ResultTableElement -Value $(if ($null -ne $side) { $side.Element[$id] })
                })

            if ($liveRecords.Count -gt 0) {
                $element[0] = $element[1]
            }

            & $script:ResultTablePair -Label $id -Old $element[0] -New $element[1]
        }

        foreach ($record in $liveRecords) {
            $recordName = $record.Key

            if ($record.Value.Length -gt 0) {
                $recordName = "$($record.Key) : $($record.Value)"
            }

            "live record: $recordName $(& $script:ResultTableValue -Part 'computer.registry' -Value $record)"
        }
    )

    [pscustomobject]@{ Subject = @($path, $name); Value = $values }
}

# One item (decision 97 item 5): its head alone, its subject one step in, then its values, cleanup
# and note one step further, so every values line starts in one column.
$script:ResultTableItem = {
    [CmdletBinding()]
    param ([string]$Head, [string[]]$Subject, [string[]]$Value, [string]$Cleanup, [string]$Note)

    "$script:ResultTableIndent$Head"

    foreach ($line in $Subject) {
        "$script:ResultTableDetail$line"
    }

    foreach ($line in $Value) {
        "$script:ResultTableValues$line"
    }

    if (-not [string]::IsNullOrEmpty($Cleanup)) {
        "${script:ResultTableValues}cleanup: $Cleanup"
    }

    if (-not [string]::IsNullOrEmpty($Note)) {
        "${script:ResultTableValues}note: $Note"
    }
}

# The heading of a group: its kind as a tag, then the definition name.
$script:ResultTableHeading = {
    [CmdletBinding()]
    param ([object]$Item)

    "$(& $script:ResultTableTag -Text $Item.Kind) $($Item.Definition)"
}

# The groups of a list, by kind and definition, in the order each first appears.
$script:ResultTableGroup = {
    [CmdletBinding()]
    param ([object[]]$Item)

    $groups = [ordered]@{}

    foreach ($one in $Item) {
        $key = "$($one.Kind) $($one.Definition)"

        if (-not $groups.Contains($key)) {
            $groups[$key] = [System.Collections.Generic.List[object]]::new()
        }

        $groups[$key].Add($one)
    }

    $groups
}

# Each group of drift items (decision 97): a blank line and its heading, then each item: its action
# and part, its subject one step in unless it is the part, then its values. A link to a GPO no
# definition binds shows that GPO's display name beside its GUID.
# The public key editor's key-only records (decision 118 items 7, 8): the count each side holds, then
# the keys added and removed under SystemCertificates, not some thirty full key paths twice. Keys
# compare ignoring case, as Compare-Certificate's sets do.
$script:ResultTableKeyOnly = {
    [CmdletBinding()]
    param ([object]$HeldKey, [object]$WantedKey)

    $short = { param ([string]$Key) $Key -replace '^Software\\Policies\\Microsoft\\SystemCertificates\\', '' }
    $heldList = @(if ($null -ne $HeldKey) { $HeldKey })
    $wantedList = @(if ($null -ne $WantedKey) { $WantedKey })
    $added = @($wantedList | Where-Object -FilterScript { $_ -notin $heldList } |
            ForEach-Object -Process { & $short -Key $_ })
    $removed = @($heldList | Where-Object -FilterScript { $_ -notin $wantedList } |
            ForEach-Object -Process { & $short -Key $_ })
    $text = "$($heldList.Count) keys$script:ResultTableArrow$($wantedList.Count) keys"

    if ($added.Count -gt 0) {
        $text += "; adds $($added -join ', ')"
    }

    if ($removed.Count -gt 0) {
        $text += "; removes $($removed -join ', ')"
    }
    $text
}

$script:ResultTableDrift = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Grouped, [hashtable]$DisplayName)

    foreach ($group in $Grouped.Values) {
        ''
        & $script:ResultTableHeading -Item $group[0]

        foreach ($one in $group) {
            $subject = @(if ($one.Subject -cne $one.Part) { $one.Subject })
            $value = @()

            if ($one.Kind -eq 'link-order' -and $DisplayName.ContainsKey($one.Subject)) {
                $subject = @("$($one.Subject) ($($DisplayName[$one.Subject]))")
            }

            if ($one.Part -like '*.policies') {
                $policy = & $script:ResultTablePolicy -Current $one.Current -Desired $one.Desired
                $subject = $policy.Subject
                $value = $policy.Value
            } elseif ($one.Part -like '*.certificates' -and $one.Subject -ceq 'key-only records') {
                $value = @(& $script:ResultTableKeyOnly -HeldKey $one.Current -WantedKey $one.Desired)
            } elseif (-not (($one.Part -eq '(gpo)' -and $one.Action -in 'Add', 'Unbind') -or
                    ($one.Part -in '(gpo)', '(wmi-filter)' -and $one.Action -eq 'Remove'))) {
                $current = & $script:ResultTableValue -Part $one.Part -Value $one.Current
                $desired = & $script:ResultTableValue -Part $one.Part -Value $one.Desired

                # Decision 297 item 12: an AppLocker rule's words leave its name out, so a pure rename
                # shows the name on both sides rather than the same words twice.
                if ($current -ceq $desired -and $one.Part -like 'computer.applocker.*.rules' -and
                    $null -ne $one.Current -and $null -ne $one.Desired) {
                    $current = (@("name=$($one.Current.Rule['name'])") + @($current | Where-Object -FilterScript {
                                $_ -cne '' })) -join ', '
                    $desired = (@("name=$($one.Desired.Rule['name'])") + @($desired | Where-Object -FilterScript {
                                $_ -cne '' })) -join ', '
                }
                $value = @("$current$script:ResultTableArrow$desired")
            }

            $itemArgs = @{
                Head    = "$(& $script:ResultTableTag -Text $one.Action) $($one.Part)"
                Subject = $subject
                Value   = $value
                Cleanup = $one.Cleanup
                Note    = $one.Note
            }
            & $script:ResultTableItem @itemArgs
        }
    }
}

# Text wrapped at the table's width on spaces, each line after the first indented 4 more.
$script:ResultTableWrap = {
    [CmdletBinding()]
    param ([string]$Text)

    $line = ''

    foreach ($word in $Text.Split(' ')) {
        $isFirstWord = $line.Length -eq 0 -or $line.Trim().Length -eq 0

        if (-not $isFirstWord -and $line.Length + 1 + $word.Length -gt $script:ResultTableWidth) {
            $line
            $line = $script:ResultTableIndent + $word
        } elseif ($isFirstWord) {
            $line += $word
        } else {
            $line += ' ' + $word
        }
    }

    $line
}

# A mirror result's table (PRD-0038): the header, what changed in policy/, the GPOs the account cannot read
# and the notes. A refused result is its header alone.
$script:ResultTableMirror = {
    [CmdletBinding()]
    param ([object]$Result)

    $headerArgs = @{ Verb = 'Mirror'; Path = $Result.Path; Preposition = 'from'; Result = $Result }
    & $script:ResultTableHeader @headerArgs

    if ($null -eq $Result.Refusal) {
        $written = @($Result.Written)
        $removed = @($Result.Removed)
        $files = & $script:ResultTableCount -Count $written.Count -Noun 'file'
        $counts = "  $files written, $($removed.Count) removed"

        if ($Result.PushOutcome -cne 'NotGitPush') {
            $counts += "; push: $($Result.PushOutcome)"
        }

        $counts

        if ($written.Count + $removed.Count -gt 0) {
            ''
            'Files changed in policy/'

            foreach ($action in @(@('Written', $written), @('Removed', $removed))) {
                foreach ($file in $action[1]) {
                    $relative = [System.IO.Path]::GetRelativePath($Result.Path, $file) -replace '\\', '/'
                    "$script:ResultTableIndent$(& $script:ResultTableTag -Text $action[0]) $relative"
                }
            }
        }

        $unreadable = @($Result.Unreadable)

        if ($unreadable.Count -gt 0) {
            ''
            "GPOs the account cannot read: $($unreadable.Count)"

            foreach ($one in $unreadable) {
                "$script:ResultTableIndent$(& $script:ResultTableBraced -Id $one.Id)  $($one.DistinguishedName)"

                if ([string]::IsNullOrEmpty($one.Definition)) {
                    "${script:ResultTableDetail}policy/ holds no definition for it"
                } else {
                    "${script:ResultTableDetail}policy/ keeps the definition '$($one.Definition)'"
                }
            }
        }

        $notes = @($Result.Note)

        if ($notes.Count -gt 0) {
            ''
            'Notes'

            foreach ($one in $notes) {
                "$script:ResultTableIndent$one"
            }
        }
    }
}

# A requirements result's table (decision 581): the header, a count by state, then each requirement with
# the file that names it. A refused result is its header alone.
$script:ResultTableRequirement = {
    [CmdletBinding()]
    param ([object]$Result)

    & $script:ResultTableHeader -Verb 'Requirements' -Path $Result.Path -Preposition 'from' -Result $Result

    if ($null -eq $Result.Refusal) {
        $items = @($Result.Requirement)
        $present = @($items | Where-Object -Property State -CEQ -Value 'Present').Count
        $creatable = @($items | Where-Object -Property State -CEQ -Value 'Creatable').Count
        $missing = @($items | Where-Object -Property State -CEQ -Value 'NotCreatable').Count
        $noun = & $script:ResultTableCount -Count $items.Count -Noun 'requirement'
        "  ${noun}: $present present, $creatable creatable, $missing not creatable"

        if ($items.Count -gt 0) {
            ''
        }

        foreach ($item in $items) {
            $state = & $script:ResultTableTag -Text ($item.State -creplace '(?<=[a-z])(?=[A-Z])', '-')
            "$script:ResultTableIndent$state $($item.Kind) $($item.Name)"
            "${script:ResultTableDetail}named by $($item.NamedBy)"
        }
    }
}

# A central store result's table (decision 591): the header, a count, then each file written by its path in
# the store. A refused result is its header alone.
$script:ResultTableCentralStore = {
    [CmdletBinding()]
    param ([object]$Result)

    & $script:ResultTableHeader -Verb 'Central store' -Path $Result.Path -Preposition 'on' -Result $Result

    $written = @($Result.File)

    if ($null -eq $Result.Refusal) {
        if ($written.Count -eq 0) {
            '  nothing to add'
        } else {
            '  ' + (& $script:ResultTableCount -Count $written.Count -Noun 'file') + ' written'
            ''
            'Files written in the central store'

            foreach ($file in $written) {
                $relative = [System.IO.Path]::GetRelativePath($Result.Path, $file.Path) -replace '\\', '/'
                $kind = & $script:ResultTableTag -Text $file.Kind
                "$script:ResultTableIndent$kind $relative"
            }
        }
    }
}

# A seed result's table (decision 582): the header, a count, the GPOs seeded and the files written; or, for
# a refusal, the header and each failure.
$script:ResultTableSeed = {
    [CmdletBinding()]
    param ([object]$Result)

    & $script:ResultTableHeader -Verb 'Seed' -Path $Result.Path -Preposition 'from' -Result $Result

    $held = @($Result.Gpo)
    $gpos = & $script:ResultTableCount -Count $held.Count -Noun 'GPO'

    if ($Result.Outcome -ceq 'Seeded') {
        $written = @($Result.Files)
        $files = & $script:ResultTableCount -Count $written.Count -Noun 'file'
        "  $gpos seeded, $files written"
    } elseif ($Result.Outcome -ceq 'AlreadySeeded') {
        "  already seeded: $gpos"
    }

    if ($held.Count -gt 0) {
        ''
        'GPOs seeded'

        foreach ($one in $held) {
            "$script:ResultTableIndent$($one.Blueprint) -> $($one.Definition)"
        }
    }

    if (@($Result.Files).Count -gt 0) {
        ''
        'Files written in policy/'

        foreach ($file in @($Result.Files)) {
            $relative = [System.IO.Path]::GetRelativePath($Result.Path, $file.Path) -replace '\\', '/'
            $kind = & $script:ResultTableTag -Text ($file.Kind -creplace '(?<=[a-z])(?=[A-Z])', '-')
            "$script:ResultTableIndent$kind $relative"
        }
    }

    # Decision 589: the links a seeded scope held and keeps, then what apply will remove.
    $kept = @($Result.Kept)

    if ($kept.Count -gt 0) {
        ''
        "Links kept: $($kept.Count)"

        foreach ($one in $kept) {
            $marks = @(if ($one.Enabled) { 'enabled' } else { 'disabled' })
            $marks += @(if ($one.NoOverride) { 'enforced' })
            "$script:ResultTableIndent$($one.Scope): $($one.Gpo) ($($marks -join ', '))"
        }
    }

    $cleanups = @($Result.Cleanup)

    if ($cleanups.Count -gt 0) {
        ''
        "Cleanup: $($cleanups.Count)"

        foreach ($one in $cleanups) {
            "$script:ResultTableIndent$($one.Subject): $($one.Reason)"
        }
    }

    $failures = @($Result.Failures)

    if ($failures.Count -gt 0) {
        ''
        "Failures: $($failures.Count)"

        foreach ($one in $failures) {
            $lead = if ([string]::IsNullOrEmpty($one.Entry)) { '' } else { "$($one.Entry): " }
            "$script:ResultTableIndent$lead$($one.Reason)"
        }
    }
}

# A validation result's table (decision 391).
$script:ResultTableValidation = {
    [CmdletBinding()]
    param ([object]$Result)

    $outcome = $Result.Outcome

    if ($null -ne $Result.Refusal) {
        $outcome += " ($($Result.Refusal.Category))"
    }

    "Validate of $($Result.Path): $outcome, exit $($Result.ExitCode)"

    if ($null -eq $Result.Refusal) {
        $errors = @($Result.Error)
        $files = @($errors | ForEach-Object -Process { $_.File } | Select-Object -Unique)
        $store = 'no central store'

        if ($Result.CentralStore.From -ne 'None') {
            $store = "central store $($Result.CentralStore.Path) ($($Result.CentralStore.From))"
        }

        # Project decision 408 item 10: null when the settings file was missing or bad.
        if ($null -ne $Result.WorkingMode) {
            $store += "; working mode $($Result.WorkingMode), re-applied after $($Result.ReapplyInterval)"
        }

        $errorCount = & $script:ResultTableCount -Count $errors.Count -Noun 'error'
        "  $errorCount in $(& $script:ResultTableCount -Count $files.Count -Noun 'file'); $store"

        if ($errors.Count -gt 0) {
            ''
        }

        foreach ($one in $errors) {
            $place = $one.File

            foreach ($at in $one.Line, $one.Column) {
                if ($null -ne $at) {
                    $place += ":$at"
                }
            }

            $rule = if ([string]::IsNullOrEmpty($one.RuleId)) { '' } else { "[$($one.RuleId)] " }
            & $script:ResultTableWrap -Text "$place  $rule$($one.Message)"
        }

        $nouns = [ordered]@{
            principal  = 'principal'
            scope      = 'scope'
            boundGuid  = 'bound GUID'
            admxPolicy = 'ADMX policy'
        }
        $left = @(foreach ($kind in $nouns.Keys) {
                foreach ($one in @($Result.LeftToPlan | Where-Object -Property Kind -CEQ -Value $kind)) {
                    $noun = $nouns[$kind]
                    $counted = & $script:ResultTableCount -Count $one.Count -Noun $noun

                    if ($kind -ceq 'admxPolicy' -and $one.Count -ne 1) {
                        $counted = "$($one.Count) ADMX policies"
                    }

                    $counted
                }
            })

        if ($left.Count -gt 0) {
            ''
            "Left to plan: $($left -join ', ')"
        }
    }
}


function ConvertTo-ResultTable {
    <#
        .SYNOPSIS
            Renders a run, import, mirror, requirements, seed or validation result as the shipped
            script's table.

        .DESCRIPTION
            Emits the table as strings, one per line. For a run result:
              1. the header: mode, path, server, outcome and exit code; then the counts of drift
                 items, the definitions they are in, the GPOs not in policy/ and the bindings
                 matched by name; and, when there are any, one line counting the empty content
                 files and the GPOs holding them, which apply deletes but are not drift;
              2. each definition with drift, headed by its kind in brackets and its name ([GPO]
                 prd-a), in the run's order. Each item is its action in brackets and its part
                 ([CHANGE] status) alone; its subject one step in, unless the subject is the part;
                 then, one step further, its current and desired values in its part's short form,
                 its cleanup reason and its note. A GPO apply would create has
                 no values line. An ADMX policy's subject is its GPMC path
                 and name, and its values its state and every element by ID, old and new on one
                 line or one value when unchanged. A link to a GPO no definition binds shows that
                 GPO's display name beside its GUID;
              3. "Not in policy/": each GPO no definition binds, by display name and GUID, with the
                 link orders that link it and the drift item's note;
              4. "Matched by name, not yet bound": each binding matched by name, with the name it
                 matched and its GUID.
            For an import result: the header, with the files written by kind and the cleanups, then
            the cleanups grouped by definition in the same layout, with no action.
            For a mirror result: the header; a line counting the files written and removed, and
            for a git-push mirror its push outcome; each file changed, by its path in policy/; each
            GPO the account cannot read with the definition kept for it; then the notes. A refused
            result is its header alone.
            For a requirements result: the header; a line counting the requirements by state; each
            requirement by its state, kind and name, with the file that names it. A refused result
            is its header alone.
            For a seed result: the header; a line counting the GPOs seeded and the files written
            (or the GPOs of a folder already seeded); each GPO as blueprint -> definition; each file
            written by its kind and its path in policy/; and, for a refusal, each failure.
            For a validation result: the header; a line counting the errors and
            their files and naming the central store copy; each error compiler style,
            File:Line:Column, [RuleId] when it has one, and its message, wrapped with a 4-space
            indent; then "Left to plan" with counts by kind. A refused result is its header alone.
            Empty sections are left out.

        .PARAMETER RunResult
            A GpoHammer.RunResult, from Invoke-GpoHammer.

        .PARAMETER ImportResult
            A GpoHammer.ImportResult, from Import-DeclarationSet or Import-ScopesFile.

        .PARAMETER MirrorResult
            A GpoHammer.MirrorResult, from Invoke-Mirror.

        .PARAMETER RequirementResult
            A GpoHammer.RequirementResult, from Get-Requirement.

        .PARAMETER SeedResult
            A GpoHammer.SeedResult, from Invoke-Seed.

        .PARAMETER CentralStoreResult
            A GpoHammer.CentralStoreResult, from Set-CentralStore.

        .PARAMETER ValidationResult
            A GpoHammer.ValidationResult, from Invoke-GpoHammer -Mode Validate.

        .EXAMPLE
            ConvertTo-ResultTable -RunResult (Invoke-GpoHammer -Mode Plan -Path $policy)

            Returns the plan's table, line by line.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Run')]
    [OutputType([string])]
    param (
        # A run result.
        [Parameter(Mandatory, ParameterSetName = 'Run')]
        [PSTypeName('GpoHammer.RunResult')]
        [object]$RunResult,

        # An import result.
        [Parameter(Mandatory, ParameterSetName = 'Import')]
        [PSTypeName('GpoHammer.ImportResult')]
        [object]$ImportResult,

        # A mirror result.
        [Parameter(Mandatory, ParameterSetName = 'Mirror')]
        [PSTypeName('GpoHammer.MirrorResult')]
        [object]$MirrorResult,

        # A requirements result.
        [Parameter(Mandatory, ParameterSetName = 'Requirement')]
        [PSTypeName('GpoHammer.RequirementResult')]
        [object]$RequirementResult,

        # A seed result.
        [Parameter(Mandatory, ParameterSetName = 'Seed')]
        [PSTypeName('GpoHammer.SeedResult')]
        [object]$SeedResult,

        # A central store result.
        [Parameter(Mandatory, ParameterSetName = 'CentralStore')]
        [PSTypeName('GpoHammer.CentralStoreResult')]
        [object]$CentralStoreResult,

        # A validation result.
        [Parameter(Mandatory, ParameterSetName = 'Validate')]
        [PSTypeName('GpoHammer.ValidationResult')]
        [object]$ValidationResult
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Run') {
            $unbound = @($RunResult.Drift | Where-Object -Property Action -EQ -Value 'Import')
            $managed = @($RunResult.Drift | Where-Object -Property Action -NE -Value 'Import')
            $matched = @($RunResult.Binding | Where-Object -Property Source -EQ -Value 'Name')
            $groups = & $script:ResultTableGroup -Item $managed
            $displayName = @{}

            foreach ($one in $unbound) {
                $displayName[$one.Definition] = $one.Subject
            }

            $headerArgs = @{
                Verb        = $RunResult.Mode
                Path        = $RunResult.Path
                Preposition = 'on'
                Result      = $RunResult
            }
            & $script:ResultTableHeader @headerArgs

            # Decision 408 item 10: the working mode, and for apply the gate it passed.
            if ($null -ne $RunResult.WorkingMode -or $null -ne $RunResult.CleanTreeGate) {
                $how = @(
                    if ($null -ne $RunResult.WorkingMode) {
                        "working mode $($RunResult.WorkingMode), re-applied after $($RunResult.ReapplyInterval)"
                    }
                    if ($null -ne $RunResult.CleanTreeGate) { "clean-tree gate $($RunResult.CleanTreeGate)" }
                )
                '  ' + ($how -join '; ')
            }
        }

        if ($PSCmdlet.ParameterSetName -eq 'Run' -and $null -eq $RunResult.Refusal) {
            $counts = @(
                "$(& $script:ResultTableCount -Count $managed.Count -Noun 'drift item') in " +
                "$(& $script:ResultTableCount -Count $groups.Count -Noun 'definition')"
                "$(& $script:ResultTableCount -Count $unbound.Count -Noun 'GPO') not in policy/"
                "$(& $script:ResultTableCount -Count $matched.Count -Noun 'binding') matched by name"
            )
            '  ' + ($counts -join '; ')
            $empty = @($RunResult.EmptyContentFile)

            # Decision 102: one line, as they are not drift.
            if ($empty.Count -gt 0) {
                $holding = @($empty | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)
                "  $(& $script:ResultTableCount -Count $empty.Count -Noun 'empty content file') in " +
                "$(& $script:ResultTableCount -Count $holding.Count -Noun 'GPO'), which apply deletes; not drift"
            }

            if ($RunResult.Mode -eq 'Apply') {
                $remaining = @($RunResult.Remaining | Where-Object -Property Action -NE -Value 'Import')
                $left = & $script:ResultTableCount -Count $remaining.Count -Noun 'drift item'
                "  $(& $script:ResultTableCount -Count @($RunResult.Write).Count -Noun 'write'); $left left after"
            }

            & $script:ResultTableDrift -Grouped $groups -DisplayName $displayName

            if ($unbound.Count -gt 0) {
                ''
                'Not in policy/: GPOs no definition binds; apply never touches them'

                foreach ($one in $unbound) {
                    $linking = @($managed | Where-Object -FilterScript {
                            $_.Kind -eq 'link-order' -and $_.Subject -eq $one.Definition
                        } | ForEach-Object -Process { $_.Definition } | Select-Object -Unique)

                    "$script:ResultTableIndent$($one.Subject)  $($one.Definition)"

                    if ($linking.Count -eq 0) {
                        "${script:ResultTableDetail}linked in no managed scope"
                    } else {
                        "${script:ResultTableDetail}linked in: $($linking -join ', ')"
                    }

                    "$script:ResultTableDetail$($one.Note)"
                }
            }

            if ($matched.Count -gt 0) {
                ''
                'Matched by name, not yet bound: apply takes over these existing GPOs and records them in ' +
                'bindings.yaml'

                foreach ($one in $matched) {
                    $braced = & $script:ResultTableBraced -Id $one.Id
                    $heading = & $script:ResultTableHeading -Item $one
                    "$script:ResultTableIndent$heading$script:ResultTableArrow'$($one.Name)'  $braced"
                }
            }

            # Decision 572 item 8: the summary on every run, then each reference; references are not drift.
            $referenceRow = @(& $script:ResultTableReferenceRow -Result $RunResult)
            ''
            & $script:ResultTableReferenceSummary -Row $referenceRow

            if ($referenceRow.Count -gt 0) {
                foreach ($one in $referenceRow) {
                    $lines = @(& $script:ResultTableReferenceLine -Row $one)
                    "$script:ResultTableIndent$($lines[0])"

                    foreach ($line in $lines[1..($lines.Count - 1)]) {
                        "$script:ResultTableDetail$line"
                    }
                }
            }
        }

        if ($PSCmdlet.ParameterSetName -eq 'Run' -and @($RunResult.Note).Count -gt 0) {
            # Decision 393: a stale central store copy, which is not drift.
            ''
            'Check before apply'

            foreach ($one in @($RunResult.Note)) {
                "$script:ResultTableIndent$one"
            }
        }

        # Decision 105: what apply wrote, in order, then what the re-compare still found.
        if ($PSCmdlet.ParameterSetName -eq 'Run' -and $RunResult.Mode -eq 'Apply') {
            $writes = @($RunResult.Write)

            if ($writes.Count -gt 0) {
                ''
                'Written, in order'

                foreach ($group in (& $script:ResultTableGroup -Item $writes).Values) {
                    "$script:ResultTableIndent$(& $script:ResultTableHeading -Item $group[0])"

                    foreach ($one in $group) {
                        $current = & $script:ResultTableValue -Part $one.Target -Value $one.Current
                        $desired = & $script:ResultTableValue -Part $one.Target -Value $one.Desired
                        "$script:ResultTableDetail$(& $script:ResultTableTag -Text $one.Action) $($one.Target)"
                        "$script:ResultTableValues$current$script:ResultTableArrow$desired"
                    }
                }
            }

            $remaining = @($RunResult.Remaining | Where-Object -Property Action -NE -Value 'Import')

            if ($remaining.Count -gt 0) {
                ''
                'Left after apply: the re-compare still finds these'
                & $script:ResultTableDrift -Grouped (& $script:ResultTableGroup -Item $remaining) -DisplayName @{}
            }
        }

        if ($PSCmdlet.ParameterSetName -eq 'Import') {
            $headerArgs = @{
                Verb        = 'Import'
                Path        = $ImportResult.Path
                Preposition = 'from'
                Result      = $ImportResult
            }
            & $script:ResultTableHeader @headerArgs
        }

        if ($PSCmdlet.ParameterSetName -eq 'Import' -and $null -eq $ImportResult.Refusal) {
            $groups = & $script:ResultTableGroup -Item @($ImportResult.Cleanup)
            $files = & $script:ResultTableCount -Count @($ImportResult.File).Count -Noun 'file'
            $cleanups = & $script:ResultTableCount -Count @($ImportResult.Cleanup).Count -Noun 'cleanup'
            $definitions = & $script:ResultTableCount -Count $groups.Count -Noun 'definition'

            if ($ImportResult.Mode -eq 'Scopes') {
                # The scopes sync (PRD-0033): each file, by its path in policy/, under a count per action.
                $byAction = @(foreach ($action in 'Written', 'Edited', 'Renamed', 'Removed') {
                        $acted = @($ImportResult.File | Where-Object -Property Action -EQ -Value $action)
                        $actionCount = $acted.Count
                        "$actionCount $($action.ToLowerInvariant())"
                    })
                "  ${files}: $($byAction -join ', ')"

                if (@($ImportResult.File).Count -gt 0) {
                    ''
                    'Files changed in policy/'
                }

                foreach ($one in $ImportResult.File) {
                    $relative = [System.IO.Path]::GetRelativePath($ImportResult.Path, $one.Path) -replace '\\', '/'
                    "$script:ResultTableIndent$(& $script:ResultTableTag -Text $one.Action) $relative"
                }
            } elseif ($ImportResult.Mode -eq 'Gpo') {
                # One GPO's import: each file, by its path in policy/ (decision 81).
                $written = @($ImportResult.File | Where-Object -Property Action -EQ -Value 'Written').Count
                $edited = @($ImportResult.File).Count - $written
                "  ${files}: $written written, $edited edited; $cleanups in $definitions"
                ''
                'Files written or edited in policy/'

                foreach ($one in $ImportResult.File) {
                    $relative = [System.IO.Path]::GetRelativePath($ImportResult.Path, $one.Path) -replace '\\', '/'
                    "$script:ResultTableIndent$(& $script:ResultTableTag -Text $one.Action) $relative"
                }
            } else {
                $byKind = @(foreach ($kind in 'gpo', 'wmi-filter', 'link-order') {
                        "$(@($ImportResult.File | Where-Object -Property Kind -EQ -Value $kind).Count) $kind"
                    })
                # Certificate files (project decision 118), then script files (PRD-0014), only when there
                # are any.
                foreach ($stored in 'certificate', 'script') {
                    $storedCount = @($ImportResult.File | Where-Object -Property Kind -EQ -Value $stored).Count

                    if ($storedCount -gt 0) {
                        $byKind += "$storedCount $stored"
                    }
                }

                if (@($ImportResult.File | Where-Object -Property Kind -EQ -Value 'bindings').Count -gt 0) {
                    $byKind += 'bindings.yaml'
                }

                if (@($ImportResult.File | Where-Object -Property Kind -EQ -Value 'scopes').Count -gt 0) {
                    $byKind += 'scopes.yaml'
                }

                # Decision 408 item 6: the settings file an import wrote.
                if (@($ImportResult.File | Where-Object -Property Kind -EQ -Value 'settings').Count -gt 0) {
                    $byKind += 'gpohammer.yaml'
                }

                "  $files written: $($byKind -join ', '); $cleanups in $definitions"
            }

            foreach ($group in $groups.Values) {
                ''
                & $script:ResultTableHeading -Item $group[0]

                foreach ($one in $group) {
                    & $script:ResultTableItem -Head $one.Part -Subject $one.Subject -Cleanup $one.Reason
                }
            }

            $notes = @($ImportResult.Note)

            if ($notes.Count -gt 0) {
                ''
                'Check before apply'

                foreach ($one in $notes) {
                    "$script:ResultTableIndent$one"
                }
            }
        }

        if ($PSCmdlet.ParameterSetName -eq 'Mirror') {
            & $script:ResultTableMirror -Result $MirrorResult
        }

        if ($PSCmdlet.ParameterSetName -eq 'Requirement') {
            & $script:ResultTableRequirement -Result $RequirementResult
        }

        if ($PSCmdlet.ParameterSetName -eq 'Seed') {
            & $script:ResultTableSeed -Result $SeedResult
        }

        if ($PSCmdlet.ParameterSetName -eq 'CentralStore') {
            & $script:ResultTableCentralStore -Result $CentralStoreResult
        }

        if ($PSCmdlet.ParameterSetName -eq 'Validate') {
            & $script:ResultTableValidation -Result $ValidationResult
        }
    }
}
