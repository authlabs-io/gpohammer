# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The mirror run - decision 505 items 3 to 5, PRD-0038 key decisions 3 to 5; ADR-0006 rules 3, 3b and 7.
#
# A mirror's policy/ is a copy of the domain: each run reads the whole domain, skipping any GPO the
# account cannot read, writes it into a new scratch folder from the library pieces (not through
# Import-DeclarationSet, which refuses an unreadable GPO), carries each skipped GPO's last definition
# over from policy/, and then makes every file under policy/ but the settings file match the scratch
# folder. It holds the apply lock for the whole run, so two runs never overlap. Like the import it
# never calls exit and returns a refusal on its result.

# ADR-0006 rule 7: each outcome's exit code.
$script:MirrorExitCode = @{
    Mirrored = 0
    Refused  = 4
}

$script:MirrorRoleAdr = 'docs/adr/0006-output-and-errors.md'
$script:MirrorIdentityAdr = 'docs/adr/0004-gpo-identity.md'
$script:MirrorFix = 'grant Domain Computers, or this computer, Read on it'

# Where the run's scratch folder is made; a spec points it into TestDrive.
$script:MirrorScratchRoot = {
    [CmdletBinding()]
    param ()
    [System.IO.Path]::GetTempPath()
}

# A GUID as AD spells it in a DN: braced, upper case.
$script:MirrorBraced = {
    [CmdletBinding()]
    param ([guid]$Id)

    '{' + $Id.ToString().ToUpperInvariant() + '}'
}

# PRD-0038 key decision 4: each skipped GPO that policy/ binds to a definition it still holds, its ID to
# that definition name. A binding whose definition is gone (an orphan's) holds nothing to keep.
$script:MirrorHeld = {
    [CmdletBinding()]
    param ([object]$DeclarationSet, [object[]]$Unreadable)

    $byId = @{}

    foreach ($pair in $DeclarationSet.Bindings.Gpo.GetEnumerator()) {
        if ($DeclarationSet.Gpo.ContainsKey($pair.Key)) {
            $byId[[guid]$pair.Value] = [string]$pair.Key
        }
    }

    $keptById = @{}

    foreach ($skipped in $Unreadable) {
        if ($byId.ContainsKey([guid]$skipped.Id)) {
            $keptById[[guid]$skipped.Id] = $byId[[guid]$skipped.Id]
        }
    }

    $keptById
}

# Copies one file a kept definition needs from policy/ into the scratch folder. A file the domain's set
# already holds is left when its bytes are the same, and refused when they differ, as the kept definition
# would then name the other file.
$script:MirrorCarryFile = {
    [CmdletBinding()]
    param ([string]$From, [string]$Scratch, [string]$Relative, [guid]$Id, [string]$Definition)

    $to = Join-Path -Path $Scratch -ChildPath $Relative

    if (Test-Path -LiteralPath $to -PathType Leaf) {
        $same = [System.Linq.Enumerable]::SequenceEqual(
            [byte[]][System.IO.File]::ReadAllBytes($From), [byte[]][System.IO.File]::ReadAllBytes($to))

        if (-not $same) {
            $text = "GPO '$(& $script:MirrorBraced -Id $Id)' could not be read and keeps its definition " +
            "'$Definition', but the domain's set holds another file $Relative; rename one in GPMC, or " +
            $script:MirrorFix
            throw [GpoHammerException]::new($text, 'Precondition', $script:MirrorIdentityAdr)
        }
    } else {
        $null = New-Item -ItemType Directory -Path (Split-Path -Path $to -Parent) -Force
        Copy-Item -LiteralPath $From -Destination $to -Force
    }
}

# Carries each kept definition into the scratch folder: its file, every certificate and script file it
# names, and its binding, the bindings file rewritten whole through its writer. A definition name the
# domain's set now gives a GPO it read is refused, as the links would name the wrong GPO.
$script:MirrorCarry = {
    [CmdletBinding()]
    param ([object]$DeclarationSet, [hashtable]$Kept, [object]$Content, [string]$Scratch, [hashtable]$As = @{})

    $gpoFolder = $script:DeclarationSetKind['gpo'].Folder
    $boundGpo = [System.Collections.Generic.Dictionary[string, guid]]::new([System.StringComparer]::Ordinal)

    foreach ($pair in $Content.GpoBinding.GetEnumerator()) {
        $boundGpo.Add($pair.Key, [guid]$pair.Value)
    }

    foreach ($pair in $Kept.GetEnumerator()) {
        $heldName = [string]$pair.Value
        $declaration = $DeclarationSet.Gpo[$heldName]
        # Decision 572 item 9: a definition kept for a GPO now refused goes under the name the domain's
        # reference for it takes, so the link orders that name it still do.
        $keptName = if ($As.ContainsKey($pair.Key)) { [string]$As[$pair.Key] } else { $heldName }
        $relative = Join-Path -Path $gpoFolder -ChildPath "$keptName.yaml"

        if ($boundGpo.ContainsKey($keptName)) {
            $text = "GPO '$(& $script:MirrorBraced -Id $pair.Key)' could not be read and keeps its definition " +
            "'$keptName', but a GPO read from the domain now has that definition name; rename one in GPMC, " +
            "or $script:MirrorFix"
            throw [GpoHammerException]::new($text, 'Precondition', $script:MirrorIdentityAdr)
        }

        $fileArgs = @{ Scratch = $Scratch; Id = $pair.Key; Definition = $heldName }
        & $script:MirrorCarryFile @fileArgs -From $declaration.Path -Relative $relative
        $policyRoot = $DeclarationSet.Path
        $named = @(
            foreach ($use in @(& $script:DeclarationSetCertificateUse -Content $declaration.Content)) {
                Join-Path -Path $script:DeclarationSetCertificates -ChildPath $use.File
            }

            foreach ($use in @(& $script:DeclarationSetScriptUse -Content $declaration.Content)) {
                Join-Path -Path $script:DeclarationSetScripts -ChildPath $use.File
            }
        )

        foreach ($namedFile in $named) {
            $from = Join-Path -Path $policyRoot -ChildPath $namedFile
            & $script:MirrorCarryFile @fileArgs -From $from -Relative $namedFile
        }

        $boundGpo.Add($keptName, [guid]$pair.Key)
    }

    $bindingsArgs = @{
        Path      = Join-Path -Path $Scratch -ChildPath $script:DeclarationSetBindings
        Gpo       = $boundGpo
        WmiFilter = $Content.WmiFilterBinding
    }
    $null = Set-BindingsFile @bindingsArgs -Confirm:$false
}

# Decision 572 item 9: what policy/ holds of each GPO it binds to a definition it still holds, by the GPO's
# ID: the definition name, its kind (full, refused or chosen) and a chosen one's note. An orphan's binding
# holds nothing. Null for a policy/ the run did not read.
$script:MirrorExisting = {
    [CmdletBinding()]
    param ([object]$DeclarationSet)

    $byId = @{}

    if ($null -ne $DeclarationSet) {
        foreach ($pair in $DeclarationSet.Bindings.Gpo.GetEnumerator()) {
            if (-not $DeclarationSet.Gpo.ContainsKey($pair.Key)) {
                continue
            }

            $found = $DeclarationSet.Gpo[$pair.Key].PSObject.Properties['Reference']
            $block = if ($null -ne $found) { $found.Value }
            $kind = 'full'
            $note = ''

            if ($block -is [System.Collections.IDictionary]) {
                $kind = [string]$block['kind']

                if ($block.Contains('note')) {
                    $note = [string]$block['note']
                }
            }

            $byId[[guid]$pair.Value] = [pscustomobject]@{ Name = [string]$pair.Key; Kind = $kind; Note = $note }
        }
    }

    $byId
}

# Decision 572 item 9: each GPO the domain still holds that policy/ holds as a chosen reference, by ID, to its
# note. The mirror never converts one.
$script:MirrorChosen = {
    [CmdletBinding()]
    param ([hashtable]$Existing, [object]$DomainSnapshot)

    $chosenNote = @{}
    $found = $DomainSnapshot.PSObject.Properties['GroupPolicyContainer']

    if ($null -ne $found) {
        foreach ($container in @($found.Value)) {
            $before = $Existing[[guid]$container.Id]

            if ($null -ne $before -and $before.Kind -ceq 'chosen') {
                $chosenNote[[guid]$container.Id] = $before.Note
            }
        }
    }

    $chosenNote
}

# Decision 572 item 9, applied to the converted content. A GPO policy/ holds in full that the domain's content
# now writes as a refused reference keeps its last full definition: it is taken out of the content, and Kept
# names the definition to carry (by ID), As the name the reference had (the link orders name it), Held says
# since when and why. A refused reference policy/ held that the content now reads in full is Converted. NoContent
# lists each GPO the content leaves as a reference. The content is changed in place.
$script:MirrorReference = {
    [CmdletBinding()]
    param ([hashtable]$Existing, [object]$Content, [hashtable]$Since, [string]$Today)

    $kept = @{}
    $renamed = @{}
    $held = [System.Collections.Generic.List[object]]::new()
    $stays = [System.Collections.Generic.List[object]]::new()
    $listed = @{}
    $foundList = $Content.PSObject.Properties['Reference']
    $list = if ($null -ne $foundList) { @($foundList.Value) } else { @() }

    foreach ($one in $list) {
        $listed[[guid]$one.Id] = $true
        $before = $Existing[[guid]$one.Id]

        if ($one.Kind -cne 'refused' -or $null -eq $before -or $before.Kind -cne 'full') {
            $stays.Add($one)
            continue
        }

        $kept[[guid]$one.Id] = $before.Name
        $renamed[[guid]$one.Id] = [string]$one.Name
        $null = $Content.Gpo.Remove($one.Name)
        $null = $Content.GpoBinding.Remove($one.Name)
        $heldSince = if ($Since.ContainsKey([guid]$one.Id)) { $Since[[guid]$one.Id] } else { $Today }
        $why = (@($one.Part) | ForEach-Object -Process { "$($_.Part) at $($_.At): $($_.Reason)" }) -join '; '
        $held.Add([pscustomobject]@{
                PSTypeName = 'GpoHammer.MirrorHeld'
                Id         = [guid]$one.Id
                Definition = $before.Name
                Since      = $heldSince
                Why        = $why
            })
    }

    if ($null -ne $foundList) {
        $Content.Reference = [object[]]$stays.ToArray()
    }

    $converted = [System.Collections.Generic.List[object]]::new()

    foreach ($pair in $Existing.GetEnumerator()) {
        if ($pair.Value.Kind -cne 'refused' -or $listed.ContainsKey($pair.Key)) {
            continue
        }

        foreach ($bound in $Content.GpoBinding.GetEnumerator()) {
            if ([guid]$bound.Value -eq $pair.Key) {
                $converted.Add([pscustomobject]@{
                        PSTypeName = 'GpoHammer.MirrorConverted'; Id = $pair.Key; Definition = [string]$bound.Key
                    })
            }
        }
    }

    $noContent = @(
        foreach ($one in $stays) {
            $noContentArgs = @{ Id = [guid]$one.Id; Name = [string]$one.Name; Kind = [string]$one.Kind }
            [pscustomobject]($noContentArgs + @{ PSTypeName = 'GpoHammer.MirrorNoContent' })
        }
    )

    [pscustomobject]@{
        Kept      = $kept
        As        = $renamed
        Held      = [object[]]$held.ToArray()
        Converted = [object[]]$converted.ToArray()
        NoContent = [object[]]$noContent
    }
}

# One line per GPO kept in full though the domain now refuses it, and per reference converted.
$script:MirrorReferenceNote = {
    [CmdletBinding()]
    param ([object]$Held, [object]$Converted)

    if ($null -ne $Held) {
        $braced = & $script:MirrorBraced -Id $Held.Id
        "GPO '$braced' has been refused since $($Held.Since) ($($Held.Why)), so its last full definition, " +
        "'$($Held.Definition)', was kept"
    } else {
        "Reference GPO '$($Converted.Definition)' reads now and was converted to a full definition"
    }
}

# Each file under a folder, by its path relative to it (as Windows compares names, ignoring case), to
# its full path.
$script:MirrorFileSet = {
    [CmdletBinding()]
    param ([string]$Root)

    $ignoring = [System.StringComparer]::OrdinalIgnoreCase
    $files = [System.Collections.Generic.Dictionary[string, string]]::new($ignoring)

    foreach ($item in @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force)) {
        $files.Add([System.IO.Path]::GetRelativePath($Root, $item.FullName), $item.FullName)
    }

    $files
}

# Makes every file under policy/ but the settings file match the scratch folder: copies each file that
# is new or whose bytes differ, adding its full path under policy/ to Written, then removes each file the
# scratch folder does not hold, adding it to Removed, and every folder that leaves empty. Both lists in
# path order, ordinally.
$script:MirrorReplace = {
    [CmdletBinding()]
    param ([string]$Scratch, [string]$Policy, [System.Collections.Generic.List[string]]$Written,
        [System.Collections.Generic.List[string]]$Removed)

    $settingsLeaf = $script:SettingsFileLeaf
    $fresh = & $script:MirrorFileSet -Root $Scratch
    $held = & $script:MirrorFileSet -Root $Policy
    $null = $held.Remove($settingsLeaf)
    $freshNames = [string[]]@($fresh.Keys)
    [array]::Sort($freshNames, [System.StringComparer]::Ordinal)

    try {
        foreach ($relative in $freshNames) {
            $target = Join-Path -Path $Policy -ChildPath $relative
            $heldFile = $null

            if ($held.TryGetValue($relative, [ref]$heldFile)) {
                $same = [System.Linq.Enumerable]::SequenceEqual(
                    [byte[]][System.IO.File]::ReadAllBytes($fresh[$relative]),
                    [byte[]][System.IO.File]::ReadAllBytes($heldFile))

                if ($same) {
                    continue
                }

                $target = $heldFile
            }

            $null = New-Item -ItemType Directory -Path (Split-Path -Path $target -Parent) -Force -ErrorAction Stop
            Copy-Item -LiteralPath $fresh[$relative] -Destination $target -Force -ErrorAction Stop
            $Written.Add($target)
        }

        $heldNames = [string[]]@($held.Keys | Where-Object -FilterScript { -not $fresh.ContainsKey($_) })
        [array]::Sort($heldNames, [System.StringComparer]::Ordinal)

        foreach ($relative in $heldNames) {
            Remove-Item -LiteralPath $held[$relative] -Force -ErrorAction Stop
            $Removed.Add($held[$relative])
        }

        # Deepest first, so a folder whose only content was an emptied folder goes too.
        $folders = @(Get-ChildItem -LiteralPath $Policy -Recurse -Directory -Force |
                Sort-Object -Property { $_.FullName.Length } -Descending)

        foreach ($folder in $folders) {
            if (@(Get-ChildItem -LiteralPath $folder.FullName -Force).Count -eq 0) {
                Remove-Item -LiteralPath $folder.FullName -Force -ErrorAction Stop
            }
        }
    } catch {
        $text = "Cannot copy the domain over '$Policy': $($_.Exception.Message); the next mirror run copies it " +
        'again'
        throw [GpoHammerException]::new($text, 'Write', $script:MirrorIdentityAdr, $_.Exception)
    }
}

# The mirror's clock, a seam so a spec sets the time.
$script:MirrorClock = {
    [CmdletBinding()]
    param ()
    [datetime]::Now
}

# Days of mirror copies kept, today counting as one.
$script:MirrorDaysKept = 30

# Keeps the mirror copies under <repo>/.gpohammer/mirror/ (decision 505 item 7). With Changed, copies every
# file of policy/ to a folder named for the local time, yyyyMMdd-HHmmss. Then each earlier day's copies
# become that day's last, named yyyyMMdd (a later stamp of a day replaces a held yyyyMMdd), and whole days
# beyond the newest 30 held are removed. Only folders named yyyyMMdd or yyyyMMdd-HHmmss are touched.
# Anything that fails becomes a GpoHammerException, Category Write.
$script:MirrorCopy = {
    [CmdletBinding()]
    param ([string]$Policy, [bool]$Changed)

    $now = [datetime](& $script:MirrorClock)
    $invariant = [cultureinfo]::InvariantCulture
    $lockFolder = Split-Path -Path (& $script:ApplyLockFile -PolicyPath $Policy) -Parent
    $root = Join-Path -Path $lockFolder -ChildPath 'mirror'
    $today = $now.ToString('yyyyMMdd', $invariant)

    try {
        if ($Changed) {
            $stamp = $now.ToString('yyyyMMdd-HHmmss', $invariant)
            $target = Join-Path -Path $root -ChildPath $stamp
            $null = New-Item -ItemType Directory -Path $root -Force -ErrorAction Stop

            if (Test-Path -LiteralPath $target) {
                Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
            }

            $null = New-Item -ItemType Directory -Path $target -ErrorAction Stop

            foreach ($item in @(Get-ChildItem -LiteralPath $Policy -Force)) {
                Copy-Item -LiteralPath $item.FullName -Destination $target -Recurse -Force -ErrorAction Stop
            }
        }

        $names = [string[]]@(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
                Where-Object -FilterScript { $_.Name -cmatch '^\d{8}(-\d{6})?$' } |
                ForEach-Object -Process { $_.Name })
        [array]::Sort($names, [System.StringComparer]::Ordinal)
        $days = [System.Collections.Generic.List[string]]::new()

        foreach ($name in $names) {
            if (-not $days.Contains($name.Substring(0, 8))) {
                $days.Add($name.Substring(0, 8))
            }
        }

        # An earlier day's last stamp becomes the day's folder.
        foreach ($day in @($days | Where-Object -FilterScript { [string]::CompareOrdinal($_, $today) -lt 0 })) {
            $prefix = "$day-"
            $ordinal = [StringComparison]::Ordinal
            $stamps = @($names | Where-Object -FilterScript { $_.StartsWith($prefix, $ordinal) })

            if ($stamps.Count -eq 0) {
                continue
            }

            $dayFolder = Join-Path -Path $root -ChildPath $day

            if (Test-Path -LiteralPath $dayFolder) {
                Remove-Item -LiteralPath $dayFolder -Recurse -Force -ErrorAction Stop
            }

            $last = Join-Path -Path $root -ChildPath $stamps[-1]
            Move-Item -LiteralPath $last -Destination $dayFolder -ErrorAction Stop

            foreach ($stale in @($stamps | Select-Object -SkipLast 1)) {
                $stalePath = Join-Path -Path $root -ChildPath $stale
                Remove-Item -LiteralPath $stalePath -Recurse -Force -ErrorAction Stop
            }
        }

        $dayOrder = [string[]]$days.ToArray()
        [array]::Sort($dayOrder, [System.StringComparer]::Ordinal)
        [array]::Reverse($dayOrder)

        foreach ($old in @($dayOrder | Select-Object -Skip $script:MirrorDaysKept)) {
            $ofDay = @($names | Where-Object -FilterScript { $_.StartsWith($old, [StringComparison]::Ordinal) })

            foreach ($name in $ofDay) {
                $leftover = Join-Path -Path $root -ChildPath $name

                if (Test-Path -LiteralPath $leftover) {
                    Remove-Item -LiteralPath $leftover -Recurse -Force -ErrorAction Stop
                }
            }
        }
    } catch {
        $text = "Cannot keep a mirror copy under '$root': $($_.Exception.Message); the next mirror run keeps it"
        throw [GpoHammerException]::new($text, 'Write', $script:MirrorIdentityAdr, $_.Exception)
    }
}

# One line per GPO the run could not read: the definition it kept, or none, and the fix.
$script:MirrorUnreadableNote = {
    [CmdletBinding()]
    param ([object]$Unreadable)

    $braced = & $script:MirrorBraced -Id $Unreadable.Id

    if ($Unreadable.Definition.Length -gt 0) {
        "GPO '$braced' could not be read, so its last definition, '$($Unreadable.Definition)', was kept; " +
        "$script:MirrorFix in GPMC"
    } else {
        "GPO '$braced' could not be read, and policy/ holds no definition of it; $script:MirrorFix in GPMC"
    }
}

# Keeps the settings reports beside policy/ current after a refresh (decision 505 item 11): deletes the
# report of each GPO definition the run removed, then writes the missing or stale ones. A failure is only a
# note, as the watcher treats it, so the run stays Mirrored. Emits the note lines, none when all went well.
$script:MirrorReports = {
    [CmdletBinding()]
    param ([string]$Policy, [string[]]$Removed)

    $problem = $null
    $reportsRoot = Join-Path -Path (Split-Path -Path $Policy -Parent) -ChildPath 'reports/gpos'

    try {
        foreach ($gone in $Removed) {
            $leaf = [System.IO.Path]::GetRelativePath($Policy, $gone).Replace('\', '/')
            if ($leaf -cmatch '^gpos/([^/]+)\.yaml$') {
                $reportFile = Join-Path -Path $reportsRoot -ChildPath "$($Matches[1]).json"
                if (Test-Path -LiteralPath $reportFile -PathType Leaf) {
                    Remove-Item -LiteralPath $reportFile -Force
                }
            }
        }

        $reportArgs = @{
            Path          = $Policy
            Confirm       = $false
            ErrorAction   = 'SilentlyContinue'
            ErrorVariable = 'reportDiskError'
        }
        $null = Export-SettingsReport @reportArgs
    } catch [GpoHammerException] {
        $problem = $_.Exception.Message
    }

    if ($null -eq $problem -and $reportDiskError.Count -gt 0) {
        $problem = $reportDiskError[0].Exception.Message
    }

    if ($null -ne $problem) {
        "The settings reports were not all written: $problem"
    }
}

$script:MirrorGitAdr = 'docs/adr/0006-output-and-errors.md'
# Where a git-push mirror's deploy keys live, one folder per domain (<root>\<domain>\id_ed25519); a seam so a
# spec points it at a scratch folder.
$script:MirrorDeployKeyRoot = 'C:\ProgramData\GPOHammer\mirror-key'

# Runs git with the arguments, giving ExitCode, Stdout and Stderr as lines. A seam: a spec swaps it.
$script:MirrorGitRun = {
    [CmdletBinding()]
    param ([string[]]$Argument)

    $ErrorActionPreference = 'Continue'
    $lines = @(& git @Argument 2>&1)
    $stdout = @($lines | Where-Object -FilterScript { $_ -isnot [System.Management.Automation.ErrorRecord] })
    $stderr = @($lines | Where-Object -FilterScript { $_ -is [System.Management.Automation.ErrorRecord] } |
            ForEach-Object -Process { $_.ToString() })

    [pscustomobject]@{ ExitCode = $LASTEXITCODE; Stdout = [string[]]$stdout; Stderr = [string[]]$stderr }
}

# Merges what origin's branch holds and the local one lacks (decision 505 item 10), the mirror's own policy/
# winning; run after a fetch. Emits Count (the commits merged, 0 when it merged nothing) and Failure (why it
# stopped, empty when it did not). It never leaves the repo mid-merge and never pushes.
$script:MirrorGitMerge = {
    [CmdletBinding()]
    param ([string[]]$Prefix, [string]$Relative, [string]$Branch, [string]$Domain)

    $trackedRef = "origin/$Branch"
    $mergeState = @{ Failure = ''; Count = 0; Begun = $false }

    # Runs one git step unless an earlier one failed. Gives its result; a failure is kept in $mergeState.
    $mergeStep = {
        param ([string[]]$Argument, [string]$What, [int[]]$Allow = @(0))

        if ($mergeState.Failure.Length -eq 0) {
            $ran = & $script:MirrorGitRun -Argument ($Prefix + $Argument)
            if ($ran.ExitCode -notin $Allow) {
                $detail = ((@($ran.Stderr) + @($ran.Stdout)) -join ' ').Trim()
                $mergeState.Failure = "git $What failed (exit $($ran.ExitCode)): $detail"
            }

            $ran
        }
    }

    $containedArgs = @('merge-base', '--is-ancestor', $trackedRef, 'HEAD')
    $contained = & $mergeStep -Argument $containedArgs -What 'merge-base' -Allow @(0, 1)

    if ($mergeState.Failure.Length -eq 0 -and $contained.ExitCode -eq 1) {
        $counted = & $mergeStep -Argument @('rev-list', '--count', "HEAD..$trackedRef") -What 'rev-list'
        $before = & $mergeStep -Argument @('rev-parse', 'HEAD') -What 'rev-parse'
        $mergeArgs = @('merge', '--no-commit', '--no-ff', '--allow-unrelated-histories', '-X', 'ours', $trackedRef)
        $merged = & $mergeStep -Argument $mergeArgs -What 'merge' -Allow @(0, 1)
        $startedArgs = @('rev-parse', '-q', '--verify', 'MERGE_HEAD')
        $started = & $mergeStep -Argument $startedArgs -What 'rev-parse' -Allow @(0, 1)

        if ($mergeState.Failure.Length -eq 0 -and $started.ExitCode -ne 0) {
            # Git refused before it began (a file it would overwrite): nothing to undo.
            $detail = ((@($merged.Stderr) + @($merged.Stdout)) -join ' ').Trim()
            $mergeState.Failure = "git merge failed (exit $($merged.ExitCode)): $detail"
        } elseif ($mergeState.Failure.Length -eq 0) {
            $mergeState.Begun = $true
            $preMerge = ($before.Stdout -join '').Trim()

            # policy/ is the mirror's: exactly the pre-merge commit's, whatever the merge did there.
            $null = & $mergeStep -Argument @('checkout', $preMerge, '--', $Relative) -What 'checkout'
            $inIndex = & $mergeStep -Argument @('ls-files', '--', $Relative) -What 'ls-files'
            $treeArgs = @('ls-tree', '-r', '--name-only', $preMerge, '--', $Relative)
            $inHead = & $mergeStep -Argument $treeArgs -What 'ls-tree'

            if ($mergeState.Failure.Length -eq 0) {
                $kept = [System.Collections.Generic.HashSet[string]]::new(
                    [string[]]@($inHead.Stdout), [System.StringComparer]::Ordinal)
                $extra = @($inIndex.Stdout | Where-Object -FilterScript {
                        $_.Length -gt 0 -and -not $kept.Contains($_) })

                for ($at = 0; $at -lt $extra.Count; $at += 100) {
                    $chunk = @($extra[$at..([Math]::Min($at + 99, $extra.Count - 1))])
                    $null = & $mergeStep -Argument (@('rm', '--quiet', '-f', '--') + $chunk) -What 'rm'
                }
            }

            $unmerged = & $mergeStep -Argument @('ls-files', '--unmerged') -What 'ls-files'
            if ($mergeState.Failure.Length -eq 0) {
                $unmergedLines = @($unmerged.Stdout | ForEach-Object -Process { ($_ -split "`t", 2)[-1] })
                $paths = @($unmergedLines | Sort-Object -Unique)
                if ($paths.Count -gt 0) {
                    $mergeState.Failure = "git merge conflicts in $($paths -join ', '); settle them by hand"
                }
            }

            $message = "Mirror ${Domain}: merge $trackedRef"
            $null = & $mergeStep -Argument @('commit', '--quiet', '-m', $message) -What 'commit'

            if ($mergeState.Failure.Length -eq 0) {
                $mergeState.Count = [int](($counted.Stdout -join '').Trim())
            }
        }

        if ($mergeState.Failure.Length -gt 0 -and $mergeState.Begun) {
            $null = & $script:MirrorGitRun -Argument ($Prefix + @('merge', '--abort'))
        }
    }

    [pscustomobject]@{ Count = $mergeState.Count; Failure = [string]$mergeState.Failure }
}

# A git-push mirror's last step: commits policy/ when it changed, then pushes the current branch to origin
# when there is one. Emits PushOutcome and Note (git's stderr when the push failed). A failed commit is a
# refusal, Category Write; a failed push is only a note, so the next run retries it.
$script:MirrorGit = {
    [CmdletBinding()]
    param ([string]$Policy, [string]$Domain)

    $lockFile = & $script:ApplyLockFile -PolicyPath $Policy
    $repo = Split-Path -Path (Split-Path -Path $lockFile -Parent) -Parent
    $repoSlash = $repo.Replace('\', '/')
    $relative = [System.IO.Path]::GetRelativePath($repo, $Policy).Replace('\', '/')
    $prefix = @('-c', "safe.directory=$repoSlash", '-C', $repo)

    # SYSTEM, which runs the mirror's task, has no git identity: commit as the mirror unless git has one.
    $identity = & $script:MirrorGitRun -Argument ($prefix + @('config', '--get', 'user.email'))
    if ($identity.ExitCode -ne 0 -or ($identity.Stdout -join '').Trim().Length -eq 0) {
        $mirrorEmail = "gpohammer-mirror@$([System.Environment]::MachineName)"
        $prefix = @('-c', 'user.name=GPOHammer mirror', '-c', "user.email=$mirrorEmail") + $prefix
    }

    $refuse = {
        param ([string]$Step, $Ran)

        $detail = ($Ran.Stderr -join ' ').Trim()
        $text = "git $Step failed in '$repo' (exit $($Ran.ExitCode)): $detail"
        throw [GpoHammerException]::new($text, 'Write', $script:MirrorGitAdr)
    }

    # policy/ and the reports/ folder beside it: each is staged only when it changed, as git refuses an add
    # of a path that is neither on disk nor in the index.
    $reportsFull = Join-Path -Path (Split-Path -Path $Policy -Parent) -ChildPath 'reports'
    $reportsRelative = [System.IO.Path]::GetRelativePath($repo, $reportsFull).Replace('\', '/')
    $changedPath = [System.Collections.Generic.List[string]]::new()

    foreach ($tracked in @($relative, $reportsRelative)) {
        $status = & $script:MirrorGitRun -Argument ($prefix + @('status', '--porcelain', '--', $tracked))
        if ($status.ExitCode -ne 0) {
            & $refuse -Step 'status' -Ran $status
        }

        if (@($status.Stdout | Where-Object -FilterScript { $_.Trim().Length -gt 0 }).Count -gt 0) {
            $changedPath.Add($tracked)
        }
    }

    $committed = $false
    if ($changedPath.Count -gt 0) {
        $addArgs = $prefix + @('-c', 'core.safecrlf=false', 'add', '-A', '--') + $changedPath.ToArray()
        $added = & $script:MirrorGitRun -Argument $addArgs
        if ($added.ExitCode -ne 0) {
            & $refuse -Step 'add' -Ran $added
        }

        $message = "Mirror $Domain $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
        $commit = & $script:MirrorGitRun -Argument ($prefix + @('commit', '--quiet', '-m', $message))
        if ($commit.ExitCode -ne 0) {
            $commit.Stderr = @($commit.Stderr) + @($commit.Stdout)
            & $refuse -Step 'commit' -Ran $commit
        }

        $committed = $true
    }

    $remotes = & $script:MirrorGitRun -Argument ($prefix + @('remote'))
    if ($remotes.ExitCode -ne 0) {
        & $refuse -Step 'remote' -Ran $remotes
    }

    $outcome = 'NoRemote'
    $line = @()

    if ('origin' -cin @($remotes.Stdout | ForEach-Object -Process { $_.Trim() })) {
        $head = & $script:MirrorGitRun -Argument ($prefix + @('rev-parse', '--abbrev-ref', 'HEAD'))
        if ($head.ExitCode -ne 0) {
            & $refuse -Step 'rev-parse' -Ran $head
        }

        $branch = ([string]($head.Stdout -join '')).Trim()
        $pending = $committed
        if (-not $pending) {
            $trackedRef = "origin/$branch"
            $verifyArgs = $prefix + @('rev-parse', '--verify', '--quiet', $trackedRef)
            $tracked = & $script:MirrorGitRun -Argument $verifyArgs
            if ($tracked.ExitCode -ne 0) {
                $pending = $true
            } else {
                $ahead = & $script:MirrorGitRun -Argument ($prefix + @('rev-list', '--count', "$trackedRef..HEAD"))
                $pending = $ahead.ExitCode -ne 0 -or [int](($ahead.Stdout -join '').Trim()) -gt 0
            }
        }

        $outcome = 'NothingToPush'

        if ($pending) {
            $sshVariable = 'GIT_SSH_COMMAND'
            $sshBefore = [System.Environment]::GetEnvironmentVariable($sshVariable)
            $stopped = @()
            $pushed = $null
            $mergeCount = 0
            try {
                $deployKey = [System.IO.Path]::Combine($script:MirrorDeployKeyRoot, $Domain, 'id_ed25519')
                if (Test-Path -LiteralPath $deployKey -PathType Leaf) {
                    $keyText = $deployKey.Replace('\', '/')
                    $ssh = "ssh -i `"$keyText`" -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
                    [System.Environment]::SetEnvironmentVariable($sshVariable, $ssh)
                }

                $remoteHas = $true
                $fetched = & $script:MirrorGitRun -Argument ($prefix + @('fetch', 'origin', $branch))
                if ($fetched.ExitCode -ne 0) {
                    # An empty repository has no branch to fetch: push it as before. Anything else failed.
                    $listArgs = $prefix + @('ls-remote', '--heads', 'origin', $branch)
                    $listed = & $script:MirrorGitRun -Argument $listArgs
                    $listedLines = @($listed.Stdout | Where-Object -FilterScript { $_.Trim().Length -gt 0 })
                    if ($listed.ExitCode -eq 0 -and $listedLines.Count -eq 0) {
                        $remoteHas = $false
                    } else {
                        $detail = ($fetched.Stderr -join ' ').Trim()
                        $stopped = @("git push to origin failed at fetch (exit $($fetched.ExitCode)); the " +
                            "next run tries again: $detail")
                    }
                }

                if ($stopped.Count -eq 0 -and $remoteHas) {
                    $mergeParams = @{ Prefix = $prefix; Relative = $relative; Branch = $branch; Domain = $Domain }
                    $merge = & $script:MirrorGitMerge @mergeParams
                    if ($merge.Failure.Length -gt 0) {
                        $stopped = @('git push to origin failed at merge; the next run tries again: ' +
                            $merge.Failure)
                    } else {
                        $mergeCount = $merge.Count
                    }
                }

                if ($stopped.Count -eq 0) {
                    $pushed = & $script:MirrorGitRun -Argument ($prefix + @('push', 'origin', $branch))
                }
            } finally {
                [System.Environment]::SetEnvironmentVariable($sshVariable, $sshBefore)
            }

            if ($stopped.Count -gt 0) {
                $outcome = 'PushFailed'
                $line = $stopped
            } elseif ($pushed.ExitCode -eq 0) {
                $outcome = 'Pushed'
                if ($mergeCount -gt 0) {
                    $noun = if ($mergeCount -eq 1) { 'commit' } else { 'commits' }
                    $line = @("Merged $mergeCount $noun from origin/$branch; the policy folder kept the " +
                        "mirror's copy.")
                }
            } else {
                $outcome = 'PushFailed'
                $detail = ($pushed.Stderr -join ' ').Trim()
                $line = @("git push to origin failed (exit $($pushed.ExitCode)); the next run tries " +
                    "again: $detail")
            }
        }
    }

    [pscustomobject]@{ PushOutcome = $outcome; Note = [string[]]$line }
}

# The last-mirror file's FormatVersion (src/schema/last-mirror.schema.json, urn:gpohammer:schema:last-mirror:1).
$script:MirrorLastFormatVersion = 1
$script:MirrorLastLeaf = 'last-mirror.json'

# Since when each GPO the last run kept in full though refused (decision 572 item 9): its ID to the date
# last-mirror.json recorded. Empty when there is no file or it does not read: only the date is lost.
$script:MirrorLastSince = {
    [CmdletBinding()]
    param ([string]$Policy)

    $since = @{}
    $lockFolder = Split-Path -Path (& $script:ApplyLockFile -PolicyPath $Policy) -Parent
    $file = Join-Path -Path $lockFolder -ChildPath $script:MirrorLastLeaf

    if (Test-Path -LiteralPath $file -PathType Leaf) {
        $json = [System.IO.File]::ReadAllText($file)
        $last = ConvertFrom-Json -InputObject $json -AsHashtable -ErrorAction Ignore
        $entries = if ($last -is [hashtable] -and $last.ContainsKey('Held')) { @($last['Held']) } else { @() }

        foreach ($entry in $entries) {
            $id = [guid]::Empty

            if ($entry -is [hashtable] -and [guid]::TryParse([string]$entry['Id'], [ref]$id)) {
                # ConvertFrom-Json reads a date-shaped string as a DateTime.
                $date = $entry['Since']
                $since[$id] = if ($date -is [datetime]) { $date.ToString('yyyy-MM-dd') } else { [string]$date }
            }
        }
    }

    $since
}

# Writes <repo>/.gpohammer/last-mirror.json (PRD-0038 key decision 6), beside the apply lock and not in
# policy/, which a run replaces whole and git-push would commit every time. UTF-8 with no BOM and LF, to a
# file beside the target and then over it, so a reader never sees half a file. A failure becomes a
# GpoHammerException, Category Write.
$script:MirrorLast = {
    [CmdletBinding()]
    param ([string]$Policy, [object]$Result)

    $now = [datetime](& $script:MirrorClock)
    $offset = [datetimeoffset]::new($now)
    $lockFolder = Split-Path -Path (& $script:ApplyLockFile -PolicyPath $Policy) -Parent
    $file = Join-Path -Path $lockFolder -ChildPath $script:MirrorLastLeaf
    $staged = $file + '.new'

    $refusal = $null
    if ($null -ne $Result.Refusal) {
        $refusal = [ordered]@{ Category = $Result.Refusal.Category; Message = $Result.Refusal.Message }
    }

    $unreadable = [object[]]@(
        foreach ($one in $Result.Unreadable) {
            [ordered]@{ Id = & $script:MirrorBraced -Id $one.Id; Definition = [string]$one.Definition }
        }
    )
    $heldList = [object[]]@(
        foreach ($one in $Result.Held) {
            [ordered]@{
                Id         = & $script:MirrorBraced -Id $one.Id
                Definition = [string]$one.Definition
                Since      = [string]$one.Since
                Why        = [string]$one.Why
            }
        }
    )
    $document = [ordered]@{
        FormatVersion = $script:MirrorLastFormatVersion
        Time          = $offset.ToString('yyyy-MM-ddTHH:mm:sszzz', [cultureinfo]::InvariantCulture)
        Outcome       = $Result.Outcome
        Server        = $Result.Server
        WrittenCount  = @($Result.Written).Count
        RemovedCount  = @($Result.Removed).Count
        PushOutcome   = $Result.PushOutcome
        Unreadable    = $unreadable
        Held          = $heldList
        Note          = [string[]]@($Result.Note)
        Refusal       = $refusal
    }
    $text = (ConvertTo-Json -InputObject $document -Depth 4).Replace("`r", '') + "`n"

    try {
        $null = New-Item -ItemType Directory -Path $lockFolder -Force -ErrorAction Stop
        [System.IO.File]::WriteAllText($staged, $text, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($staged, $file, $true)
    } catch {
        if (Test-Path -LiteralPath $staged -PathType Leaf) {
            Remove-Item -LiteralPath $staged -Force
        }

        $text = "Cannot write '$file': $($_.Exception.Message); the next mirror run writes it again"
        throw [GpoHammerException]::new($text, 'Write', $script:MirrorIdentityAdr, $_.Exception)
    }
}

function Invoke-Mirror {
    <#
        .SYNOPSIS
            Runs a mirror: copies the whole domain over a mirror's policy/ folder.

        .DESCRIPTION
            Emits one GpoHammer.MirrorResult: Outcome, Mirrored or Refused, and ExitCode, 0 or 4;
            Path, the policy/ folder as a full path; Server, the PDC emulator read (null when it was
            not found); Written, the full path of each file under policy/ the run added or changed;
            Removed, the full path of each file it removed; Unreadable, one
            GpoHammer.MirrorUnreadable (Id, DistinguishedName, Definition) per GPO the account
            cannot read, in the snapshot's order, Definition the definition kept for it or '' for
            none; Note, one line per such GPO with the fix, then whether no site was read; Refusal,
            null or the refusal record.

            PushOutcome, after Removed, says what a git-push mirror did with git: NotGitPush (folder
            mode, or a refusal), NothingToPush, NoRemote, Pushed or PushFailed. A git-push run that
            changed policy/ commits it, as the repo's own identity, then pushes the current branch to
            origin when the repo has one; a branch ahead of origin is pushed even with nothing to
            commit. When origin holds commits the branch lacks, they are merged first (policy/ kept
            as the mirror's own) and the push is Pushed with a Note line saying so; a merge that
            cannot finish is undone and is PushFailed. Nothing is ever force-pushed. A failed push is
            a Note line with git's message, and the run stays Mirrored; a failed commit is a refusal,
            Write.
            Reads policy/gpohammer.yaml first and refuses, Precondition, a folder whose settings
            file does not say role: mirror, reading nothing else. Then takes the apply lock beside
            policy/ for the whole run, refused when an apply or another mirror run holds it; reads
            the whole domain from the PDC emulator, leaving out each GPO the account cannot read;
            and writes it, with the scopes file of every scope, into a new scratch folder, never
            writing the apply group the settings file names into a definition.

            A GPO it cannot read is never treated as deleted. When policy/ binds it to a definition
            it holds, that definition, every certificate and script file it names, and its binding
            are kept, and a link to it keeps its place in its link order. One never read before is
            only listed. Refused, Precondition, when a GPO read from the domain now takes a kept
            definition's name, or another file has a kept file's name.

            Only then does it change policy/: every file but gpohammer.yaml is made the same as
            the scratch folder's, compared by bytes, so an unchanged file is neither written nor
            listed; a folder left empty is removed. The scratch folder is removed however the run
            ends.

            Then it keeps the settings reports beside policy/ current: the report of each GPO
            definition the run removed is deleted, and the reports that are missing or out of date
            are written (a run that changed nothing touches none). A git-push mirror commits
            reports/ in the same commit as policy/. A report that cannot be written is one more Note
            line, "The settings reports were not all written", and the run stays Mirrored.

            A refusal from any step is returned on the result, with no files listed when it comes
            before policy/ is changed, and writes no error record. A readable GPO that cannot be
            mirrored does not stop the run from checking the others: one refusal lists them all,
            each GPO once with its first error. Any other exception is a bug and passes through.

            Every run that got past the role check, refused or not, then writes the file
            last-mirror.json in the .gpohammer folder beside policy/ (not in policy/): its time,
            outcome, server, the counts of files written and removed, push outcome, unreadable
            GPOs, notes and refusal. A file that cannot be written is one more Note, not a refusal. A folder
            whose role is not mirror gets none.

        .PARAMETER Path
            The mirror's policy/ folder. A relative path is taken from the current location.

        .PARAMETER Domain
            The domain's DNS name, whose PDC emulator is read. Left out, the signed-in user's
            domain (USERDNSDOMAIN); a run with neither is refused.

        .PARAMETER OverridePdcEmulator
            An override of the PDC emulator: read from this domain controller of the domain
            instead, by DNS host name or short name.

        .EXAMPLE
            $result = Invoke-Mirror -Path 'C:\GPOHammer\nr\policy' -Domain 'nr.example.com'

            Copies the domain over policy/; $result.Written and $result.Removed list what changed.
    #>

    # No SupportsShouldProcess: -WhatIf belongs to the adapters (ADR-0001 rule 8), and the writers it
    # calls declare it.
    [CmdletBinding()]
    [OutputType('GpoHammer.MirrorResult')]
    param (
        # The mirror's policy/ folder.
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
        $written = [System.Collections.Generic.List[string]]::new()
        $removed = [System.Collections.Generic.List[string]]::new()
        $unreadable = [object[]]@()
        $held = [object[]]@()
        $converted = [object[]]@()
        $noContent = [object[]]@()
        $note = [string[]]@()
        $refusal = $null
        $pushOutcome = 'NotGitPush'
        $lock = $null
        $scratch = $null
        $pastRole = $false

        try {
            # The one catch that does not rethrow (ADR-0006 rules 3b and 5): a refusal becomes the
            # result. Every other exception passes through untouched.
            try {
                $settingsPath = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
                $settings = Get-SettingsFile -Path $settingsPath

                if ($settings.Role -cne 'mirror') {
                    $text = "'$full' is not a mirror (its settings file says role: $($settings.Role)); a mirror " +
                    'run replaces policy/ with the domain, so it runs only on a folder set up as a mirror'
                    throw [GpoHammerException]::new($text, 'Precondition', $script:MirrorRoleAdr)
                }

                # From here the folder is a mirror: whatever the run's outcome, last-mirror.json says it.
                $pastRole = $true

                # The domain setting (decision 521): the settings file names the domain, and a -Domain that
                # differs is refused.
                $dcFile = Join-Path -Path $full -ChildPath $script:SettingsFileLeaf
                $givenDomain = if ($PSBoundParameters.ContainsKey('Domain')) { $Domain } else { '' }
                $domainName = & $script:SettingsFileDomain -Path $dcFile -Domain $givenDomain

                if ([string]::IsNullOrEmpty($domainName)) {
                    $domainName = $Domain
                }

                if ([string]::IsNullOrEmpty($domainName)) {
                    $text = 'No domain is named and the signed-in user has none; pass -Domain with the ' +
                    'domain''s DNS name'
                    throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md')
                }

                # PRD-0038 key decision 5: a mirror run holds the apply lock, so two runs never overlap.
                $lock = & $script:ApplyLockOpen -PolicyPath $full
                $dcName = & $script:SettingsFileController -Path $dcFile -Override $OverridePdcEmulator
                $server = (Get-PdcEmulator -Domain $domainName -OverridePdcEmulator $dcName).Name
                $null = Test-Prerequisite -Server $server
                $snapshot = Get-DomainSnapshot -Server $server -SkipUnreadable -CollectRefusal
                $skipped = @($snapshot.Unreadable)
                $existing = $null
                $kept = @{}

                # policy/ is read for what a skipped GPO keeps and for what a reference GPO or a GPO now
                # refused already holds (decision 572 item 9); the domain replaces the rest whole, so a policy/
                # that does not read is no reason to stop unless a skipped GPO needs it.
                try {
                    $existing = Get-DeclarationSet -Path $full
                } catch [GpoHammerException] {
                    if ($skipped.Count -gt 0) {
                        throw
                    }
                }

                $before = & $script:MirrorExisting -DeclarationSet $existing

                if ($skipped.Count -gt 0) {
                    $kept = & $script:MirrorHeld -DeclarationSet $existing -Unreadable $skipped
                }

                $convertArgs = @{
                    DomainSnapshot     = $snapshot
                    ApplyGroup         = $settings.ApplyGroup
                    HeldDefinitionName = $kept.Clone()
                }
                $chosenNote = & $script:MirrorChosen -Existing $before -DomainSnapshot $snapshot

                if ($chosenNote.Count -gt 0) {
                    $convertArgs['ChosenNote'] = $chosenNote
                }

                # A refused reference records the version that refused it (decision 572 item 5), as the
                # domain import does; known only inside the loaded module.
                $runningModule = $ExecutionContext.SessionState.Module

                if ($null -ne $runningModule) {
                    $convertArgs['ModuleVersion'] = $runningModule.Version
                }

                $content = ConvertTo-DeclarationSet @convertArgs
                $invariant = [cultureinfo]::InvariantCulture
                $today = ([datetime](& $script:MirrorClock)).ToString('yyyy-MM-dd', $invariant)
                $referenceArgs = @{
                    Existing = $before
                    Content  = $content
                    Since    = & $script:MirrorLastSince -Policy $full
                    Today    = $today
                }
                $reference = & $script:MirrorReference @referenceArgs

                foreach ($pair in $reference.Kept.GetEnumerator()) {
                    $kept[$pair.Key] = $pair.Value
                }

                $held = $reference.Held
                $converted = $reference.Converted
                $scratchName = "gpohammer-mirror-$([guid]::NewGuid())"
                $scratch = Join-Path -Path (& $script:MirrorScratchRoot) -ChildPath $scratchName
                # Confirmed here: a run never prompts (ADR-0006 rule 9).
                $null = Set-DeclarationSet -Path $scratch -Content $content -Confirm:$false
                $every = [object[]]@(Get-Scope -Server $server -Every)
                $scopesPath = Join-Path -Path $scratch -ChildPath $script:ScopesFileLeaf
                $null = Set-ScopesFile -Path $scopesPath -Scope $every -Confirm:$false

                if ($kept.Count -gt 0) {
                    $carryArgs = @{ DeclarationSet = $existing; Kept = $kept; Content = $content }
                    & $script:MirrorCarry @carryArgs -Scratch $scratch -As $reference.As

                    # The kept files are read back with the rest before policy/ changes; a refusal names
                    # policy/, whose files they become.
                    try {
                        $null = Get-DeclarationSet -Path $scratch
                    } catch [GpoHammerException] {
                        $read = $_.Exception
                        $text = $read.Message.Replace($scratch, $full)
                        throw [GpoHammerException]::new($text, $read.Category, $read.Adr, $read)
                    }
                }

                $unreadable = [object[]]@(
                    foreach ($one in $skipped) {
                        $definition = if ($kept.ContainsKey([guid]$one.Id)) { $kept[[guid]$one.Id] } else { '' }
                        [pscustomobject]@{
                            PSTypeName        = 'GpoHammer.MirrorUnreadable'
                            Id                = [guid]$one.Id
                            DistinguishedName = [string]$one.DistinguishedName
                            Definition        = $definition
                        }
                    }
                )
                # Decision 572 item 9: every GPO policy/ holds no content for, a reference or one it cannot read.
                $noContent = [object[]]@(
                    @($reference.NoContent)
                    foreach ($one in $unreadable) {
                        if ($one.Definition.Length -eq 0) {
                            $noneArgs = @{ PSTypeName = 'GpoHammer.MirrorNoContent'; Id = $one.Id; Name = '' }
                            [pscustomobject]($noneArgs + @{ Kind = 'unreadable' })
                        }
                    }
                )
                $note = [string[]]@(
                    foreach ($one in $unreadable) {
                        & $script:MirrorUnreadableNote -Unreadable $one
                    }

                    foreach ($one in $held) {
                        & $script:MirrorReferenceNote -Held $one
                    }

                    foreach ($one in $converted) {
                        & $script:MirrorReferenceNote -Converted $one
                    }

                    & $script:ScopesFileImportNoSite -Scope $every
                    # Not the content's notes: they list each choice between equivalent policies, the
                    # same on every run, and would hide the ones above (decision 541 item 9).
                )

                & $script:MirrorReplace -Scratch $scratch -Policy $full -Written $written -Removed $removed

                $reportNote = @(& $script:MirrorReports -Policy $full -Removed $removed.ToArray())
                $note = [string[]]@(@($note) + $reportNote)

                if ($settings.WorkingMode -ceq 'folder') {
                    $changed = ($written.Count + $removed.Count) -gt 0
                    & $script:MirrorCopy -Policy $full -Changed $changed
                }

                if ($settings.WorkingMode -ceq 'git-push') {
                    $git = & $script:MirrorGit -Policy $full -Domain $domainName
                    $pushOutcome = $git.PushOutcome
                    $note = [string[]]@(@($note) + @($git.Note))
                }

                # Each later step of a run that mirrored goes here.
            } catch [GpoHammerException] {
                $refusal = New-RefusalRecord -Exception $_.Exception
            }
        } finally {
            # The apply lock is released, and the scratch folder removed, however the run ends.
            if ($null -ne $lock) {
                $lock.Dispose()
            }

            if ($null -ne $scratch -and (Test-Path -LiteralPath $scratch)) {
                Remove-Item -LiteralPath $scratch -Recurse -Force
            }
        }

        $outcome = if ($null -ne $refusal) { 'Refused' } else { 'Mirrored' }

        $result = [pscustomobject]@{
            PSTypeName  = 'GpoHammer.MirrorResult'
            Outcome     = $outcome
            ExitCode    = $script:MirrorExitCode[$outcome]
            Path        = $full
            Server      = $server
            Written     = [string[]]$written.ToArray()
            Removed     = [string[]]$removed.ToArray()
            PushOutcome = $pushOutcome
            Unreadable  = $unreadable
            Held        = $held
            Converted   = $converted
            NoContent   = $noContent
            Note        = $note
            Refusal     = $refusal
        }

        # Every outcome that got past the role check; a file that cannot be written is a note, not a
        # refusal, as policy/ already is the domain's copy. The one catch that does not rethrow, as above.
        if ($pastRole) {
            try {
                & $script:MirrorLast -Policy $full -Result $result
            } catch [GpoHammerException] {
                $result.Note = [string[]]@(@($result.Note) + $_.Exception.Message)
            }
        }

        $result
    }
}
