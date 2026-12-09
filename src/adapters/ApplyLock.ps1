# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest

# Apply lock - decisions 409 item 4, 411 items 7 and 8. An apply holds <repo>/.gpohammer/apply.lock open,
# exclusively, for its whole run, so a second apply on the same policy folder (another admin, or the
# watcher's next tick) is refused instead of writing beside it. Windows closes the handle when the
# process ends, however it ends, and the file goes with it (DeleteOnClose): a crashed apply leaves no
# stale lock. The holder writes who it is into the file and shares it for reading, so the refusal can
# name it.

$script:ApplyLockAdr = 'docs/adr/0005-sysvol-write-model.md'
$script:ApplyLockFolder = '.gpohammer'
$script:ApplyLockFileName = 'apply.lock'
$script:ApplyLockUnnamed = 'an apply that has not yet named itself'
# How a held lock's refusal begins; the watcher reads it as a skipped tick (decision 411 item 8).
$script:ApplyLockHeldText = 'Another apply is running on this policy folder'

# Where a policy folder's lock lives: <repo>/.gpohammer/apply.lock, <repo> being the policy folder's parent
# (the ADMX catalog's folder).
$script:ApplyLockFile = {
    [CmdletBinding()]
    param ([string]$PolicyPath)

    $repo = Split-Path -Path $PolicyPath.TrimEnd('\', '/') -Parent
    $folder = Join-Path -Path $repo -ChildPath $script:ApplyLockFolder
    Join-Path -Path $folder -ChildPath $script:ApplyLockFileName
}

# Who holds the lock, as "<account> on <computer> since <UTC time>", read while the holder has it open.
# A holder that has opened the file but not yet written itself reads as $script:ApplyLockUnnamed.
$script:ApplyLockHolderText = {
    [CmdletBinding()]
    param ([string]$File)

    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $reader = [System.IO.FileStream]::new($File, 'Open', 'Read', $share)
    try {
        $text = [System.IO.StreamReader]::new($reader, [System.Text.UTF8Encoding]::new($false)).ReadToEnd()
    } finally {
        $reader.Dispose()
    }

    $holder = $null
    if ($text.Trim().Length -gt 0) {
        $holder = $text | ConvertFrom-Json -AsHashtable
    }
    if ($holder -is [System.Collections.IDictionary] -and $holder['Account'] -and $holder['Computer'] -and
        $holder['StartedAt']) {
        # ConvertFrom-Json reads the ISO time back as a DateTime; write it as the holder did.
        $since = $holder['StartedAt']
        if ($since -is [datetime]) {
            $since = $since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        }
        "$($holder['Account']) on $($holder['Computer']) since $since"
    } else {
        $script:ApplyLockUnnamed
    }
}

# Takes the lock for a policy folder: creates .gpohammer (with its .gitignore of '*') and opens the lock
# file exclusively, writing the holder into it. Returns the open FileStream; the caller disposes of it
# when the apply ends. Refuses as a Precondition, naming the holder, when another apply has it.
$script:ApplyLockOpen = {
    [CmdletBinding()]
    param ([string]$PolicyPath)

    $lockFile = & $script:ApplyLockFile -PolicyPath $PolicyPath
    $folder = Split-Path -Path $lockFile -Parent
    $null = New-Item -Path $folder -ItemType Directory -Force
    $noBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText((Join-Path -Path $folder -ChildPath '.gitignore'), "*`n", $noBom)

    $options = [System.IO.FileOptions]::DeleteOnClose
    $share = [System.IO.FileShare]::Read
    try {
        $lock = [System.IO.FileStream]::new($lockFile, 'OpenOrCreate', 'ReadWrite', $share, 4096, $options)
    } catch [System.IO.IOException] {
        # 32 is ERROR_SHARING_VIOLATION: another process has the file open.
        if (($_.Exception.GetBaseException().HResult -band 0xFFFF) -ne 32) {
            $text = "Cannot open the apply lock '$lockFile': $($_.Exception.GetBaseException().Message)"
            throw [GpoHammerException]::new($text, 'Precondition', $script:ApplyLockAdr)
        }
        $holder = & $script:ApplyLockHolderText -File $lockFile
        $text = "$($script:ApplyLockHeldText): $holder ($lockFile). Nothing was written;" +
        ' run again when it has finished'
        throw [GpoHammerException]::new($text, 'Precondition', $script:ApplyLockAdr)
    } catch [System.UnauthorizedAccessException] {
        $text = "Cannot open the apply lock '$lockFile': $($_.Exception.GetBaseException().Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:ApplyLockAdr)
    }

    $holderEntry = [ordered]@{
        Account   = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Computer  = [Environment]::MachineName
        StartedAt = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    }
    $bytes = $noBom.GetBytes(($holderEntry | ConvertTo-Json -Compress))
    $lock.SetLength(0)
    $lock.Write($bytes, 0, $bytes.Length)
    $lock.Flush($true)
    $lock
}
