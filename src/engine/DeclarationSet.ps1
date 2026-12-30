# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Import's content - ADR-0004 rule 10, project decisions 53, 54 and 69 to 73. Pure: every file's
# content, the bindings and the cleanup list, made from the domain snapshot. Writing them is
# Set-DeclarationSet's (src/adapters/DeclarationSet.ps1, whose script variables share this module's
# scope, hence the ImportContent prefix here).

$script:ImportContentAdr = 'docs/adr/0004-gpo-identity.md'

# Decision 572 item 5: a domain import refuses a GPO part by part. A part is a GPT file or folder, by its
# path from the GPT root with '/' (the directory objects below the container likewise), or what the GPO
# itself holds: its permissions, its WMI filter, or GPO for the rest (its name and status, and a refusal no
# one part explains). A refusal's part rides on its Data under ImportContentPartKey.
$script:ImportContentPartKey = 'GpoHammer.ImportPart'
$script:ImportContentPartGpo = 'GPO'
$script:ImportContentPartPermission = 'permissions'
$script:ImportContentPartFilter = 'wmiFilter'
$script:ImportContentPartFdeploy = 'User/Documents & Settings/fdeploy1.ini'

# The template properties a GPT part fills, for ImportContentPartMasked; none for a part no file holds.
$script:ImportContentPartProperty = {
    [CmdletBinding()]
    param ([string]$Part)

    $preference = [regex]::Match($Part, '^(?<side>Machine|User)/Preferences/(?<type>[A-Za-z]+)/\k<type>\.xml$')
    $sideFolder = [regex]::Match($Part, '^(?<side>Machine|User)/(?<file>Scripts|Registry\.pol)$')

    if ($Part -ceq 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf') {
        'SecurityTemplate'
    } elseif ($Part -ceq 'Machine/Microsoft/Windows NT/Audit/audit.csv') {
        'AdvancedAuditPolicy'
    } elseif ($Part -ceq 'User/Preferences/Drives/Drives.xml') {
        'UserDrives'
    } elseif ($preference.Success) {
        $preference.Groups['side'].Value + $preference.Groups['type'].Value + 'Xml'
    } elseif ($sideFolder.Success -and $sideFolder.Groups['file'].Value -ceq 'Scripts') {
        foreach ($kind in 'ScriptsIni', 'PsScriptsIni', 'StoredScript') {
            $sideFolder.Groups['side'].Value + $kind
        }
    } elseif ($sideFolder.Success) {
        $sideFolder.Groups['side'].Value + 'RegistryPol'
    } elseif ($Part -like 'User/Documents & Settings/fdeploy*.ini') {
        'FdeployIni'
        'FdeployStub'
    } elseif ($Part -ceq 'GPO.cmt') {
        'GpoComment'
    }
}

# A copy of Template without the parts in Skip, as if the GPT held none of them (decision 572 item 5): a
# refused part is not read again, and none of it is taken.
$script:ImportContentPartMasked = {
    [CmdletBinding()]
    param ([object]$Template, [string[]]$Skip)

    $masked = $Template.PSObject.Copy()

    foreach ($skipped in $Skip) {
        foreach ($property in @(& $script:ImportContentPartProperty -Part $skipped)) {
            $found = $masked.PSObject.Properties[$property]

            if ($null -ne $found -and $property -like '*StoredScript') {
                $found.Value = @()
            } elseif ($null -ne $found) {
                $found.Value = $null
            }
        }
    }

    $masked
}

# The part a refusal names: its Data's, else the GPT file its message names (a template read's "GPO
# '<name>' {<GUID>}, <file>: ", "Cannot read <file> of GPO", "holds '<side>\Scripts\...", a preference
# target's "Preference file '...\<file>' item"), else GPO.
$script:ImportContentPartFound = {
    [CmdletBinding()]
    param ([System.Exception]$Exception)

    $text = $Exception.Message
    $braced = '\{[0-9A-Fa-f-]{36}\}'
    $file = [regex]::Match($text, "^GPO '.*?' $braced, (?<file>[^:]+): ")
    $unread = [regex]::Match($text, '^Cannot read (?<file>.+?) of GPO ')
    $scripts = [regex]::Match($text, "^GPO '.*?' $braced holds (the folder )?'(?<side>Machine|User)\\Scripts")
    $target = [regex]::Match($text,
        "Preference file '[^']*?\\(?<file>(Machine|User)\\Preferences\\[^\\']+\\[^\\']+\.xml)' item ")

    if ($Exception.Data.Contains($script:ImportContentPartKey)) {
        [string]$Exception.Data[$script:ImportContentPartKey]
    } elseif ($file.Success) {
        $file.Groups['file'].Value.Replace('\', '/')
    } elseif ($unread.Success) {
        $unread.Groups['file'].Value.Replace('\', '/')
    } elseif ($scripts.Success) {
        "$($scripts.Groups['side'].Value)/Scripts"
    } elseif ($target.Success) {
        $target.Groups['file'].Value.Replace('\', '/')
    } else {
        $script:ImportContentPartGpo
    }
}

# The part of one kept refusal ({ Id, Part, Exception }): its Part, or for one kept without (the snapshot's
# as a spec fakes it), the part its exception names. Null for a refusal of no GPO.
$script:ImportContentPartOf = {
    [CmdletBinding()]
    param ([object]$Kept)

    $held = $Kept.PSObject.Properties['Part']

    if ($null -ne $held) {
        $held.Value
    } elseif ($null -ne $Kept.Id) {
        & $script:ImportContentPartFound -Exception $Kept.Exception
    }
}

# The reason code of a refusal (decision 579 item 6): the RuleId of the innermost GpoHammerException in its
# chain that holds one, else empty. A "<area>.wrapped" code only says a refusal was wrapped, so it never
# counts: the real reason is further in.
$script:ImportContentCode = {
    [CmdletBinding()]
    param ([object]$Exception)

    $code = ''
    $cause = $Exception

    while ($null -ne $cause) {
        if ($cause -is [GpoHammerException] -and -not [string]::IsNullOrEmpty([string]$cause.RuleId) -and
            -not ([string]$cause.RuleId).EndsWith('.wrapped', [System.StringComparison]::Ordinal)) {
            $code = [string]$cause.RuleId
        }

        $cause = $cause.InnerException
    }

    $code
}

# Every refused part of the GPO with this ID that Refusal holds, in reading order, as { Part, At, Reason,
# Code } (decisions 572 item 5, 579 item 6): At the item where it stopped, the refusal's Path when one is
# known, else the "item N" its message names, else empty; Reason its message without the GPO and file that
# the GPO and the part already name; Code the refusal's reason code, empty when it holds none.
$script:ImportContentPart = {
    [CmdletBinding()]
    param ([object]$Refusal, [guid]$Id)

    foreach ($kept in @($Refusal)) {
        if ($null -ne $kept -and $null -ne $kept.Id -and [guid]$kept.Id -eq $Id) {
            $at = ''
            $cause = $kept.Exception

            while ($null -ne $cause) {
                if ($cause -is [GpoHammerException] -and $null -ne $cause.Path -and $at.Length -eq 0) {
                    $at = [string]$cause.Path
                }

                $cause = $cause.InnerException
            }

            $item = [regex]::Match($kept.Exception.Message, '\bitem \d+\b')

            if ($at.Length -eq 0 -and $item.Success) {
                $at = $item.Value
            }

            [pscustomobject]@{
                Part   = [string](& $script:ImportContentPartOf -Kept $kept)
                At     = $at
                Reason = $kept.Exception.Message -replace "^GPO '.*?' \{[0-9A-Fa-f-]{36}\}(, [^:]+)?: ", ''
                Code   = & $script:ImportContentCode -Exception $kept.Exception
            }
        }
    }
}

# A GUID as SYSVOL and the bindings file spell it.
$script:ImportContentBraced = {
    [CmdletBinding()]
    param ([guid]$Id)

    '{' + $Id.ToString().ToUpperInvariant() + '}'
}

# Project decision 341: a GPO whose extension names list Software Installation, on either side, is
# refused for good; import and plan call this first (Drift.ps1 too). The CSE opens its bracket. Side
# limits it to those sides (a domain import skips a side already refused); the part is the side's
# Applications folder, where the packages are (decision 572 item 5).
$script:ImportContentSoftwareInstallation = {
    [CmdletBinding()]
    param ([object]$Container, [string[]]$Side = @('Machine', 'User'))

    $cse = (Get-ExtensionManifest).SoftwareInstallationCse

    foreach ($heldSide in $Side) {
        $held = [string]$Container."$($heldSide)ExtensionNames"

        if ($held.IndexOf("[$cse", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $sideName = @{ Machine = 'computer'; User = 'user' }[$heldSide]
            $text = "The GPO's $sideName side holds Software Installation, which GPOHammer refuses for good; " +
            'remove its packages in GPMC'
            $refused = [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0005-sysvol-write-model.md',
                'import.software-install', $null)
            $refused.Data[$script:ImportContentPartKey] = "$heldSide/Applications"
            throw $refused
        }
    }
}

# Runs one GPO's step of an import or a plan (Drift.ps1 calls it too). Project decision 340: a
# refusal from it names the GPO, by display name and GUID, unless its message already names it,
# either way; it keeps its category and ADR, and the refusal it wraps.
$script:ImportContentNamed = {
    [CmdletBinding()]
    param ([object]$Container, [string]$Name, [scriptblock]$Step, [hashtable]$Argument)

    try {
        & $Step @Argument
    } catch [GpoHammerException] {
        $refused = $_.Exception
        $text = $refused.Message

        $already = @("GPO $Name", "GPO definition '$Name'", "GPO '$($Container.DisplayName)'")

        if (@($already | Where-Object -FilterScript { $text.Contains($_) }).Count -gt 0) {
            throw
        }

        $named = "GPO '$($Container.DisplayName)'"

        # A GPO the plan will create has no GUID yet.
        if ([guid]$Container.Id -ne [guid]::Empty) {
            $named += ' ' + (& $script:ImportContentBraced -Id $Container.Id)
        }

        $named += ": $text"
        $wrapped = [GpoHammerException]::new($named, $refused.Category, $refused.Adr, 'import.wrapped', $refused)

        # Decision 572 item 5: the part the refusal names stays on it.
        if ($refused.Data.Contains($script:ImportContentPartKey)) {
            $wrapped.Data[$script:ImportContentPartKey] = $refused.Data[$script:ImportContentPartKey]
        }

        throw $wrapped
    }
}

# Whether Refusal, a list of { Id, Part, Exception } or null, holds one for the GPO with this ID: for
# this part of it, given Part, else for any.
$script:ImportContentRefused = {
    [CmdletBinding()]
    param ([object]$Refusal, [guid]$Id, [object]$Part = $null)

    $found = @($Refusal | Where-Object -FilterScript {
            $null -ne $_ -and $_.Id -eq $Id -and
            ($null -eq $Part -or (& $script:ImportContentPartOf -Kept $_) -ceq $Part)
        })
    $null -ne $Refusal -and $found.Count -gt 0
}

# Runs one step of a domain import. Project decisions 540 and 572 item 5: its refusal goes into
# Refusal, with the ID of the GPO it is about (null for none) and the part of the GPO it is about
# (Part, else the refusal's own, see ImportContentPartFound), and the import goes on; a part of a GPO
# already there is not added again, so a part keeps its first refusal. With no list, the refusal passes
# through. A step emits nothing when it is refused part way only if it emits at its end, so a caller
# asks ImportContentRefused.
$script:ImportContentKept = {
    [CmdletBinding()]
    param ([object]$Refusal, [object]$Id, [scriptblock]$Step, [hashtable]$Argument, [object]$Part = $null)

    try {
        & $Step @Argument
    } catch [GpoHammerException] {
        if ($null -eq $Refusal) {
            throw
        }

        $refusedPart = $null

        if ($null -ne $Id -and $null -ne $Part) {
            $refusedPart = [string]$Part
        } elseif ($null -ne $Id) {
            $refusedPart = & $script:ImportContentPartFound -Exception $_.Exception
        }

        if ($null -eq $Id -or -not (& $script:ImportContentRefused -Refusal $Refusal -Id $Id -Part $refusedPart)) {
            $Refusal.Add([pscustomobject]@{ Id = $Id; Part = $refusedPart; Exception = $_.Exception })
        }
    }
}

# Refuses a domain import for what Refusal holds, if anything (project decision 540): one refusal
# unchanged; several as one refusal listing each, its category theirs when they share one. Either
# way the thrown exception's Data holds the list under ImportContentListKey, one entry per refusal:
# { Id, Kind (GPO, WMI filter, or '' for a name or link order), Name, Exception, Part, At, Reason, Code },
# for a caller that lists them one per row (setup's refusal file); Part, At and Reason are
# ImportContentPart's for a GPO's refusal (a part of a GPO is one entry), else empty, empty and the
# message; Code is the refusal's reason code for every kind of entry. GpoName and FilterName map an ID to
# its name.
$script:ImportContentListKey = 'GpoHammer.ImportRefusal'

$script:ImportContentRefuse = {
    [CmdletBinding()]
    param ([object]$Refusal, [hashtable]$GpoName = @{}, [hashtable]$FilterName = @{})

    $all = @($Refusal | ForEach-Object -MemberName Exception)
    $entries = [System.Collections.Generic.List[object]]::new()

    foreach ($kept in @($Refusal)) {
        $entryKind = ''
        $entryName = ''

        if ($null -ne $kept.Id -and $GpoName.ContainsKey([string]$kept.Id)) {
            $entryKind = 'GPO'
            $entryName = $GpoName[[string]$kept.Id]
        } elseif ($null -ne $kept.Id -and $FilterName.ContainsKey([string]$kept.Id)) {
            $entryKind = 'WMI filter'
            $entryName = $FilterName[[string]$kept.Id]
        }

        $entry = [pscustomobject]@{
            Id = $kept.Id; Kind = $entryKind; Name = $entryName; Exception = $kept.Exception
            Part = ''; At = ''; Reason = $kept.Exception.Message
            Code = & $script:ImportContentCode -Exception $kept.Exception
        }

        # Decision 572 item 5: a GPO's refusal names its part.
        if ($null -ne $kept.Id -and $entryKind -ceq 'GPO') {
            $one = & $script:ImportContentPart -Refusal @($kept) -Id $kept.Id
            $entry.Part = $one.Part
            $entry.At = $one.At
            $entry.Reason = $one.Reason
        }

        $entries.Add($entry)
    }

    if ($all.Count -eq 1) {
        $all[0].Data[$script:ImportContentListKey] = $entries.ToArray()
        throw $all[0]
    }

    if ($all.Count -gt 1) {
        $text = "Import cannot take the domain as it is ($($all.Count) errors; each part of a GPO is listed " +
        'once, with its first error):'

        foreach ($one in $all) {
            $text += "`n  " + $one.Message.Replace("`n", "`n    ")
        }

        $categories = @($all | ForEach-Object -MemberName Category | Select-Object -Unique)
        $category = 'Precondition'

        if ($categories.Count -eq 1) {
            $category = $categories[0]
        }

        $listed = [GpoHammerException]::new($text, $category, $all[0].Adr, 'import.wrapped', $all[0])
        $listed.Data[$script:ImportContentListKey] = $entries.ToArray()
        throw $listed
    }
}

# A WMI filter's definition content. A refusal names the filter, as ImportContentNamed does a GPO.
$script:ImportContentFilter = {
    [CmdletBinding()]
    param ([object]$WmiFilter)

    try {
        (ConvertTo-WmiFilterDefinition -WmiFilter $WmiFilter).Content
    } catch [GpoHammerException] {
        $refused = $_.Exception
        $text = "WMI filter '$($WmiFilter.Name)' $(& $script:ImportContentBraced -Id $WmiFilter.Id): "
        $text += $refused.Message
        throw [GpoHammerException]::new($text, $refused.Category, $refused.Adr, 'import.wrapped', $refused)
    }
}

# Names each object, and an error line for each name a later object makes again. A name refused goes
# into Refusal, with the object's ID when it is a GPO, and that object gets no name. Emits one
# object: Name (each object to its name) and Errors.
$script:ImportContentName = {
    [CmdletBinding()]
    param ([object[]]$Object, [scriptblock]$NameOf, [scriptblock]$Describe, [string]$Plural, [string]$What,
        [string]$Fix, [object]$Refusal, [bool]$IsGpo = $false)

    $nameById = @{}
    $firstByName = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $errors = [System.Collections.Generic.List[string]]::new()

    foreach ($one in $Object) {
        $keptArgs = @{ Refusal = $Refusal; Id = $null; Step = $NameOf; Argument = @{ One = $one } }

        if ($IsGpo) {
            $keptArgs.Id = [guid]$one.Id
        }

        $name = & $script:ImportContentKept @keptArgs
        $earlier = $null

        if ($null -eq $name) {
            continue
        }

        if ($firstByName.TryGetValue($name, [ref]$earlier)) {
            $both = "$(& $Describe $earlier) and $(& $Describe $one)"
            $errors.Add("$Plural $both both make the $What '$name'; $Fix")
        } else {
            $firstByName[$name] = $one
        }

        $nameById[$one] = $name
    }

    [pscustomobject]@{ Name = $nameById; Errors = $errors.ToArray() }
}

# One cleanup in import's list, from a cleanup with its Part, Subject and Reason.
$script:ImportContentCleanup = {
    [CmdletBinding()]
    param ([string]$Kind, [string]$Definition, [object]$Item)

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ImportCleanup'
        Kind       = $Kind
        Definition = $Definition
        Part       = $Item.Part
        Subject    = $Item.Subject
        Reason     = $Item.Reason
    }
}

# Keys of a dictionary, sorted ordinally.
$script:ImportContentSorted = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Map)

    $keys = [string[]]@($Map.Keys)
    [array]::Sort($keys, [System.StringComparer]::Ordinal)
    , $keys
}

# The ID of the WMI filter a GPO points at, or null for none.
$script:ImportContentFilterId = {
    [CmdletBinding()]
    param ([object]$Container)

    if (-not [string]::IsNullOrEmpty($Container.WmiFilter)) {
        $null = $Container.WmiFilter -match '\{[0-9A-Fa-f-]{36}\}'
        [guid]$Matches[0]
    }
}

# Refuses a GPO whose WMI filter reference names no filter the domain holds.
$script:ImportContentNoFilter = {
    [CmdletBinding()]
    param ([object]$Container, [guid]$FilterId)

    $text = "GPO '$($Container.DisplayName)' points at the WMI filter " +
    "$(& $script:ImportContentBraced -Id $FilterId), which the domain does not hold; clear or fix it in GPMC"
    throw [GpoHammerException]::new($text, 'Precondition', 'docs/adr/0003-declaration-model.md',
        'import.wmi-filter-missing', $null)
}

# One side's certificates of a GPO, as Get-Certificate reads them; none without a Registry.pol.
$script:ImportContentCertificate = {
    [CmdletBinding()]
    param ([object]$Snapshot, [object]$Template, [string]$Side)

    $pol = $Template."${Side}RegistryPol"

    if ($null -ne $pol) {
        Get-Certificate -Side $Side -Record @($pol.Record) -NtAccountName $Snapshot.NtAccountName
    }
}

# A certificate file's name from its certificate (project decision 118 item 5): the subject's
# common name made as a definition name is, or the thumbprint in lower case when there is none or
# it makes an empty or too long name.
$script:ImportContentCertificateStem = {
    [CmdletBinding()]
    param ([byte[]]$Der)

    $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Der)
    $common = $null

    foreach ($part in $x509.SubjectName.EnumerateRelativeDistinguishedNames()) {
        if (-not $part.HasMultipleElements -and $part.GetSingleElementType().Value -eq '2.5.4.3') {
            $common = $part.GetSingleElementValue()
        }
    }

    $stem = ''

    if ($null -ne $common) {
        $stem = & $script:DefinitionNameNormal -Text $common
    }

    if ($stem.Length -eq 0 -or $stem.Length -gt $script:DefinitionNameMaximum) {
        $stem = $x509.Thumbprint.ToLowerInvariant()
    }

    $stem
}

# Names the certificate files import writes (project decision 118 item 5). Certificate holds the
# certificates, by thumbprint, each its DER; Existing the files policy/certificates/ already holds,
# by name. A certificate an existing file holds keeps that file's name. The rest take their stem;
# two that make one stem, or a stem an existing file has, take '-' and the first eight thumbprint
# digits. Emits one object: Name, thumbprint to file name, and File, each new file's name to DER.
$script:ImportContentCertificateName = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Certificate, [System.Collections.IDictionary]$Existing)

    $ignoring = [System.StringComparer]::OrdinalIgnoreCase
    $nameOf = [System.Collections.Generic.Dictionary[string, string]]::new($ignoring)
    $files = [System.Collections.Generic.SortedDictionary[string, byte[]]]::new([System.StringComparer]::Ordinal)
    $taken = [System.Collections.Generic.HashSet[string]]::new($ignoring)

    foreach ($pair in $Existing.GetEnumerator()) {
        $null = $taken.Add([string]$pair.Key)
        $hash = [System.Security.Cryptography.SHA1]::HashData([byte[]]$pair.Value)
        $thumbprint = [System.Convert]::ToHexString($hash)
        $nameOf[$thumbprint] = [string]$pair.Key
    }

    $byStem = [System.Collections.Generic.SortedDictionary[string, System.Collections.Generic.List[string]]]::new(
        [System.StringComparer]::Ordinal)
    $thumbprints = [string[]]@($Certificate.Keys)
    [array]::Sort($thumbprints, [System.StringComparer]::Ordinal)

    foreach ($thumbprint in $thumbprints) {
        if ($nameOf.ContainsKey($thumbprint)) {
            continue
        }

        $stem = & $script:ImportContentCertificateStem -Der ([byte[]]$Certificate[$thumbprint])

        if (-not $byStem.ContainsKey($stem)) {
            $byStem[$stem] = [System.Collections.Generic.List[string]]::new()
        }

        $byStem[$stem].Add($thumbprint)
    }

    foreach ($stem in $byStem.Keys) {
        $group = $byStem[$stem]
        $suffix = $group.Count -gt 1 -or $taken.Contains("$stem.cer")

        foreach ($thumbprint in $group) {
            $file = "$stem.cer"

            if ($suffix) {
                $file = "$stem-$($thumbprint.Substring(0, 8).ToLowerInvariant()).cer"
            }

            if (-not $taken.Add($file)) {
                $text = "Import cannot name the certificate $thumbprint's file: policy/certificates/$file is " +
                'taken; rename that file'
                throw [GpoHammerException]::new($text, 'Precondition', $script:ImportContentAdr,
                    'import.certificate-file-taken', $null)
            }

            $nameOf[$thumbprint] = $file
            $files[$file] = [byte[]]$Certificate[$thumbprint]
        }
    }

    [pscustomobject]@{ Name = $nameOf; File = $files }
}

# The stored scripts a GPT side's scripts inis name (PRD-0014, decision 203): each one a file
# entry, its GPT file the event's folder and the command line, ignoring case.
$script:ImportContentScriptNamed = {
    [CmdletBinding()]
    param ([object]$Template, [string]$Side)

    $gptFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($ini in @($Template."${Side}ScriptsIni", $Template."${Side}PsScriptsIni")) {
        if ($null -eq $ini) {
            continue
        }

        foreach ($heldEvent in @($ini.ScriptEvent)) {
            foreach ($entry in @($heldEvent.ScriptEntry)) {
                $null = $gptFiles.Add("$Side\Scripts\$($heldEvent.Name)\$($entry.CommandLine)")
            }
        }
    }

    foreach ($one in @($Template."${Side}StoredScript")) {
        if ($gptFiles.Contains($one.File)) {
            $one
        }
    }
}

# A stored script's script file in policy/scripts/ (decision 202): its stored name, reused when a
# file of that name, ignoring case, holds the same bytes, else the first free <base>-<n><ext> from 2.
# Taken holds every script file by name, existing and added; Added the ones this import writes.
$script:ImportContentScriptFile = {
    [CmdletBinding()]
    param ([object]$Stored, [object]$Taken, [object]$Added)

    $extension = [System.IO.Path]::GetExtension($Stored.Name)
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($Stored.Name)
    $bytes = [byte[]]$Stored.Content
    $file = $Stored.Name
    $number = 1

    if ($extension -eq '.yaml') {
        $text = "Import cannot store the script $($Stored.File) in policy/scripts/, which reads no .yaml file " +
        '; rename it in the GPO'
        throw [GpoHammerException]::new($text, 'Precondition', $script:ImportContentAdr,
            'import.script-yaml', $null)
    }

    while ($Taken.ContainsKey($file)) {
        if ([System.Linq.Enumerable]::SequenceEqual([byte[]]$Taken[$file], $bytes)) {
            break
        }

        $number++
        $file = "$stem-$number$extension"
    }

    if (-not $Taken.ContainsKey($file)) {
        $Taken[$file] = $bytes
        $Added[$file] = $bytes
    }

    $file
}

# A stored script folder an entry owns, as a folder in policy/scripts/ (decision 616 item 3): the repo
# folder name, reused when a folder of that name holds the same tree (relative paths ignoring case,
# bytes equal), else the first free <name>-<n> from 2. Tree is relative path -> bytes; Taken holds
# every folder by name, existing and added; Added the ones this import writes.
$script:ImportContentScriptFolder = {
    [CmdletBinding()]
    param ([string]$Name, [System.Collections.IDictionary]$Tree, [object]$Taken, [object]$Added)

    $folder = $Name
    $number = 1

    while ($Taken.ContainsKey($folder)) {
        $held = $Taken[$folder]
        $same = $held.Count -eq $Tree.Count

        foreach ($path in @($Tree.Keys)) {
            if (-not $same) {
                break
            }

            $same = $held.ContainsKey($path) -and
            [System.Linq.Enumerable]::SequenceEqual([byte[]]$held[$path], [byte[]]$Tree[$path])
        }

        if ($same) {
            break
        }

        $number++
        $folder = "$Name-$number"
    }

    if (-not $Taken.ContainsKey($folder)) {
        $copy = [System.Collections.Generic.SortedDictionary[string, byte[]]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)

        foreach ($path in @($Tree.Keys)) {
            $copy[[string]$path] = [byte[]]$Tree[$path]
        }

        $Taken[$folder] = $copy
        $Added[$folder] = $copy
    }

    $folder
}

# One GPO's definition content and its cleanups, as import lists them: what ConvertTo-GpoDefinition
# lists, then its Registry.pol files holding entries a later one cancels and its certificates' cleanups, then its
# empty content files. CertificateName names each certificate's file by thumbprint, and
# CertificateFile holds every certificate file, by name, for the read-back. ScriptTaken and
# ScriptAdded are ImportContentScriptFile's, shared by every GPO an import maps.
# The run machine's app package names, read the first time a run's import meets a firewall rule
# (decision 254 item 9, decision 255 item 3).
$script:ImportContentPackage = $null

# The apply group's held permission on one GPO (ADR-0010 rule 9): never emitted, as apply holds it at
# EditDeleteModifySecurity on every GPO; held any other way, one cleanup naming how, as apply changes it.
$script:ImportContentApplyGroup = {
    [CmdletBinding()]
    param ([object]$Held, [string]$Name)

    $plain = $Held.Level -ceq 'EditDeleteModifySecurity' -and -not $Held.DenyApply -and
    $null -eq $Held.Custom -and $null -eq $Held.Cleanup -and -not $Held.Dead

    if (-not $plain) {
        $how = @(
            if ($null -ne $Held.Level) { "held at $($Held.Level)" } else { 'held at no level' }
            if ($Held.DenyApply) { 'denied apply' }
            if ($null -ne $Held.Custom) { 'with custom entries' }
            if ($null -ne $Held.Cleanup) { $Held.Cleanup }
        ) -join ', '
        $reason = "the apply group in gpohammer.yaml, $how; apply sets it to EditDeleteModifySecurity"
        [pscustomobject]@{ Part = 'permissions.delegation'; Subject = $Name; Reason = $reason }
    }
}

# The ADMX policies an existing definition's content names on one side, as it spells them (decision 541
# item 8); none for no content.
$script:ImportContentPolicyName = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Existing, [string]$Side)

    $block = $Existing[@{ Machine = 'computer'; User = 'user' }[$Side]]

    if ($block -is [System.Collections.IDictionary] -and $null -ne $block['policies']) {
        foreach ($entry in $block['policies']) {
            [string]$entry['policy']
        }
    }
}

# The client extensions (upper case, none empty) one template policy gives a Registry.pol record it claims,
# as Get-AdmxRecord resolves them (decision 543 item 7): the element's, else the policy's. The routes are
# the ones the template's claims name (Get-AdmxPolicyDefinition): the policy's value, each element's value
# or list, an enum item's value list, and the enabled and disabled lists.
$script:ImportContentClaimExtension = {
    [CmdletBinding()]
    param ([object]$Definition, [object]$Record)

    $compare = [System.StringComparer]::OrdinalIgnoreCase
    $policyExtension = [string]$Definition.ClientExtension
    $routes = [System.Collections.Generic.List[object]]::new()

    if ($Definition.ValueName -ne '') {
        $routes.Add(@($Definition.Key, $Definition.ValueName, $false, $policyExtension))
    }

    foreach ($element in $Definition.Element) {
        $owner = $policyExtension

        if ([string]$element.ClientExtension -ne '') {
            $owner = [string]$element.ClientExtension
        }

        if ($element.Kind -eq 'list') {
            $routes.Add(@($element.Key, '', $true, $owner))
        } elseif ($element.ValueName -ne '') {
            $routes.Add(@($element.Key, $element.ValueName, $false, $owner))
        }

        foreach ($choice in $element.Item) {
            foreach ($entry in $choice.ValueList) {
                $routes.Add(@($entry.Key, $entry.ValueName, $false, $owner))
            }
        }
    }

    foreach ($entry in @($Definition.EnabledList) + @($Definition.DisabledList)) {
        $routes.Add(@($entry.Key, $entry.ValueName, $false, $policyExtension))
    }

    $valueName = [string]$Record.Value
    $isClear = $compare.Equals($valueName, $script:AdmxClearValue)

    if ($valueName.StartsWith($script:AdmxDeletePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $valueName = $valueName.Substring($script:AdmxDeletePrefix.Length)
    }

    $found = foreach ($route in $routes) {
        $atKey = $compare.Equals($route[0], $Record.Key)
        $atValue = $route[2] -or (-not $isClear -and $compare.Equals($route[1], $valueName))

        if ($atKey -and $atValue -and $route[3] -ne '') {
            ([string]$route[3]).ToUpperInvariant()
        }
    }

    @($found | Select-Object -Unique)
}

# One side's Registry.pol records as import keeps them (decision 543 items 1 and 5): the records'
# effect (Get-RegistryPolEffect), read as ADMX policies where whole policies explain it
# (Get-AdmxReading), and the rest raw. Returns Policy (the kept policies), Raw (the reading's raw
# records and the records no policy claims, Get-RawRegistrySetting's, in effect order), Cleanup (a
# GpoHammer.Cleanup per record a later one cancels) and Unused (each policy the reading did not use).
# ExtensionName is the live side's client extension GUIDs, which settle a tie that differs only by
# client extension (item 7), or $null when they are unknown.
$script:ImportContentRegistry = {
    [CmdletBinding()]
    param ([pscustomobject]$CentralStore, [string]$Side, [object[]]$Record, [string[]]$DeclaredName = @(),
        [string[]]$ExtensionName = $null)

    $effect = Get-RegistryPolEffect -Side $Side -Record @($Record)
    $kept = @($effect.Record)
    $readingArgs = @{
        CentralStore = $CentralStore
        Side         = $Side
        Record       = $kept
        DeclaredName = @($DeclaredName)
    }

    if ($null -ne $ExtensionName) {
        $readingArgs['ExtensionName'] = $ExtensionName
    }

    $reading = Get-AdmxReading @readingArgs
    $unclaimed = @(Get-RawRegistrySetting -CentralStore $CentralStore -Side $Side -Record $kept)
    $isRaw = [System.Collections.Generic.HashSet[object]]::new(
        [System.Collections.Generic.ReferenceEqualityComparer]::Instance)

    foreach ($item in @($reading.Raw) + $unclaimed) {
        $null = $isRaw.Add($item)
    }

    $policy = @($reading.Policy)
    $rawRecord = @($kept | Where-Object -FilterScript { $isRaw.Contains($_) })
    $listed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($guid in @($ExtensionName)) {
        if (-not [string]::IsNullOrEmpty($guid)) {
            $null = $listed.Add($guid)
        }
    }

    # Item 7: a raw record takes the one extension the policies that claim it name, when the live list has it.
    $claim = @()

    if ($null -ne $ExtensionName -and $rawRecord.Count -gt 0) {
        $claim = @(Get-AdmxClaim -CentralStore $CentralStore -Side $Side -Record $rawRecord)
    }

    # A copy, so the live file's own record objects stay as read. Get-AdmxClaim gives one claim per record.
    $rawRecord = @(for ($at = 0; $at -lt $rawRecord.Count; $at++) {
            $item = $rawRecord[$at]
            $named = @()

            if ($at -lt $claim.Count) {
                $named = @(@(foreach ($definition in $claim[$at].Definition) {
                            & $script:ImportContentClaimExtension -Definition $definition -Record $item
                        }) | Select-Object -Unique)
            }

            $extension = if ($named.Count -eq 1 -and $listed.Contains($named[0])) { $named[0] } else { '' }
            $copy = $item.PSObject.Copy()
            Add-Member -InputObject $copy -NotePropertyName ClientExtension -NotePropertyValue $extension -Force
            $copy
        })

    # Item 7: a policy states an override only where the live list disagrees with its template.
    if ($null -ne $ExtensionName) {
        foreach ($one in $policy) {
            $template = @(Get-AdmxRecord -Side $Side -Policy @($one) | ForEach-Object -MemberName ClientExtension |
                    Where-Object -FilterScript { -not [string]::IsNullOrEmpty($_) } |
                    ForEach-Object -Process { $_.ToUpperInvariant() } | Select-Object -Unique)
            $live = @($template | Where-Object -FilterScript { $listed.Contains($_) })

            # One override replaces every record's extension, so only none or a single listed one can state it.
            if ($template.Count -gt $live.Count -and $live.Count -le 1) {
                $one.ClientExtensionOverride = if ($live.Count -eq 1) { $live[0] } else { 'none' }
            }
        }
    }

    [pscustomobject]@{
        PSTypeName = 'GpoHammer.ImportRegistryReading'
        Policy     = $policy
        Raw        = $rawRecord
        Cleanup    = @($effect.Cleanup)
        Unused     = @($reading.Unused)
    }
}

$script:ImportContentGpo = {
    [CmdletBinding()]
    param ([object]$Snapshot, [object]$Container, [object]$Template, [string]$Name, [string]$FilterName,
        [System.Collections.IDictionary]$CertificateName, [System.Collections.IDictionary]$CertificateFile,
        [object]$ScriptTaken, [object]$ScriptAdded, [bool]$Expanded, [object]$ApplyGroup = $null,
        [System.Collections.IDictionary]$Existing = @{}, [string[]]$Skip = @(), [hashtable]$Track = @{},
        [object]$FolderTaken = $null, [object]$FolderAdded = $null)

    # Decision 572 item 5: the parts in Skip, refused already, are not read (ImportContentGpoRead masks
    # the template's files; the permissions and Applications folders are skipped here); Track.Part names
    # the part being read (null for a step whose refusal names its own part), for ImportContentGpoPart.
    $Track.Part = $null
    $sideLeft = @('Machine', 'User' | Where-Object -FilterScript { "$_/Applications" -cnotin $Skip })
    & $script:ImportContentSoftwareInstallation -Container $Container -Side $sideLeft
    $store = $Snapshot.CentralStore
    # Project decision 295: every OU and site a held preference target names, held by the domain.
    & $script:PreferenceTargetHeld -Template $Template -Presence $Snapshot.ScopePresence
    $Track.Part = $script:ImportContentPartPermission
    $heldPermission = @()

    if ($script:ImportContentPartPermission -cnotin $Skip) {
        $permissionArgs = @{
            DirectoryAccessList = $Container.AccessList
            SysvolAccessList    = $Template.AccessList
            DomainSid           = $Snapshot.DomainSid
            NtAccountName       = $Snapshot.NtAccountName
        }
        $heldPermission = @(Get-GpoPermission @permissionArgs)
    }

    $groupCleanup = @()

    # ADR-0010 rule 9: the apply group is implicit on every GPO, so no definition declares it.
    if ($null -ne $ApplyGroup) {
        $groupHeld = @($heldPermission | Where-Object -FilterScript { $_.Principal.Sid -ceq $ApplyGroup.Sid })
        $heldPermission = @($heldPermission | Where-Object -FilterScript { $_.Principal.Sid -cne $ApplyGroup.Sid })
        $groupCleanup = @(foreach ($one in $groupHeld) {
                & $script:ImportContentApplyGroup -Held $one -Name $ApplyGroup.Name
            })
    }

    $settings = @()
    $Track.Part = 'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf'

    if ($null -ne $Template.SecurityTemplate) {
        $settingArgs = @{
            SecurityTemplate = $Template.SecurityTemplate
            NtAccountName    = $Snapshot.NtAccountName
        }
        $settings = @(Get-SecurityTemplateSetting @settingArgs)
    }

    $driveMaps = @()
    $Track.Part = 'User/Preferences/Drives/Drives.xml'

    if ($null -ne $Template.UserDrives) {
        # Project decision 145: each target group named as the directory names it; a dead one refused.
        $mapArgs = @{ PreferenceFile = $Template.UserDrives; NtAccountName = $Snapshot.NtAccountName }
        $driveMaps = @(Get-PreferenceDriveMap @mapArgs)
    }

    $subcategories = @()
    $auditEntries = @()
    $auditFormReason = ''
    $Track.Part = 'Machine/Microsoft/Windows NT/Audit/audit.csv'

    # PRD-0020; ADR-0009 rule 7: a global audit entry whose SID is dead is listed as a cleanup.
    if ($null -ne $Template.AdvancedAuditPolicy) {
        $subcategories = @(Get-AuditSubcategory -AdvancedAuditPolicy $Template.AdvancedAuditPolicy)
        $auditArgs = @{
            AdvancedAuditPolicy = $Template.AdvancedAuditPolicy
            DomainSid           = $Snapshot.DomainSid
            NtAccountName       = $Snapshot.NtAccountName
        }
        $auditEntries = @(Get-GlobalAuditEntry @auditArgs)
        # Decision 613 item 3: a file in auditpol /backup's form is read as GPMC's settings; apply writes it
        # again in GPMC's form, so import lists that as one cleanup.
        $auditFormReason = -join @(& $script:AuditHeldForm -AdvancedAuditPolicy $Template.AdvancedAuditPolicy)
    }

    $parts = @{
        Permission              = $heldPermission
        SecurityTemplateSetting = $settings
        AuditSubcategory        = $subcategories
        GlobalAuditEntry        = $auditEntries
        UserPreferenceDriveMap  = $driveMaps
        DisplayName             = $Container.DisplayName
        Flags                   = $Container.Flags
        WmiFilter               = $FilterName
        Comment                 = $Template.GpoComment
    }
    $scriptNames = [System.Collections.Generic.Dictionary[string, string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)
    $folderNames = [System.Collections.Generic.Dictionary[string, string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase)

    $folderHeld = $FolderTaken
    $folderNew = $FolderAdded

    if ($null -eq $folderHeld) {
        $folderHeld = [System.Collections.Generic.Dictionary[string, object]]::new(
            [System.StringComparer]::OrdinalIgnoreCase)
        $folderNew = [System.Collections.Generic.SortedDictionary[string, object]]::new(
            [System.StringComparer]::Ordinal)
    }

    $notes = [System.Collections.Generic.List[string]]::new()
    $registryCleanup = @{}

    foreach ($side in 'Machine', 'User') {
        $Track.Part = "$side/Scripts"
        # PRD-0014: the side's scripts inis and stored scripts, each one an entry names given its file.
        $parts["${side}ScriptsIni"] = $Template."${side}ScriptsIni"
        $parts["${side}PsScriptsIni"] = $Template."${side}PsScriptsIni"
        $parts["${side}StoredScript"] = @($Template."${side}StoredScript")

        # Decision 616 item 3: an entry whose name has a \ owns the folder it names, every file in it.
        $ownedFolder = [System.Collections.Generic.List[string]]::new()

        foreach ($stored in @(& $script:ImportContentScriptNamed -Template $Template -Side $side)) {
            if ($stored.Name.Contains('\')) {
                $prefix = $stored.File.Substring(0, $stored.File.Length - $stored.Name.Length)
                $owned = $prefix + $stored.Name.Split('\')[0]

                if (-not $ownedFolder.Contains($owned)) {
                    $ownedFolder.Add($owned)
                }

                continue
            }

            $fileArgs = @{ Stored = $stored; Taken = $ScriptTaken; Added = $ScriptAdded }
            $scriptNames[$stored.File] = & $script:ImportContentScriptFile @fileArgs
        }

        foreach ($owned in $ownedFolder) {
            $tree = [System.Collections.Generic.Dictionary[string, byte[]]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)

            foreach ($under in @($Template."${side}StoredScript")) {
                if ($under.File.StartsWith("$owned\", [System.StringComparison]::OrdinalIgnoreCase)) {
                    $tree[$under.File.Substring($owned.Length + 1)] = [byte[]]$under.Content
                }
            }

            $folderArgs = @{
                Name  = $owned.Substring($owned.LastIndexOf('\') + 1)
                Tree  = $tree
                Taken = $folderHeld
                Added = $folderNew
            }
            $folderNames[$owned] = & $script:ImportContentScriptFolder @folderArgs
        }

        $Track.Part = "$side/Registry.pol"
        $records = @()
        $pol = $Template."${side}RegistryPol"

        if ($null -ne $pol) {
            $records = @($pol.Record)
        }

        # PRD-0017: the firewall's records are read by the firewall alone.
        $records = @(& $script:FirewallOther -Side $side -Record $records)
        # PRD-0023: AppLocker's records likewise, by AppLocker alone.
        $records = @(& $script:RuleCollectionOther -Side $side -Record $records)
        $declaredName = [string[]]@(& $script:ImportContentPolicyName -Existing $Existing -Side $side)
        # Decision 543 item 7: the live side's client extensions settle a tie that differs only by them.
        $liveNames = Get-ExtensionName -Value ([string]$Container."$($side)ExtensionNames")
        $registryArgs = @{
            CentralStore  = $store
            Side          = $side
            Record        = $records
            DeclaredName  = $declaredName
            ExtensionName = [string[]]@($liveNames.Entry | ForEach-Object -MemberName Cse)
        }
        $registry = & $script:ImportContentRegistry @registryArgs
        $parts["${side}AdmxPolicy"] = @($registry.Policy)
        $registryCleanup[$side] = @($registry.Cleanup)

        # Decision 541 item 9: each choice between equivalent policies is a note, not a cleanup.
        foreach ($policy in $parts["${side}AdmxPolicy"]) {
            $others = @($policy.PSObject.Properties['Equivalent']?.Value)

            if ($others.Count -gt 0 -and $null -ne $others[0]) {
                $quoted = @($others | ForEach-Object -Process { "'$_'" })
                $notes.Add("gpos/$Name.yaml uses ADMX policy '$($policy.Name)' on the $side side; equivalent: " +
                    ($quoted -join ', '))
            }
        }

        # Decision 557 item 3: each XP-era firewall policy, and each raw setting on its keys, is a note.
        $xpNamed = [System.Collections.Generic.List[string]]::new()

        foreach ($policy in $parts["${side}AdmxPolicy"]) {
            # Every WindowsFirewall.admx policy but the IPsec bypass writes the XP-era template's keys.
            $policyName = [string]$policy.PSObject.Properties['Name']?.Value

            if ($policyName -like 'WindowsFirewall:WF_*' -and $policyName -cne $script:FirewallIpsecBypass) {
                $xpNamed.Add($policyName)
            }
        }

        foreach ($item in $registry.Raw) {
            if ((& $script:FirewallXpKey -Key $item.Key) -and -not $xpNamed.Contains($item.Key)) {
                $xpNamed.Add($item.Key)
            }
        }

        foreach ($xp in $xpNamed) {
            $notes.Add("gpos/$Name.yaml holds '$xp' on the $side side: an XP-era Windows Firewall setting " +
                'that current Windows still applies; consider moving it to firewall rules')
        }

        # Decision 543 items 1 and 5: each policy the reading did not use, and each subkey delete kept.
        foreach ($notUsed in $registry.Unused) {
            $notes.Add("gpos/$Name.yaml keeps the $side side's '$($notUsed.Name)' data as raw registry " +
                "settings: $($notUsed.Reason)")
        }

        $parts["${side}RawRegistrySetting"] = @($registry.Raw)

        foreach ($item in $registry.Raw) {
            if ([string]$item.Value -ieq $script:AdmxDeleteKeysValue) {
                $paths = @(& $script:RegistryPolEffectDeletedPath -Item $item)

                if ($paths.Count -gt 0) {
                    $quoted = @($paths | ForEach-Object -Process { "'$_'" })
                    $notes.Add("gpos/$Name.yaml keeps a subkey delete in '$($item.Key)' on the $side side: a " +
                        "client deletes $($quoted -join ', ') with its values and subkeys before the values " +
                        'below it are written')
                } else {
                    $notes.Add("gpos/$Name.yaml keeps a subkey delete in '$($item.Key)' on the $side side; " +
                        'current Windows ignores it')
                }
            }
        }

        $certificates = @(& $script:ImportContentCertificate -Snapshot $Snapshot -Template $Template -Side $side)

        foreach ($one in $certificates) {
            $one.File = $CertificateName[$one.Thumbprint]
        }

        $parts["${side}Certificate"] = $certificates
        $registryItems = @()
        $registryCollections = @()
        $Track.Part = "$side/Preferences/Registry/Registry.xml"
        $xml = $Template."${side}RegistryXml"

        if ($null -ne $xml) {
            $itemArgs = @{ PreferenceFile = $xml; Side = $side; NtAccountName = $Snapshot.NtAccountName }
            $registryItems = @(Get-PreferenceRegistryItem @itemArgs)
            $registryCollections = @(Get-PreferenceRegistryCollection @itemArgs)
        }

        $parts["${side}PreferenceRegistryItem"] = $registryItems
        $parts["${side}PreferenceRegistryCollection"] = $registryCollections
        $managedFiles = @()
        $Track.Part = "$side/Preferences/Files/Files.xml"
        $xml = $Template."${side}FilesXml"

        if ($null -ne $xml) {
            $itemArgs = @{ PreferenceFile = $xml; NtAccountName = $Snapshot.NtAccountName }
            $managedFiles = @(Get-PreferenceManagedFile @itemArgs)
        }

        $parts["${side}PreferenceManagedFile"] = $managedFiles
        $managedFolders = @()
        $Track.Part = "$side/Preferences/Folders/Folders.xml"
        $xml = $Template."${side}FoldersXml"

        if ($null -ne $xml) {
            $itemArgs = @{ PreferenceFile = $xml; NtAccountName = $Snapshot.NtAccountName }
            $managedFolders = @(Get-PreferenceManagedFolder @itemArgs)
        }

        $parts["${side}PreferenceManagedFolder"] = $managedFolders
        $shortcuts = @()
        $Track.Part = "$side/Preferences/Shortcuts/Shortcuts.xml"
        $xml = $Template."${side}ShortcutsXml"

        if ($null -ne $xml) {
            $itemArgs = @{ PreferenceFile = $xml; NtAccountName = $Snapshot.NtAccountName }
            $shortcuts = @(Get-PreferenceShortcut @itemArgs)
        }

        $parts["${side}PreferenceShortcut"] = $shortcuts
        $scheduledTasks = @()
        $Track.Part = "$side/Preferences/ScheduledTasks/ScheduledTasks.xml"
        $xml = $Template."${side}ScheduledTasksXml"

        if ($null -ne $xml) {
            $itemArgs = @{ PreferenceFile = $xml; NtAccountName = $Snapshot.NtAccountName; Side = $side }
            $scheduledTasks = @(Get-PreferenceScheduledTask @itemArgs)
        }

        $parts["${side}PreferenceScheduledTask"] = $scheduledTasks
        $localGroups = @()
        $localUsers = @()
        $Track.Part = "$side/Preferences/Groups/Groups.xml"
        $xml = $Template."${side}GroupsXml"

        # ADR-0009 rule 7: a member whose SID is dead is stripped, and listed as a cleanup below.
        if ($null -ne $xml) {
            $itemArgs = @{ PreferenceFile = $xml; NtAccountName = $Snapshot.NtAccountName }
            $localGroups = @(Get-PreferenceLocalGroup @itemArgs -Side $side)
            $localUsers = @(Get-PreferenceLocalUser @itemArgs)
        }

        $parts["${side}PreferenceLocalGroup"] = $localGroups
        $parts["${side}PreferenceLocalUser"] = $localUsers
        $sideSettings = [System.Collections.Generic.List[object]]::new()

        # One preference setting type's file at a time, so a refusal names its file.
        foreach ($row in $script:PreferenceSettingData.types) {
            $typeFile = $Template.PSObject.Properties["$side$($row.type)Xml"]

            if ($null -ne $typeFile) {
                $Track.Part = "$side/Preferences/$($row.type)/$($row.type).xml"
                $settingArgs = @{
                    Template      = [pscustomobject]@{ $typeFile.Name = $typeFile.Value }
                    Side          = $side
                    NtAccountName = $Snapshot.NtAccountName
                }
                $sideSettings.AddRange([object[]]@(& $script:PreferenceSettingHeld @settingArgs))
            }
        }

        $parts["${side}PreferenceSetting"] = @($sideSettings.ToArray())
    }

    $parts['ScriptFileName'] = $scriptNames
    $parts['ScriptFolderName'] = $folderNames

    foreach ($side in 'Machine', 'User') {
        $emptyFolder = $Template.PSObject.Properties["${side}ScriptFolder"]
        $parts["${side}ScriptFolder"] = [object[]]@(if ($null -ne $emptyFolder) { $emptyFolder.Value })
    }

    $parts['GpoId'] = [string]$Container.Id
    $redirected = @()
    $Track.Part = $script:ImportContentPartFdeploy

    if ($null -ne $Template.FdeployIni -and
        $true -eq $Template.FdeployIni.PSObject.Properties['VersionZero']?.Value) {
        $Track.Part = 'User/Documents & Settings/fdeploy.ini'
    }

    # PRD-0016: the redirected folders; a dead group SID is read with no name, a cleanup (decision 241).
    if ($null -ne $Template.FdeployIni) {
        $redirectArgs = @{ FdeployIni = $Template.FdeployIni; NtAccountName = $Snapshot.NtAccountName }
        $redirected = @(Get-RedirectedFolder @redirectArgs)
    }

    $parts['UserRedirectedFolder'] = $redirected
    $Track.Part = 'Machine/Registry.pol'

    # PRD-0017: the firewall's profiles and rules; an app package is named when this machine knows it.
    $machineRecords = @(if ($null -ne $Template.MachineRegistryPol) { $Template.MachineRegistryPol.Record })
    $heldRules = @((& $script:FirewallClaim -Record $machineRecords).Claimed |
            Where-Object -FilterScript { $_.Key -like '*\FirewallRules' })

    if ($heldRules.Count -gt 0 -and $null -eq $script:ImportContentPackage) {
        $script:ImportContentPackage = Get-AppContainerMapping
    }

    $firewallArgs = @{
        RegistryPol         = $Template.MachineRegistryPol
        NtAccountName       = $Snapshot.NtAccountName
        AppContainerMapping = if ($heldRules.Count -gt 0) { $script:ImportContentPackage } else { @{} }
        DomainSid           = $Snapshot.DomainSid
    }
    $parts['Firewall'] = & $script:FirewallHeld @firewallArgs
    # PRD-0023: the AppLocker rule collections.
    $appLockerArgs = @{ RegistryPol = $Template.MachineRegistryPol; NtAccountName = $Snapshot.NtAccountName }
    $parts['AppLocker'] = & $script:RuleCollectionHeld @appLockerArgs
    # PRD-0024, PRD-0026 and PRD-0025: the wired and wireless policies and the deployed printers,
    # which the snapshot aligns with its containers (ADR-0022 rule 10).
    $heldContainers = @($Snapshot.GroupPolicyContainer)

    for ($at = 0; $at -lt $heldContainers.Count; $at++) {
        if ([guid]$heldContainers[$at].Id -eq [guid]$Container.Id) {
            $parts['WiredPolicy'] = @($Snapshot.WiredPolicy)[$at]
            $parts['WirelessPolicy'] = @($Snapshot.WirelessPolicy)[$at]
            $parts['DeployedPrinter'] = @($Snapshot.DeployedPrinter)[$at]
        }
    }

    # The rest is about the GPO as a whole.
    $Track.Part = $script:ImportContentPartGpo
    $definition = ConvertTo-GpoDefinition @parts
    $listed = [System.Collections.Generic.List[object]]::new()

    foreach ($cleanup in @($definition.Cleanup) + $groupCleanup) {
        $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $cleanup))
    }

    # Decision 531: a held registry collection a sibling's name renames, by its key path.
    foreach ($side in 'Machine', 'User') {
        $sideName = @{ Machine = 'computer'; User = 'user' }[$side]

        foreach ($heldCollection in @($parts["${side}PreferenceRegistryCollection"])) {
            $renaming = $heldCollection.PSObject.Properties['Cleanup']?.Value

            if (-not [string]::IsNullOrEmpty($renaming)) {
                $renamed = [pscustomobject]@{
                    Part    = "$sideName.preferences.registryCollections"
                    Subject = (@($heldCollection.Path) + @($heldCollection.Name)) -join ' / '
                    Reason  = $renaming
                }
                $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $renamed))
            }
        }
    }

    # Decision 54: the compare finds a Registry.pol file holding entries a later one cancels (decision
    # 543 item 5), so the content just made is compared with the GPO's own files; only the file's
    # cleanup is taken.
    $fromArgs = @{
        CentralStore    = $store
        Content         = $definition.Content
        CertificateFile = $CertificateFile
        ScriptFile      = $ScriptTaken
        ScriptFolder    = $folderHeld
    }
    $declared = ConvertFrom-GpoDefinition @fromArgs

    # Decision 167: only the compare finds a preference item's image GPMC would not write, or a local
    # group's dead member (ADR-0009 rule 7).
    $preferenceCleanup = @(
        Compare-PreferenceDriveMap -Gpo $Name -Current $parts['UserPreferenceDriveMap'] -Desired @(
            $declared.UserPreferenceDriveMap)
        foreach ($side in 'Machine', 'User') {
            $types = @('RegistryItem', 'ManagedFile', 'ManagedFolder', 'Shortcut', 'ScheduledTask', 'LocalGroup',
                'LocalUser')

            foreach ($type in $types) {
                $compareArgs = @{
                    Gpo     = $Name
                    Side    = $side
                    Current = $parts["${side}Preference$type"]
                    Desired = @($declared."${side}Preference$type")
                }
                & "Compare-Preference$type" @compareArgs
            }

            $declaredSetting = $declared.PSObject.Properties["${side}PreferenceSetting"]
            $settingArgs = @{
                Gpo     = $Name
                Side    = $side
                Current = $parts["${side}PreferenceSetting"]
                Desired = @(if ($null -ne $declaredSetting) { $declaredSetting.Value })
            }
            & $script:PreferenceSettingDrift @settingArgs
        }

        # Decision 235: only the compare finds a Not configured folder, or a stub with no folder.
        $redirectArgs = @{
            Gpo         = $Name
            Current     = $redirected
            Desired     = @(& $script:RedirectedFolderOf -Definition $declared)
            FdeployStub = $Template.FdeployStub
        }
        Compare-RedirectedFolder @redirectArgs
    )

    # Decision 235: a redirected folder's leftover is found by the definition and by the compare; it
    # is listed once.
    foreach ($item in $preferenceCleanup) {
        if (-not [string]::IsNullOrEmpty($item.Cleanup)) {
            $twice = @($listed | Where-Object -FilterScript {
                    $_.Part -ceq $item.Part -and $_.Subject -ceq $item.Subject -and $_.Reason -ceq $item.Cleanup
                }).Count -gt 0

            if (-not $twice) {
                $found = [pscustomobject]@{ Part = $item.Part; Subject = $item.Subject; Reason = $item.Cleanup }
                $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $found))
            }
        }
    }

    foreach ($side in 'Machine', 'User') {
        # Decision 543 item 5: a record a later one cancels is imported as the result, with a cleanup.
        foreach ($cancelled in $registryCleanup[$side]) {
            $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $cancelled))
        }

        $polArgs = @{
            Gpo          = $Name
            CentralStore = $store
            Side         = $side
            Current      = $Template."${side}RegistryPol"
            Desired      = $declared
        }

        foreach ($item in @(Compare-RegistryPolFile @polArgs)) {
            if ($item.Part -eq 'file' -and -not [string]::IsNullOrEmpty($item.Cleanup)) {
                $found = [pscustomobject]@{ Part = 'file'; Subject = $item.Subject; Reason = $item.Cleanup }
                $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $found))
            }
        }

        # Project decision 118 items 8 and 10: only the compare finds the certificates' cleanups.
        $certificateArgs = @{
            Gpo           = $Name
            Side          = $side
            Current       = $Template."${side}RegistryPol"
            Desired       = $declared
            NtAccountName = $Snapshot.NtAccountName
        }

        foreach ($item in @(Compare-Certificate @certificateArgs)) {
            if (-not [string]::IsNullOrEmpty($item.Cleanup)) {
                $found = [pscustomobject]@{ Part = $item.Part; Subject = $item.Subject; Reason = $item.Cleanup }
                $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $found))
            }
        }
    }

    if ($auditFormReason.Length -gt 0) {
        $found = [pscustomobject]@{
            Part    = 'computer.advancedAuditPolicy'
            Subject = 'audit.csv'
            Reason  = $auditFormReason
        }
        $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $found))
    }
    foreach ($empty in @(Get-EmptyContentFile -GroupPolicyTemplate @($Template))) {
        $found = [pscustomobject]@{ Part = 'file'; Subject = $empty.Path; Reason = $empty.Reason }
        $listed.Add((& $script:ImportContentCleanup -Kind 'gpo' -Definition $Name -Item $found))
    }

    # Project decision 210: a preference field at its default is left out, unless asked for in full.
    $content = $definition.Content

    if (-not $Expanded) {
        $content = ConvertTo-CompactDefinition -Content $content
    }

    [pscustomobject]@{
        Content          = $content
        Cleanup          = $listed.ToArray()
        Note             = $notes.ToArray()
        ScriptFolderName = $folderNames
    }
}

# ImportContentGpo for a domain import (decision 572 item 5): its refusal carries the part it was
# reading, unless it names its own.
$script:ImportContentGpoPart = {
    [CmdletBinding()]
    param ([hashtable]$Argument)

    $track = @{ Part = $null }

    try {
        & $script:ImportContentGpo @Argument -Track $track
    } catch [GpoHammerException] {
        $refused = $_.Exception

        if ($null -ne $track.Part -and -not $refused.Data.Contains($script:ImportContentPartKey)) {
            $refused.Data[$script:ImportContentPartKey] = $track.Part
        }

        throw
    }
}

# One GPO's content for a domain import, read part by part (decision 572 item 5): a refused part goes
# into Refusal and the GPO is read again without it, until no part is left to refuse; a part keeps its
# first refusal. A refusal of the GPO as a whole ends the reading, and once a part is refused, one is
# not kept (the masked GPO no longer holds what it was refused against). Skip names the parts refused
# already. Emits the content only when nothing of the GPO is refused.
$script:ImportContentGpoRead = {
    [CmdletBinding()]
    param ([object]$Refusal, [object]$Container, [string]$Name, [hashtable]$Argument, [string[]]$Skip = @())

    $refusedPart = [System.Collections.Generic.List[string]]::new()
    $refusedPart.AddRange([string[]]@($Skip))
    $mapped = $null
    $reading = $true

    while ($reading) {
        $reading = $false
        $gpoArgs = $Argument.Clone()
        $gpoArgs['Skip'] = $refusedPart.ToArray()

        if ($refusedPart.Count -gt 0 -and $null -ne $Argument.Template) {
            $maskArgs = @{ Template = $Argument.Template; Skip = $refusedPart.ToArray() }
            $gpoArgs['Template'] = & $script:ImportContentPartMasked @maskArgs
        }
        $namedArgs = @{
            Container = $Container
            Name      = $Name
            Step      = $script:ImportContentGpoPart
            Argument  = @{ Argument = $gpoArgs }
        }
        $oneRead = [System.Collections.Generic.List[object]]::new()
        $keptArgs = @{
            Refusal  = $oneRead
            Id       = [guid]$Container.Id
            Step     = $script:ImportContentNamed
            Argument = $namedArgs
        }
        $mapped = & $script:ImportContentKept @keptArgs

        foreach ($kept in $oneRead) {
            $whole = $kept.Part -ceq $script:ImportContentPartGpo

            if ((-not $whole -or $refusedPart.Count -eq 0) -and -not $refusedPart.Contains($kept.Part)) {
                $Refusal.Add($kept)
            }

            if (-not $whole -and -not $refusedPart.Contains($kept.Part)) {
                $refusedPart.Add($kept.Part)
                $reading = $true
            }
        }
    }

    if ($null -ne $mapped -and $refusedPart.Count -eq 0) {
        $mapped
    }
}

# Refuses an adopted object whose definition name a file already has (project decision 99).
$script:ImportContentTaken = {
    [CmdletBinding()]
    param ([string]$What, [string]$Object, [guid]$Id, [string]$Name, [string]$Folder)

    $text = "$What '$Object' ($(& $script:ImportContentBraced -Id $Id)) makes the definition name '$Name', " +
    "which $Folder/$Name.yaml already has; rename the $What in GPMC or that definition, then import it again"
    throw [GpoHammerException]::new($text, 'Precondition', $script:ImportContentAdr, 'import.name-clash', $null)
}

# A link order with one GPO's link as the domain has it (project decisions 81 item 3, 96 item 1 and
# 100 item 3). A link the file lacks is inserted after the nearest GPO above it in the domain that
# the file lists, or first when the file lists none; a link the file lists keeps its place, its
# enabled and noOverride refreshed from the domain's. Emits Content and Note, a note when a link was
# inserted into a file whose own order differs from the domain's; nothing when the domain does not
# link the GPO there, or the file already lists it as the domain has it.
$script:ImportContentLink = {
    [CmdletBinding()]
    param ([object]$LinkOrder, [object]$Scope, [guid]$Id, [string]$Name, [hashtable]$NameById)

    $domainLinks = @($Scope.LinkOrder.Link)
    $at = -1

    for ($index = 0; $index -lt $domainLinks.Count; $index++) {
        if ([guid]$domainLinks[$index].GpoId -eq $Id) {
            $at = $index
            break
        }
    }

    $fileLinks = @($LinkOrder.Content['links'])
    $listed = [string[]]@($fileLinks | ForEach-Object -Process { [string]$_['gpo'] })
    $links = [System.Collections.Generic.List[object]]::new()
    $changed = $false
    $note = $null

    if ($at -ge 0) {
        $domainLink = $domainLinks[$at]
        $entry = [ordered]@{
            gpo        = $Name
            enabled    = [bool]$domainLink.Enabled
            noOverride = [bool]$domainLink.NoOverride
        }

        foreach ($one in $fileLinks) {
            $same = $one['gpo'] -cne $Name -or
            ([bool]$one['enabled'] -eq $entry.enabled -and [bool]$one['noOverride'] -eq $entry.noOverride)
            $links.Add($(if ($same) { $one } else { $entry }))
            $changed = $changed -or -not $same
        }
    }

    if ($at -ge 0 -and $listed -cnotcontains $Name) {
        $domainNames = [string[]]@($domainLinks | ForEach-Object -Process { $NameById[[guid]$_.GpoId] })
        $inBoth = @($domainNames | Where-Object -FilterScript { $listed -ccontains $_ })
        $fileOrder = @($listed | Where-Object -FilterScript { $inBoth -ccontains $_ })
        $differs = ($inBoth -join "`n") -cne ($fileOrder -join "`n")
        $after = $null

        for ($index = $at - 1; $index -ge 0 -and $null -eq $after; $index--) {
            if ($listed -ccontains $domainNames[$index]) {
                $after = $domainNames[$index]
            }
        }

        $position = if ($null -eq $after) { 0 } else { [array]::IndexOf($listed, $after) + 1 }
        $links.Insert($position, $entry)
        $changed = $true

        if ($differs) {
            $where = if ($null -eq $after) {
                'went first, as no GPO above it in the domain is listed'
            } else {
                "went after $after, the GPO above it in the domain"
            }
            $note = "links/$($LinkOrder.Name).yaml lists its links in another order than the domain; $Name " +
            "$where, so after apply its precedence can differ from the domain's"
        }
    }

    if ($changed) {
        $content = [ordered]@{}

        foreach ($key in $LinkOrder.Content.Keys) {
            $content[$key] = $LinkOrder.Content[$key]
        }

        $content['links'] = $links
        [pscustomobject]@{ Content = $content; Note = $note }
    }
}

# One GPO imported into an existing policy/ (project decisions 81, 95 item 1, 96 item 1 and 99):
# its definition under its binding's name, or a new one; its WMI filter's definition when no
# definition binds the filter; and each link order the domain links it in but the file does not list.
$script:ImportContentOne = {
    [CmdletBinding()]
    param ([object]$Snapshot, [object]$DeclarationSet, [object[]]$Binding, [guid]$Id, [object[]]$Scope,
        [bool]$Expanded, [object]$ApplyGroup)

    $ordinal = [System.StringComparer]::Ordinal
    $container = @($Snapshot.GroupPolicyContainer | Where-Object -FilterScript { [guid]$_.Id -eq $Id })

    if ($container.Count -eq 0) {
        $text = "The domain holds no GPO $(& $script:ImportContentBraced -Id $Id)"
        throw [GpoHammerException]::new($text, 'Precondition', $script:ImportContentAdr,
            'import.guard-no-gpo', $null)
    }

    $container = $container[0]
    $boundById = @{ gpo = @{}; 'wmi-filter' = @{} }
    # An orphan's object is imported under its binding's name, its file written again (decision 117).
    $orphanFilter = [System.Collections.Generic.HashSet[guid]]::new()

    foreach ($one in @($Binding | Where-Object -FilterScript { $null -ne $_.Id })) {
        $boundById[$one.Kind][[guid]$one.Id] = $one.Definition

        if ($one.Kind -ceq 'wmi-filter' -and $one.Source -ceq 'Orphan') {
            $null = $orphanFilter.Add([guid]$one.Id)
        }
    }

    # The file's bindings, and the new ones; written in order by Set-BindingsFile.
    $gpoBinding = [System.Collections.Generic.SortedDictionary[string, guid]]::new($DeclarationSet.Bindings.Gpo,
        $ordinal)
    $filterBinding = [System.Collections.Generic.SortedDictionary[string, guid]]::new(
        $DeclarationSet.Bindings.WmiFilter, $ordinal)
    $name = $boundById.gpo[$Id]

    if ($null -eq $name) {
        $name = New-DefinitionName -Name $container.DisplayName

        if ($DeclarationSet.Gpo.ContainsKey($name)) {
            $takenArgs = @{
                What   = 'GPO'
                Object = $container.DisplayName
                Id     = $Id
                Name   = $name
                Folder = 'gpos'
            }
            & $script:ImportContentTaken @takenArgs
        }
    }

    $gpoBinding[$name] = $Id
    $filterContent = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
    $filterName = $null
    $filterId = & $script:ImportContentFilterId -Container $container

    if ($null -ne $filterId) {
        $filter = @($Snapshot.WmiFilter | Where-Object -FilterScript { [guid]$_.Id -eq $filterId })

        if ($filter.Count -eq 0) {
            & $script:ImportContentNoFilter -Container $container -FilterId $filterId
        }

        $filterName = $boundById['wmi-filter'][$filterId]

        if ($null -eq $filterName) {
            $filterName = New-DefinitionName -Name $filter[0].Name

            if ($DeclarationSet.WmiFilter.ContainsKey($filterName)) {
                $takenArgs = @{
                    What   = 'WMI filter'
                    Object = $filter[0].Name
                    Id     = $filterId
                    Name   = $filterName
                    Folder = 'wmi-filters'
                }
                & $script:ImportContentTaken @takenArgs
            }

            $filterContent[$filterName] = & $script:ImportContentFilter -WmiFilter $filter[0]
        } elseif ($orphanFilter.Contains($filterId)) {
            $filterContent[$filterName] = & $script:ImportContentFilter -WmiFilter $filter[0]
        }

        $filterBinding[$filterName] = $filterId
    }

    $template = @($Snapshot.GroupPolicyTemplate | Where-Object -FilterScript { [guid]$_.Id -eq $Id })[0]
    # Project decision 118 item 5: a certificate a file already holds keeps that file.
    $ignoring = [System.StringComparer]::OrdinalIgnoreCase
    $held = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoring)

    foreach ($side in 'Machine', 'User') {
        $namedArgs = @{
            Container = $container
            Name      = $name
            Step      = $script:ImportContentCertificate
            Argument  = @{ Snapshot = $Snapshot; Template = $template; Side = $side }
        }

        foreach ($one in @(& $script:ImportContentNamed @namedArgs)) {
            $held[$one.Thumbprint] = $one.Der
        }
    }

    $named = & $script:ImportContentCertificateName -Certificate $held -Existing $DeclarationSet.CertificateFile
    $allFiles = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoring)

    foreach ($pair in @($DeclarationSet.CertificateFile.GetEnumerator()) + @($named.File.GetEnumerator())) {
        $allFiles[[string]$pair.Key] = [byte[]]$pair.Value
    }

    # Decision 202: a stored script a file already holds keeps that file.
    $scriptTaken = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoring)
    $scriptAdded = [System.Collections.Generic.SortedDictionary[string, byte[]]]::new($ordinal)

    foreach ($pair in $DeclarationSet.ScriptFile.GetEnumerator()) {
        $scriptTaken[[string]$pair.Key] = [byte[]]$pair.Value
    }

    # Decision 616: a folder policy/scripts/ already holds keeps its name when a GPO's tree is the same.
    $folderTaken = [System.Collections.Generic.Dictionary[string, object]]::new($ignoring)
    $folderAdded = [System.Collections.Generic.SortedDictionary[string, object]]::new($ordinal)

    if ($DeclarationSet.PSObject.Properties['ScriptFolder'] -and $null -ne $DeclarationSet.ScriptFolder) {
        foreach ($folderPair in @($DeclarationSet.ScriptFolder.GetEnumerator())) {
            $heldTree = [System.Collections.Generic.Dictionary[string, byte[]]]::new($ignoring)

            foreach ($filePair in @($folderPair.Value.GetEnumerator())) {
                $heldTree[[string]$filePair.Key] = [byte[]]$filePair.Value
            }

            $folderTaken[[string]$folderPair.Key] = $heldTree
        }
    }

    $gpoArgs = @{
        Snapshot        = $Snapshot
        Container       = $container
        Template        = $template
        Name            = $name
        FilterName      = $filterName
        CertificateName = $named.Name
        CertificateFile = $allFiles
        ScriptTaken     = $scriptTaken
        ScriptAdded     = $scriptAdded
        FolderTaken     = $folderTaken
        FolderAdded     = $folderAdded
        Expanded        = $Expanded
        ApplyGroup      = $ApplyGroup
    }

    # Decision 541 item 8: a re-import keeps the policies its definition names.
    if ($DeclarationSet.Gpo.ContainsKey($name)) {
        $gpoArgs.Existing = $DeclarationSet.Gpo[$name].Content
    }

    $namedArgs = @{
        Container = $container
        Name      = $name
        Step      = $script:ImportContentGpo
        Argument  = $gpoArgs
    }
    $mapped = & $script:ImportContentNamed @namedArgs
    $gpoContent = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
    $gpoContent[$name] = $mapped.Content
    $linkContent = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
    $notes = [System.Collections.Generic.List[string]]::new([string[]]@($mapped.Note))

    # Each link order's scope is in the snapshot: Get-DomainSnapshot refuses one that does not exist.
    foreach ($linkOrder in $DeclarationSet.LinkOrder.Values) {
        $linkArgs = @{
            LinkOrder = $linkOrder
            Scope     = $Snapshot.Scope[[string]$linkOrder.Content['scope']]
            Id        = $Id
            Name      = $name
            NameById  = $boundById.gpo
        }
        $inserted = & $script:ImportContentLink @linkArgs

        if ($null -ne $inserted) {
            $linkContent[$linkOrder.Name] = $inserted.Content

            if ($null -ne $inserted.Note) {
                $notes.Add($inserted.Note)
            }
        }
    }

    # Decision 100 item 1: a scope linking it that no link order names (as AD compares names,
    # ignoring case) is not managed; say so, as apply will never touch that link.
    $managed = [string[]]@($DeclarationSet.LinkOrder.Values | ForEach-Object -Process {
            [string]$_.Content['scope']
        })

    foreach ($one in $Scope) {
        $links = @($one.LinkOrder.Link | Where-Object -FilterScript { [guid]$_.GpoId -eq $Id })

        if ($links.Count -gt 0 -and $managed -notcontains $one.DistinguishedName) {
            $notes.Add("linked in $($one.DistinguishedName), which no link order manages; apply never touches " +
                'that link')
        }
    }

    [pscustomobject]@{
        PSTypeName       = 'GpoHammer.DeclarationSetContent'
        Gpo              = $gpoContent
        WmiFilter        = $filterContent
        LinkOrder        = $linkContent
        GpoBinding       = $gpoBinding
        WmiFilterBinding = $filterBinding
        CertificateFile  = $named.File
        ScriptFile       = $scriptAdded
        ScriptFolder     = $folderAdded
        Cleanup          = [System.Collections.Generic.List[object]]::new([object[]]@($mapped.Cleanup))
        Note             = $notes.ToArray()
        Reference        = [object[]]@()
    }
}

# The version numbers a GPO container's versionNumber holds (decision 572 item 7): the user's in the high
# 16 bits, the computer's in the low 16. Zero for a container that holds none.
$script:ImportContentVersion = {
    [CmdletBinding()]
    param ([object]$Container)

    $held = $Container.PSObject.Properties['VersionNumber']
    $number = [uint32]0

    if ($null -ne $held -and $null -ne $held.Value) {
        $number = [uint32]([int64]$held.Value -band 0xFFFFFFFF)
    }

    [ordered]@{ computer = [int]($number -band 0xFFFF); user = [int]($number -shr 16) }
}

# One reference GPO's definition content (decision 572 items 1, 5 and 7): the identity, the WMI filter's
# definition name, the version numbers, and for a refused one who refused it, when, and each refused part.
$script:ImportContentReferenceContent = {
    [CmdletBinding()]
    param ([object]$Container, [string]$Kind, [string]$Note = '', [string]$FilterName = '',
        [object[]]$Part = @(), [string]$By = '', [string]$On = '')

    $block = [ordered]@{ kind = $Kind }

    if (-not [string]::IsNullOrEmpty($Note)) {
        $block['note'] = $Note
    }

    if (-not [string]::IsNullOrEmpty($FilterName)) {
        $block['wmiFilter'] = $FilterName
    }

    $block['version'] = & $script:ImportContentVersion -Container $Container

    if ($Kind -ceq 'refused') {
        $block['refused'] = [ordered]@{
            by    = $By
            on    = $On
            parts = [object[]]@(foreach ($one in $Part) {
                    $written = [ordered]@{
                        part = [string]$one.Part; at = [string]$one.At; reason = [string]$one.Reason
                    }

                    if (-not [string]::IsNullOrEmpty([string]$one.Code)) {
                        $written['code'] = [string]$one.Code
                    }

                    $written
                })
        }
    }

    [ordered]@{ kind = 'gpo'; name = [string]$Container.DisplayName; reference = $block }
}

# The certificate and script files a GPO definition's content names, for ImportContentUsedFile.
$script:ImportContentFileName = {
    [CmdletBinding()]
    param ([object]$Content, [string]$Use)

    foreach ($block in 'computer', 'user') {
        $side = if ($Content -is [System.Collections.IDictionary]) { $Content[$block] }

        if ($side -isnot [System.Collections.IDictionary]) {
            continue
        }

        if ($Use -ceq 'certificate' -and $side.Contains('certificates')) {
            foreach ($entry in @($side['certificates'])) {
                if ($entry -is [System.Collections.IDictionary]) {
                    [string]$entry['file']
                }
            }
        }

        if ($Use -cin 'script', 'scriptFolder' -and $side['scripts'] -is [System.Collections.IDictionary]) {
            $entryKey = if ($Use -ceq 'script') { 'file' } else { 'folder' }

            foreach ($scriptEvent in $side['scripts'].Values) {
                foreach ($tab in 'scripts', 'powerShellScripts') {
                    foreach ($entry in @($(if ($scriptEvent -is [System.Collections.IDictionary]) {
                                    $scriptEvent[$tab]
                                }))) {
                        if ($entry -is [System.Collections.IDictionary] -and $entry.Contains($entryKey)) {
                            [string]$entry[$entryKey]
                        }
                    }
                }
            }
        }
    }
}

# The files of Held, a dictionary of file name to bytes, that the definitions in Content name as Use
# (certificate or script), by the same name, in the order of Held's keys. A refused GPO's files are read
# before it is refused, and no definition names them, which the reader would report as unused.
$script:ImportContentUsedFile = {
    [CmdletBinding()]
    param ([System.Collections.IDictionary]$Held, [System.Collections.IDictionary]$Content, [string]$Use)

    $named = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($definition in $Content.Values) {
        foreach ($file in @(& $script:ImportContentFileName -Content $definition -Use $Use)) {
            $null = $named.Add($file)
        }
    }

    $kept = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)

    foreach ($key in @($Held.Keys)) {
        if ($named.Contains([string]$key)) {
            $kept[[string]$key] = $Held[$key]
        }
    }

    , $kept
}

# Every GPO any scope of the snapshot links, enabled or disabled (decision 572 item 6), as a set of IDs.
$script:ImportContentLinked = {
    [CmdletBinding()]
    param ([object]$Snapshot)

    $linked = [System.Collections.Generic.HashSet[guid]]::new()

    foreach ($scope in @($Snapshot.Scope.Values)) {
        $order = $scope.PSObject.Properties['LinkOrder']

        if ($null -ne $order -and $null -ne $order.Value) {
            foreach ($link in @($order.Value.Link)) {
                $null = $linked.Add([guid]$link.GpoId)
            }
        }
    }

    , $linked
}

function ConvertTo-DeclarationSet {
    <#
        .SYNOPSIS
            Makes import's declarations, bindings and cleanup list from the domain snapshot.

        .DESCRIPTION
            Emits one GpoHammer.DeclarationSetContent:
              - Gpo, WmiFilter and LinkOrder: each file's content by its name, ordered ordinally;
                a GPO's and a WMI filter's definition name from New-DefinitionName on its name
                (ADR-0004 rules 10 and 11), a link order's file name from New-LinkOrderFileName on
                its scope's DN (decision 69); every GPO (decision 71) and every scope holding link
                state (decision 70);
              - GpoBinding and WmiFilterBinding: each definition name to its object's GUID;
              - CertificateFile: each certificate file to write, its name to its certificate in DER
                (project decision 118 item 5): one file per certificate any GPO holds, named after
                its subject's common name as a definition name is made, or its thumbprint when
                that makes none; two certificates making one name both take '-' and the first eight
                thumbprint digits;
              - Cleanup: one GpoHammer.ImportCleanup (Kind, Definition, Part, Subject, Reason) per
                thing apply will change, GPO definitions first by definition name, each with what
                ConvertTo-GpoDefinition lists, then its Registry.pol records a later one cancels
                (decision 543 item 5), its Registry.pol files holding such records (decision 54:
                Compare-RegistryPolFile on the content just made) and its certificates' cleanups
                (Compare-Certificate, decision 118 items 8 and 10), Machine then User, then its
                empty content files (decision 53); then link orders by file name, with what
                ConvertTo-LinkOrder lists (decision 73).

            A GPO is mapped from Get-GpoPermission, Get-SecurityTemplateSetting (none for a GPO
            with no template), Get-Certificate on each side's records, and the ADMX policies and
            raw registry settings of their effect (decision 543 items 1 and 5: Get-RegistryPolEffect,
            then Get-AdmxReading, given the live side's client extensions, and Get-RawRegistrySetting;
            none for a side with no Registry.pol), with its WMI filter by the definition name import
            gives that filter. A tie, a part match or a cleared key is not refused: those records
            are kept as raw registry settings.

            A GPO a domain import refuses, in any part, is written as a refused reference GPO, and
            an unlinked one with -DoNotManageUnlinked as a chosen reference GPO (decision 572 items
            5 and 6): a definition holding only a reference block (kind, the WMI filter's definition
            name, the version numbers, and for a refused one the GPOHammer version and date and each
            refused part, as ImportContentPart lists them), bound as any GPO and nameable in link
            orders. A chosen GPO is not read. Reference holds one GpoHammer.ImportReference (Name, Id,
            DisplayName, Kind, Note, Part) for each, by definition name; Note carries one line saying
            how many. A reference's certificate and script files are not written.

            A domain import is refused with a GpoHammerException once everything is mapped, for all
            it finds (project decision 540), so a snapshot holding such a refusal never makes content.
            One refusal is thrown unchanged; several as one, listing each, Category theirs when they
            share one, else Precondition. Refused:
              - every clash, listed together (ADR-0004 rule 10, decision 69): two GPOs, or two WMI
                filters, making one definition name, and two scopes making one link order file
                name, naming both sides;
              - what New-DefinitionName and New-LinkOrderFileName refuse of one name, a GPO with no
                name being no reference;
              - what the mappings and reads refuse of a WMI filter or a link order.
            Any other exception passes through at once.

            Note, for a domain import: one line per choice between equivalent ADMX policies, by
            definition name, Machine then User, naming the policy taken and the others (decision
            541 item 9), then one per ADMX policy whose data is kept as raw registry settings, with
            why, and one per raw subkey delete ('**DeleteKeys'): a bare name, which current Windows
            ignores, or a subkey's full path, which a client deletes (decision 543 items 1 and 5,
            decision 555).

            With -Gpo, one GPO into the existing policy/ -DeclarationSet holds (project decision
            81), the same object holding only what changes:
              - Gpo: its definition, under the name its binding has (re-imported over the file,
                decision 95 item 1, or an orphan's file written again, decision 117), or else
                New-DefinitionName on its display name;
              - WmiFilter: its WMI filter's definition, when no definition binds that filter or
                the binding is an orphan's, under that name;
              - LinkOrder: each link order whose scope the domain links the GPO in and whose links
                do not list it, the whole file's content with the link inserted after the nearest
                GPO above it in the domain that the file lists, or first (decision 96 item 1), with
                its enabled and noOverride from the domain;
              - GpoBinding and WmiFilterBinding: the bindings file's, with the GPO's and any new
                filter's, ordered ordinally;
              - CertificateFile: only the certificate files it adds; a certificate a file in
                policy/certificates/ already holds keeps that file, and a new one whose name an
                existing file has takes the eight digits too (project decision 118 item 5);
              - Cleanup: the GPO's, as for a domain import;
              - Note: one line per choice between equivalent ADMX policies, as for a domain import,
                where a policy the existing definition names is kept (decision 541 item 8); then
                one per link order whose own order differs from the domain's, naming where the
                link went; then one per scope in -Scope that links the GPO but that no
                link order names, ignoring case (decision 100 item 1).
            A link the file already lists keeps its place, with enabled and noOverride refreshed
            from the domain (decision 100 item 3); the file is in LinkOrder only when that or an
            insert changed it.
            Refused, Category Precondition, before anything is mapped: a GPO the domain does not
            hold; a new definition name a file already has (decision 99); a WMI filter reference
            the domain does not hold.

        .PARAMETER DomainSnapshot
            The domain, from Get-DomainSnapshot: without -DistinguishedName for a domain import;
            with the link orders' scopes for one GPO.

        .PARAMETER DeclarationSet
            The existing policy/, from Get-DeclarationSet.

        .PARAMETER Binding
            Its bindings, from Get-Binding.

        .PARAMETER Gpo
            The GPO to import, by its ID.

        .PARAMETER Scope
            Every scope holding links, from Get-Scope without -DistinguishedName, to find the ones
            linking the GPO that no link order manages.

        .PARAMETER Expanded
            Writes each preference item in full (an expanded definition). Left out, a preference
            field at its default is left out (a compact definition, project decision 210).

        .PARAMETER ApplyGroup
            The apply group policy/gpohammer.yaml names, from Get-SettingsFile, or null for none.
            Its held permission is never emitted, as apply holds it at EditDeleteModifySecurity on
            every GPO (ADR-0010 rule 9); held any other way, it is listed as a cleanup, Part
            permissions.delegation, Subject its name.

        .PARAMETER DoNotManageUnlinked
            For a domain import: each GPO no scope of the snapshot links, enabled or disabled, is
            written as a chosen reference GPO with the note "Unlinked when imported", and not read.

        .PARAMETER ChosenNote
            For a domain import: each GPO to write as a chosen reference GPO and not read, by its ID
            ([guid]), to the note its reference keeps (an empty one for none). A GPO the snapshot
            does not hold, or one with no name, is left out. Left out, none.

        .PARAMETER ModuleVersion
            The GPOHammer version a refused reference records as having refused it. Left out, 0.0.0.

        .PARAMETER RefusedOn
            The date a refused reference records, yyyy-MM-dd. Left out, today's.

        .PARAMETER HeldDefinitionName
            For a domain import over a snapshot that skipped unreadable GPOs: each skipped GPO's ID
            ([guid]) to the definition name policy/ already holds for it (PRD-0038 key decision 4).
            A link to one keeps its place in its link order, named by that definition, and is not
            listed as dangling; it makes no definition and no binding. A readable GPO's own name
            wins over a held one. Left out, none.

        .EXAMPLE
            $content = ConvertTo-DeclarationSet -DomainSnapshot $snapshot

            Returns everything import writes, and the cleanups it lists.

        .EXAMPLE
            $oneArgs = @{
                DomainSnapshot = $snapshot
                DeclarationSet = $set
                Binding        = $bound
                Gpo            = $id
                Scope          = $all
            }
            $content = ConvertTo-DeclarationSet @oneArgs

            Returns the files one GPO's import writes or edits.

        .LINK
            docs/adr/0004-gpo-identity.md
    #>

    # No SupportsShouldProcess: the engine changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Domain')]
    [OutputType('GpoHammer.DeclarationSetContent')]
    param (
        # The domain.
        [Parameter(Mandatory)]
        [object]$DomainSnapshot,

        # The existing policy/.
        [Parameter(Mandatory, ParameterSetName = 'Gpo')]
        [PSTypeName('GpoHammer.DeclarationSet')]
        [object]$DeclarationSet,

        # Its bindings.
        [Parameter(Mandatory, ParameterSetName = 'Gpo')]
        [AllowEmptyCollection()]
        [object[]]$Binding,

        # The GPO to import.
        [Parameter(Mandatory, ParameterSetName = 'Gpo')]
        [guid]$Gpo,

        # Every scope holding links.
        [Parameter(Mandatory, ParameterSetName = 'Gpo')]
        [AllowEmptyCollection()]
        [object[]]$Scope,

        # Every preference field written in full.
        [Parameter()]
        [switch]$Expanded,

        # The apply group the settings file names (decision 489), or null for none.
        [Parameter()]
        [AllowNull()]
        [PSTypeName('GpoHammer.Principal')]
        [object]$ApplyGroup = $null,

        # Each skipped GPO's definition name policy/ already holds, by its ID (PRD-0038 key decision 4).
        [Parameter(ParameterSetName = 'Domain')]
        [System.Collections.IDictionary]$HeldDefinitionName = @{},

        # Write each unlinked GPO as a chosen reference GPO (decision 572 item 6).
        [Parameter(ParameterSetName = 'Domain')]
        [switch]$DoNotManageUnlinked,

        # Each GPO to write as a chosen reference GPO, by its ID, to its note (decision 572 item 9).
        [Parameter(ParameterSetName = 'Domain')]
        [System.Collections.IDictionary]$ChosenNote = @{},

        # The version a refused reference records.
        [Parameter(ParameterSetName = 'Domain')]
        [version]$ModuleVersion = [version]'0.0.0',

        # The date a refused reference records.
        [Parameter(ParameterSetName = 'Domain')]
        [ValidatePattern('^[0-9]{4}-[0-9]{2}-[0-9]{2}$')]
        [string]$RefusedOn = (Get-Date -Format 'yyyy-MM-dd')
    )

    process {
        # Decision 254 item 9: the run machine's app package names are read at most once per run.
        $script:ImportContentPackage = $null

        if ($PSCmdlet.ParameterSetName -eq 'Gpo') {
            $oneArgs = @{
                Snapshot       = $DomainSnapshot
                DeclarationSet = $DeclarationSet
                Binding        = $Binding
                Id             = $Gpo
                Scope          = $Scope
                Expanded       = $Expanded.IsPresent
                ApplyGroup     = $ApplyGroup
            }
            & $script:ImportContentOne @oneArgs
        } else {
            $ordinal = [System.StringComparer]::Ordinal
            $containers = @($DomainSnapshot.GroupPolicyContainer)
            $filters = @($DomainSnapshot.WmiFilter)
            # Decision 441: only the forest root domain's repo manages sites.
            $scopes = @($DomainSnapshot.Scope.Values | Where-Object -FilterScript {
                    [string]$_.ObjectClass -cne 'site' -or
                    $DomainSnapshot.DomainSid -ceq $DomainSnapshot.ForestRootSid
                })

            # Decision 540: every refusal is kept here, and thrown together at the end.
            $refusals = [System.Collections.Generic.List[object]]::new()
            $refusals.AddRange([object[]]@($DomainSnapshot.Refused))

            $gpoArgs = @{
                Refusal  = $refusals
                IsGpo    = $true
                Object   = $containers
                Plural   = 'GPOs'
                What     = 'definition name'
                Fix      = 'rename one in the directory'
                NameOf   = { param ($One) New-DefinitionName -Name $One.DisplayName }
                Describe = { param ($One) "'$($One.DisplayName)' ($(& $script:ImportContentBraced -Id $One.Id))" }
            }
            $gpoNames = & $script:ImportContentName @gpoArgs
            $filterArgs = @{
                Refusal  = $refusals
                Object   = $filters
                Plural   = 'WMI filters'
                What     = 'definition name'
                Fix      = 'rename one in the directory'
                NameOf   = { param ($One) New-DefinitionName -Name $One.Name }
                Describe = { param ($One) "'$($One.Name)' ($(& $script:ImportContentBraced -Id $One.Id))" }
            }
            $filterNames = & $script:ImportContentName @filterArgs
            $scopeArgs = @{
                Refusal  = $refusals
                Object   = $scopes
                Plural   = 'Scopes'
                What     = 'link order file name'
                Fix      = 'rename the OU'
                NameOf   = { param ($One) New-LinkOrderFileName -DistinguishedName $One.DistinguishedName }
                Describe = { param ($One) "'$($One.DistinguishedName)'" }
            }
            $scopeNames = & $script:ImportContentName @scopeArgs

            $errors = @($gpoNames.Errors) + @($filterNames.Errors) + @($scopeNames.Errors)

            if ($errors.Count -gt 0) {
                $text = 'Import cannot name every definition ({0} errors):' -f $errors.Count

                foreach ($line in $errors) {
                    $text += "`n  " + $line
                }

                $clash = [GpoHammerException]::new($text, 'Precondition', $script:ImportContentAdr,
                    'import.name-clash', $null)
                $refusals.Add([pscustomobject]@{ Id = $null; Exception = $clash })
            }

            $gpoContent = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $filterContent = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $linkContent = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $gpoBinding = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
            $filterBinding = [System.Collections.Generic.Dictionary[string, guid]]::new($ordinal)
            $gpoCleanup = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $linkCleanup = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $gpoNote = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $filterNameById = @{}
            $gpoNameById = @{}

            foreach ($filter in $filters) {
                $name = $filterNames.Name[$filter]

                # A filter with no name is refused already; its ID stands in, so a GPO using it is not
                # refused for pointing at a filter the domain does not hold.
                if ($null -eq $name) {
                    $name = ([guid]$filter.Id).ToString()
                }

                $filterNameById[[guid]$filter.Id] = $name
                $filterBinding[$name] = [guid]$filter.Id
                $keptArgs = @{
                    Refusal  = $refusals
                    Id       = $null
                    Step     = $script:ImportContentFilter
                    Argument = @{ WmiFilter = $filter }
                }
                $filterContent[$name] = & $script:ImportContentKept @keptArgs
            }

            $templateById = @{}
            $held = [System.Collections.Generic.Dictionary[string, byte[]]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)

            foreach ($template in @($DomainSnapshot.GroupPolicyTemplate)) {
                # Null for a GPO the snapshot refused.
                if ($null -ne $template) {
                    $templateById[[guid]$template.Id] = $template
                }
            }

            # Decision 572 item 5: a GPO the snapshot refused, or one with no name, is not read further;
            # every other GPO is read part by part, each part refused at most once.
            $unread = @{}

            foreach ($container in $containers) {
                if (& $script:ImportContentRefused -Refusal $refusals -Id $container.Id) {
                    $unread[[guid]$container.Id] = $true
                }
            }

            # Decision 572 item 6: a named GPO no scope links is a chosen reference, and is not read; what the
            # snapshot refused of it is dropped with it.
            $chosen = @{}
            $chosenText = @{}

            foreach ($container in $containers) {
                $chosenKey = $ChosenNote.Keys | Where-Object -FilterScript { [guid]$_ -eq [guid]$container.Id }

                if ($null -ne $chosenKey -and $null -ne $gpoNames.Name[$container]) {
                    $chosen[[guid]$container.Id] = $true
                    $chosenText[[guid]$container.Id] = [string]$ChosenNote[$chosenKey]
                }
            }

            if ($DoNotManageUnlinked) {
                $linked = & $script:ImportContentLinked -Snapshot $DomainSnapshot

                foreach ($container in $containers) {
                    $isHeldChosen = $chosen.ContainsKey([guid]$container.Id)

                    if ($null -ne $gpoNames.Name[$container] -and -not $isHeldChosen -and
                        -not $linked.Contains([guid]$container.Id)) {
                        $chosen[[guid]$container.Id] = $true
                        $chosenText[[guid]$container.Id] = 'Unlinked when imported'
                    }
                }
            }

            foreach ($container in $containers) {
                foreach ($side in 'Machine', 'User') {
                    if ($unread.ContainsKey([guid]$container.Id) -or $chosen.ContainsKey([guid]$container.Id)) {
                        continue
                    }

                    $template = $templateById[[guid]$container.Id]
                    $namedArgs = @{
                        Container = $container
                        Name      = $gpoNames.Name[$container]
                        Step      = $script:ImportContentCertificate
                        Argument  = @{ Snapshot = $DomainSnapshot; Template = $template; Side = $side }
                    }
                    $keptArgs = @{
                        Refusal  = $refusals
                        Id       = [guid]$container.Id
                        Step     = $script:ImportContentNamed
                        Argument = $namedArgs
                        Part     = "$side/Registry.pol"
                    }

                    foreach ($one in @(& $script:ImportContentKept @keptArgs)) {
                        $held[$one.Thumbprint] = $one.Der
                    }
                }
            }

            $keptArgs = @{
                Refusal  = $refusals
                Id       = $null
                Step     = $script:ImportContentCertificateName
                Argument = @{ Certificate = $held; Existing = @{} }
            }
            $named = & $script:ImportContentKept @keptArgs

            # Refused already; each certificate's thumbprint stands in, so no GPO is refused for it.
            if ($null -eq $named) {
                $named = [pscustomobject]@{ Name = @{}; File = @{} }

                foreach ($pair in $held.GetEnumerator()) {
                    $named.Name[$pair.Key] = "$($pair.Key).cer"
                    $named.File["$($pair.Key).cer"] = $pair.Value
                }
            }

            $scriptTaken = [System.Collections.Generic.Dictionary[string, byte[]]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
            $scriptAdded = [System.Collections.Generic.SortedDictionary[string, byte[]]]::new($ordinal)
            $folderTaken = [System.Collections.Generic.Dictionary[string, object]]::new(
                [System.StringComparer]::OrdinalIgnoreCase)
            $folderAdded = [System.Collections.Generic.SortedDictionary[string, object]]::new($ordinal)

            foreach ($container in $containers) {
                $name = $gpoNames.Name[$container]

                # A reference is bound and named in link orders, but its content is not read.
                if ($chosen.ContainsKey([guid]$container.Id) -or $unread.ContainsKey([guid]$container.Id)) {
                    if ($null -ne $name) {
                        $gpoNameById[[guid]$container.Id] = $name
                        $gpoBinding[$name] = [guid]$container.Id
                    }

                    continue
                }

                $gpoNameById[[guid]$container.Id] = $name
                $gpoBinding[$name] = [guid]$container.Id
                $filterName = $null
                $filterId = & $script:ImportContentFilterId -Container $container

                if ($null -ne $filterId -and -not $filterNameById.Contains($filterId)) {
                    $keptArgs = @{
                        Refusal  = $refusals
                        Id       = [guid]$container.Id
                        Step     = $script:ImportContentNoFilter
                        Argument = @{ Container = $container; FilterId = $filterId }
                        Part     = $script:ImportContentPartFilter
                    }
                    & $script:ImportContentKept @keptArgs
                } elseif ($null -ne $filterId) {
                    $filterName = $filterNameById[$filterId]
                }

                $gpoArgs = @{
                    Snapshot        = $DomainSnapshot
                    Container       = $container
                    Template        = $templateById[[guid]$container.Id]
                    Name            = $name
                    FilterName      = $filterName
                    CertificateName = $named.Name
                    CertificateFile = $named.File
                    ScriptTaken     = $scriptTaken
                    ScriptAdded     = $scriptAdded
                    FolderTaken     = $folderTaken
                    FolderAdded     = $folderAdded
                    Expanded        = $Expanded.IsPresent
                    ApplyGroup      = $ApplyGroup
                }
                $readArgs = @{
                    Refusal   = $refusals
                    Container = $container
                    Name      = $name
                    Argument  = $gpoArgs
                    Skip      = [string[]]@(& $script:ImportContentPart -Refusal $refusals -Id $container.Id |
                            ForEach-Object -MemberName Part)
                }
                $mapped = & $script:ImportContentGpoRead @readArgs

                if ($null -ne $mapped) {
                    $gpoContent[$name] = $mapped.Content
                    $gpoCleanup[$name] = $mapped.Cleanup
                    $gpoNote[$name] = $mapped.Note
                }
            }

            # PRD-0038 key decision 4: a link to a skipped GPO that policy/ holds keeps its place, named by
            # that definition. The held names reach the link orders only: no definition, no binding.
            $linkNameById = @{}

            foreach ($pair in $HeldDefinitionName.GetEnumerator()) {
                $linkNameById[[guid]$pair.Key] = [string]$pair.Value
            }

            foreach ($pair in $gpoNameById.GetEnumerator()) {
                $linkNameById[$pair.Key] = $pair.Value
            }

            foreach ($held in $scopes) {
                $name = $scopeNames.Name[$held]
                $keptArgs = @{
                    Refusal  = $refusals
                    Id       = $null
                    Step     = { param ($Scope, $DefinitionName) ConvertTo-LinkOrder @PSBoundParameters }
                    Argument = @{ Scope = $held; DefinitionName = $linkNameById }
                }
                $linkOrder = & $script:ImportContentKept @keptArgs

                # Null when its name, or its link order, is refused.
                if ($null -ne $name -and $null -ne $linkOrder) {
                    $linkContent[$name] = $linkOrder.Content
                    $linkCleanup[$name] = @(@($linkOrder.Cleanup) | ForEach-Object -Process {
                            & $script:ImportContentCleanup -Kind 'link-order' -Definition $name -Item $_
                        })
                }
            }

            # Decision 572 items 5 and 6: a named GPO with a refusal is a refused reference, a chosen one a
            # chosen reference; a GPO with no name, and what no GPO owns, is refused as before (decision 540).
            $referenceList = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
            $referenceId = @{}

            foreach ($container in $containers) {
                $referenceName = $gpoNames.Name[$container]
                $containerId = [guid]$container.Id
                $isChosen = $chosen.ContainsKey($containerId)

                if ($null -eq $referenceName -or
                    -not ($isChosen -or (& $script:ImportContentRefused -Refusal $refusals -Id $containerId))) {
                    continue
                }

                $referenceId[$containerId] = $true
                $heldFilterId = & $script:ImportContentFilterId -Container $container
                $heldFilterName = ''

                if ($null -ne $heldFilterId -and $filterNameById.Contains($heldFilterId)) {
                    $heldFilterName = $filterNameById[$heldFilterId]
                }

                $contentArgs = @{
                    Container  = $container
                    Kind       = if ($isChosen) { 'chosen' } else { 'refused' }
                    FilterName = $heldFilterName
                }
                $partList = @()

                if ($isChosen) {
                    $contentArgs['Note'] = $chosenText[$containerId]
                } else {
                    $partList = @(& $script:ImportContentPart -Refusal $refusals -Id $containerId)
                    $contentArgs['Part'] = $partList
                    $contentArgs['By'] = $ModuleVersion.ToString()
                    $contentArgs['On'] = $RefusedOn
                }

                $gpoContent[$referenceName] = & $script:ImportContentReferenceContent @contentArgs
                $referenceList[$referenceName] = ([pscustomobject]@{
                        PSTypeName  = 'GpoHammer.ImportReference'
                        Name        = $referenceName
                        Id          = $containerId
                        DisplayName = [string]$container.DisplayName
                        Kind        = $contentArgs.Kind
                        Note        = if ($isChosen) { $chosenText[$containerId] } else { '' }
                        Part        = [object[]]$partList
                    })
            }

            if ($referenceId.Count -gt 0) {
                $keptRefusal = [System.Collections.Generic.List[object]]::new()

                foreach ($kept in $refusals) {
                    if ($null -eq $kept.Id -or -not $referenceId.ContainsKey([guid]$kept.Id)) {
                        $keptRefusal.Add($kept)
                    }
                }

                $refusals = $keptRefusal
            }

            # Decision 540: nothing is emitted, so nothing can be written, when anything was refused.
            $gpoNames = @{}
            $filterNames = @{}

            foreach ($container in $containers) {
                $gpoNames[[string]$container.Id] = [string]$container.DisplayName
            }

            foreach ($filter in $filters) {
                $filterNames[[string]$filter.Id] = [string]$filter.Name
            }

            & $script:ImportContentRefuse -Refusal $refusals -GpoName $gpoNames -FilterName $filterNames

            $certificateFile = $named.File
            $scriptFile = $scriptAdded
            $scriptFolder = $folderAdded
            $referenceNote = [string[]]@()

            if ($referenceList.Count -gt 0) {
                # A refused GPO's files were read before it was refused; no definition names them.
                $usedArgs = @{ Content = $gpoContent }
                $certificateFile = & $script:ImportContentUsedFile @usedArgs -Held $named.File -Use 'certificate'
                $scriptFile = & $script:ImportContentUsedFile @usedArgs -Held $scriptAdded -Use 'script'
                $scriptFolder = & $script:ImportContentUsedFile @usedArgs -Held $folderAdded -Use 'scriptFolder'
                $refusedList = @($referenceList.Values | Where-Object -FilterScript { $_.Kind -ceq 'refused' })
                $refusedCount = $refusedList.Count
                $chosenCount = $referenceList.Count - $refusedCount
                $noteText = '{0} GPOs are written as reference GPOs, tracked by identity and not managed ' +
                '({1} refused, {2} chosen); see the import result''s Reference list'
                $referenceNote = [string[]]@($noteText -f $referenceList.Count, $refusedCount, $chosenCount)
            }

            $result = [ordered]@{
                PSTypeName       = 'GpoHammer.DeclarationSetContent'
                Gpo              = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                WmiFilter        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                LinkOrder        = [System.Collections.Generic.Dictionary[string, object]]::new($ordinal)
                GpoBinding       = $gpoBinding
                WmiFilterBinding = $filterBinding
                CertificateFile  = $certificateFile
                ScriptFile       = $scriptFile
                ScriptFolder     = $scriptFolder
                Cleanup          = [System.Collections.Generic.List[object]]::new()
                Note             = [string[]]@(
                    foreach ($key in (& $script:ImportContentSorted -Map $gpoNote)) {
                        $gpoNote[$key]
                    }
                    $referenceNote
                )
                Reference        = [object[]]@(
                    foreach ($key in (& $script:ImportContentSorted -Map $referenceList)) {
                        $referenceList[$key]
                    }
                )
            }

            # The unary comma keeps each pair a pair; a bare one would be unrolled into the list.
            $pairs = @(
                , @($gpoContent, $result.Gpo)
                , @($filterContent, $result.WmiFilter)
                , @($linkContent, $result.LinkOrder)
            )

            foreach ($pair in $pairs) {
                foreach ($key in (& $script:ImportContentSorted -Map $pair[0])) {
                    $pair[1].Add($key, $pair[0][$key])
                }
            }

            foreach ($key in (& $script:ImportContentSorted -Map $gpoCleanup)) {
                $result.Cleanup.AddRange([object[]]@($gpoCleanup[$key]))
            }

            foreach ($key in (& $script:ImportContentSorted -Map $linkCleanup)) {
                $result.Cleanup.AddRange([object[]]@($linkCleanup[$key]))
            }

            [pscustomobject]$result
        }
    }
}
