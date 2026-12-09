# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# GPO permission writes - PRD-0006 decision 7, ADR-0010, ADR-0002 rule 2a, project decision 110.
#
# Three writes, as the apply probes measured them in a test domain (2026-10-20, docs/reference/live-probes.md):
#   - a level, through Set-GPPermission -Replace, which writes GPMC's forms on the AD object and
#     rebuilds the GPT folder's DACL from it. Always -Replace: without it a lower level silently does
#     nothing. -Replace also drops that principal's deny-apply, so the caller writes the deny after;
#   - a deny-apply, as the one entry GPMC writes (OD;;CR;<Apply-Group-Policy>) on the AD object
#     alone, nothing on SYSVOL, through an ActiveDirectory drive bound to the server given. The AD:
#     drive binds to a DC of its own choosing, and a raw write there was lost
#     (.claude/rules/traps-group-policy-ad.md);
#   - a dead SID, which Set-GPPermission refuses ("not a valid user"), or a principal held as custom
#     and declared otherwise: every entry it holds, purged on the AD object through the same bound
#     drive and on the GPT folder;
#   - custom entries (decision 120 item 8): a principal's explicit entries in each list replaced by
#     the declared ones, through the binary form. .NET normalises a list in canonical order as it
#     loads it, binary form included (measured 2026-10-23): it sorts the explicit entries by trustee,
#     a plain entry before an object entry, and merges one trustee's entries that end up adjacent.
#     Every reader goes through the same objects, so that normal form is what plan sees. The sort is
#     not stable, so the edit tries each place among the explicit entries until .NET holds them as
#     declared (decision 493). It is checked in memory first, and entries Windows would store
#     otherwise at every place are refused with the form to declare, before either list is written:
#     apply could never remove that drift.
# Raw writes come after every Set-GPPermission call on the GPO, which rewrites the whole descriptor,
# except a purge, which comes before the principal's own Set-GPPermission call.

$script:GpoPermissionWriteAdr = 'docs/adr/0010-gpo-permissions.md'
$script:GpoPermissionContainerPattern = (
    '(?i)^CN=\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\},CN=Policies,CN=System(,DC=[^,]+)+$'
)
# The declared level to Set-GPPermission's; None removes the principal.
$script:GpoPermissionCmdletLevel = @{
    Read                     = 'GpoRead'
    Apply                    = 'GpoApply'
    Edit                     = 'GpoEdit'
    EditDeleteModifySecurity = 'GpoEditDeleteModifySecurity'
    None                     = 'None'
}

# Refuses a Group Policy container's DN outside CN=Policies,CN=System.
$script:GpoPermissionContainerScope = {
    [CmdletBinding()]
    param ([string]$DistinguishedName)

    if ($DistinguishedName -notmatch $script:GpoPermissionContainerPattern) {
        $text = "Permission write outside a GPO: '$DistinguishedName' is not" +
        ' CN={GUID},CN=Policies,CN=System,<domain>'
        throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr)
    }
}

# Set-GPPermission's TargetType is always Group (project decision 435): the cmdlet resolves the name
# itself, across the forest and its trusts, and writes the same entries whatever the type; User and
# Group are not checked, and Group takes a computer's NAME$ (measured in the cross-domain lab). A
# lookup of the class in the run's own domain refused every principal of another domain.
$script:GpoPermissionTargetType = 'Group'

# Runs one change on the AD object's access list, through a drive bound to the server, and writes it
# back only when the change says so. With a check, reads the list back after the write: when the
# check gives a refusal's text, writes the list as it was before the change and refuses (decision 270).
$script:GpoPermissionDirectoryEdit = {
    [CmdletBinding()]
    param ([string]$Server, [string]$DistinguishedName, [scriptblock]$Change, [scriptblock]$Check)

    $drive = 'GpoHammer' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $made = $false

    try {
        $driveArgs = @{
            Name        = $drive
            PSProvider  = 'ActiveDirectory'
            Root        = '//RootDSE/'
            Server      = $Server
            Scope       = 'Script'
            ErrorAction = 'Stop'
        }
        $null = New-PSDrive @driveArgs
        # -Path, not -LiteralPath: Set-Acl -LiteralPath hands the provider its own //RootDSE/ path,
        # which loses the drive's server, and the write fails as not found (measured in a test domain).
        # The DN is CN={GUID},CN=Policies,CN=System,DC=..., checked above, so it holds no wildcard.
        $path = "${drive}:\$DistinguishedName"
        $acl = Get-Acl -Path $path -ErrorAction Stop
        $before = [byte[]]$acl.GetSecurityDescriptorBinaryForm()

        if (& $Change -Acl $acl) {
            Set-Acl -Path $path -AclObject $acl -ErrorAction Stop
            $made = $true

            if ($null -ne $Check) {
                $refusal = & $Check -Acl (Get-Acl -Path $path -ErrorAction Stop)

                if ($null -ne $refusal) {
                    $access = [System.Security.AccessControl.AccessControlSections]::Access
                    $acl.SetSecurityDescriptorBinaryForm($before, $access)
                    Set-Acl -Path $path -AclObject $acl -ErrorAction Stop
                    throw [GpoHammerException]::new($refusal, 'Write', $script:GpoPermissionWriteAdr)
                }
            }
        }
    } catch [GpoHammerException] {
        throw
    } catch {
        $text = "Cannot write the access list of '$DistinguishedName' at '$Server': $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr, $_.Exception)
    } finally {
        if ($null -ne (Get-PSDrive -Name $drive -Scope 'Script' -ErrorAction SilentlyContinue)) {
            Remove-PSDrive -Name $drive -Scope 'Script' -Force
        }
    }

    $made
}

# The deny-apply entry GPMC writes for a SID: OD;;CR;<Apply-Group-Policy>, no inheritance.
$script:GpoPermissionDenyRule = {
    [CmdletBinding()]
    param ([string]$Sid)

    [System.DirectoryServices.ActiveDirectoryAccessRule]::new(
        [System.Security.Principal.SecurityIdentifier]::new($Sid),
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        [System.Security.AccessControl.AccessControlType]::Deny,
        [guid]$script:GpoPermissionForms.applyGroupPolicy,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
}

# One access list entry from the security descriptor codec as a .NET entry: CommonAce for A and D,
# ObjectAce for OA and OD, with the codec's flag bits and mask.
$script:GpoPermissionAce = {
    [CmdletBinding()]
    param ([object]$Entry)

    $flags = [System.Security.AccessControl.AceFlags][int]$Entry.FlagValue
    # The mask as the signed int .NET takes: GR is 0x80000000.
    $mask = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$Entry.Mask), 0)
    $who = [System.Security.Principal.SecurityIdentifier]::new($Entry.Sid)
    $qualifier = if ($Entry.Type -cin 'D', 'OD') { 'AccessDenied' } else { 'AccessAllowed' }

    if ($Entry.Type -cin 'A', 'D') {
        [System.Security.AccessControl.CommonAce]::new($flags, $qualifier, $mask, $who, $false, $null)
    } else {
        $present = [System.Security.AccessControl.ObjectAceFlags]::None
        $type = [guid]::Empty
        $inherited = [guid]::Empty

        if ($null -ne $Entry.ObjectType) {
            $present = $present -bor [System.Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent
            $type = [guid]$Entry.ObjectType
        }

        if ($null -ne $Entry.InheritedObjectType) {
            $present = $present -bor [System.Security.AccessControl.ObjectAceFlags]::InheritedObjectAceTypePresent
            $inherited = [guid]$Entry.InheritedObjectType
        }

        $aceArgs = @($flags, $qualifier, $mask, $who, $present, $type, $inherited, $false, $null)
        [System.Security.AccessControl.ObjectAce]::new.Invoke($aceArgs)
    }
}

# A SID's explicit entries in an access list object, in stored order, as a raw access list.
$script:GpoPermissionOwnEntry = {
    [CmdletBinding()]
    param ([object]$Acl, [string]$Sid)

    $identity = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $inherited = [System.Security.AccessControl.AceFlags]::Inherited
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
    $own = [System.Security.AccessControl.RawAcl]::new($raw.DiscretionaryAcl.Revision, 0)

    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -is [System.Security.AccessControl.KnownAce] -and ($ace.AceFlags -band $inherited) -eq 0 -and
            $ace.SecurityIdentifier -eq $identity) {
            $own.InsertAce($own.Count, $ace)
        }
    }

    , $own
}

# A raw access list as SDDL, for a message: Windows' writer, so its aliases are the machine's.
$script:GpoPermissionAclText = {
    [CmdletBinding()]
    param ([System.Security.AccessControl.RawAcl]$List)

    $present = [System.Security.AccessControl.ControlFlags]::DiscretionaryAclPresent
    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($present, $null, $null, $null, $List)
    $descriptor.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access).Substring(2)
}

# A raw access list's bytes, to compare two.
$script:GpoPermissionAclByte = {
    [CmdletBinding()]
    param ([System.Security.AccessControl.RawAcl]$List)

    $bytes = [byte[]]::new($List.BinaryLength)
    $List.GetBinaryForm($bytes, 0)
    , $bytes
}

# Replaces a SID's explicit entries in one access list object with the entries given, in their order,
# through the binary form. .NET's sort is not stable: two entries of one trustee that it ranks alike
# can come out swapped, depending on where they were put (decision 493: a pair added after the last
# entry of a Default GPO's folder swapped in either order). So the entries go where its first
# explicit entry was, or else before the first inherited entry, and, when .NET holds them otherwise
# there, at each other place among the explicit entries, until it holds them as given. Refuses,
# before anything is written, when no place does, naming the
# form it holds at the first place. Emits whether the list changed.
$script:GpoPermissionCustomEdit = {
    [CmdletBinding()]
    param ([object]$Acl, [string]$Sid, [object[]]$Entry, [string]$Side)

    $identity = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $inherited = [System.Security.AccessControl.AceFlags]::Inherited
    $access = [System.Security.AccessControl.AccessControlSections]::Access
    $held = [byte[]]$Acl.GetSecurityDescriptorBinaryForm()
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($held, 0)
    $list = $raw.DiscretionaryAcl
    $at = -1

    for ($index = $list.Count - 1; $index -ge 0; $index--) {
        $ace = $list[$index]

        if ($ace -is [System.Security.AccessControl.KnownAce] -and ($ace.AceFlags -band $inherited) -eq 0 -and
            $ace.SecurityIdentifier -eq $identity) {
            $list.RemoveAce($index)
            $at = $index
        }
    }

    $explicitEnd = $list.Count

    for ($index = $list.Count - 1; $index -ge 0; $index--) {
        if (($list[$index].AceFlags -band $inherited) -ne 0) {
            $explicitEnd = $index
        }
    }

    if ($at -lt 0) {
        $at = $explicitEnd
    }

    $without = [byte[]]::new($raw.BinaryLength)
    $raw.GetBinaryForm($without, 0)
    $places = @($at) + @(for ($place = 0; $place -le $explicitEnd; $place++) { if ($place -ne $at) { $place } })
    $why = 'it sorts and merges a list in canonical order'
    $refusal = $null
    $settled = $false

    foreach ($place in $places) {
        $tried = [System.Security.AccessControl.RawSecurityDescriptor]::new($without, 0)
        $into = $place

        foreach ($one in $Entry) {
            $tried.DiscretionaryAcl.InsertAce($into, (& $script:GpoPermissionAce -Entry $one))
            $into++
        }

        $written = [byte[]]::new($tried.BinaryLength)
        $tried.GetBinaryForm($written, 0)
        $Acl.SetSecurityDescriptorBinaryForm($written, $access)
        $found = & $script:GpoPermissionCustomHeld -Acl $Acl -Sid $Sid -Entry $Entry -Side $Side -Why $why

        if ($null -eq $found) {
            $settled = $true
            break
        }

        if ($null -eq $refusal) {
            $refusal = $found
        }
    }

    if (-not $settled) {
        throw [GpoHammerException]::new($refusal, 'Write', $script:GpoPermissionWriteAdr)
    }

    -not [System.Linq.Enumerable]::SequenceEqual($held, [byte[]]$Acl.GetSecurityDescriptorBinaryForm())
}

# Nothing when an access list object holds a SID's explicit entries exactly as given, byte for byte;
# otherwise the refusal's text, naming the form it holds and why.
$script:GpoPermissionCustomHeld = {
    [CmdletBinding()]
    param ([object]$Acl, [string]$Sid, [object[]]$Entry, [string]$Side, [string]$Why)

    $stored = & $script:GpoPermissionOwnEntry -Acl $Acl -Sid $Sid
    $asked = [System.Security.AccessControl.RawAcl]::new($stored.Revision, 0)

    foreach ($one in $Entry) {
        $asked.InsertAce($asked.Count, (& $script:GpoPermissionAce -Entry $one))
    }

    $storedBytes = & $script:GpoPermissionAclByte -List $stored
    $askedBytes = & $script:GpoPermissionAclByte -List $asked

    if (-not [System.Linq.Enumerable]::SequenceEqual($storedBytes, $askedBytes)) {
        "Windows holds the custom $Side entries for $Sid as '$(& $script:GpoPermissionAclText -List $stored)'," +
        " not as declared, '$(& $script:GpoPermissionAclText -List $asked)': $Why." +
        ' Declare them in the form it holds'
    }
}


function Set-GpoPermission {
    <#
        .SYNOPSIS
            Sets one principal's level, its deny-apply, or its custom entries, on one GPO.

        .DESCRIPTION
            Level: Set-GPPermission -Replace on -Server, which writes GPMC's form of the level on
            the AD object and rebuilds the GPT folder's access list from it; None removes the
            principal from both. The principal's deny-apply is dropped too, so write it after. Its
            TargetType is always Group, and the cmdlet resolves Name itself, a principal of another
            domain or a trusted forest included (project decision 435). Needs the GroupPolicy module
            loaded (Test-Prerequisite, ADR-0002 rule 2a).

            DenyApply: adds ($true) or removes ($false) the entry OD;;CR;<Apply-Group-Policy> for the
            SID on the AD object, through an ActiveDirectory drive bound to -Server; nothing is
            written to SYSVOL, as GPMC writes nothing there. Written only when it changes the list.

            Custom (decision 120 item 8): replaces the principal's explicit entries in each list
            with the entries given, in their order: on the AD object through the bound drive, then
            on the GPT folder (its DACL alone; Windows carries it to the folder's children). The
            entries go where the principal's first explicit entry was, or else before the first
            inherited entry. A list is written through its binary form, which keeps duplicates and
            order, and only when the change alters it; an empty list of entries removes the
            principal's explicit entries from that list.

            Emits $true when it wrote, $false when the lists already held what was asked (DenyApply
            and Custom). Refused, Category Write, with the cause: a container outside
            CN=Policies,CN=System, or a folder outside \\<server>\SYSVOL\<domain>\Policies\{GUID};
            a custom entry for another trustee or marked inherited (ID); any failed lookup or
            write.

        .PARAMETER Server
            The DC to write to: the PDC emulator (ADR-0005 rule 1).

        .PARAMETER Domain
            The domain's DNS name, for Set-GPPermission.

        .PARAMETER Id
            The GPO's GUID.

        .PARAMETER DistinguishedName
            The Group Policy container, from Get-GroupPolicyContainer.

        .PARAMETER Path
            The GPT folder, from Get-GroupPolicyTemplate: on the PDC emulator's own share.

        .PARAMETER Sid
            The principal's SID.

        .PARAMETER Name
            The principal's NT account name, as Set-GPPermission's TargetName.

        .PARAMETER Level
            Read, Apply, Edit, EditDeleteModifySecurity, or None to remove the principal.

        .PARAMETER DenyApply
            $true to deny the principal Apply Group Policy, $false to stop denying it.

        .PARAMETER DirectoryEntry
            The principal's entries for the AD object, GpoHammer.AccessListEntry items from
            Get-SecurityDescriptor read against the domain SID, each with the principal's SID.

        .PARAMETER SysvolEntry
            The principal's entries for the GPT folder, the same way.

        .EXAMPLE
            $levelArgs = @{ Server = $pdc; Domain = $dns; Id = $gpc.Id; Sid = $sid; Name = 'CONTOSO\testgroup' }
            $null = Set-GpoPermission @levelArgs -Level Read -Confirm:$false

            Grants CONTOSO\testgroup Read, as the Delegation tab does.

        .EXAMPLE
            $denyArgs = @{ Server = $pdc; DistinguishedName = $gpc.DistinguishedName; Sid = $sid }
            $null = Set-GpoPermission @denyArgs -DenyApply $true -Confirm:$false

            Denies the principal Apply Group Policy, as the Advanced dialog does.

        .EXAMPLE
            $customArgs = @{ Server = $pdc; DistinguishedName = $gpc.DistinguishedName; Path = $gpt.Path }
            $entries = (Get-SecurityDescriptor -Text ('D:' + $custom.Directory) -DomainSid $domainSid).Dacl.Entry
            $entryArgs = @{ Sid = $sid; DirectoryEntry = $entries; SysvolEntry = @() }
            $null = Set-GpoPermission @customArgs @entryArgs -Confirm:$false

            Gives the principal exactly the declared entries on the AD object, and none on SYSVOL.

        .LINK
            docs/adr/0010-gpo-permissions.md
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Level')]
    [OutputType([bool])]
    param (
        # The PDC emulator.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The domain's DNS name.
        [Parameter(Mandatory, ParameterSetName = 'Level')]
        [ValidateNotNullOrEmpty()]
        [string]$Domain,

        # The GPO's GUID.
        [Parameter(Mandatory, ParameterSetName = 'Level')]
        [guid]$Id,

        # The Group Policy container.
        [Parameter(Mandatory, ParameterSetName = 'DenyApply')]
        [Parameter(Mandatory, ParameterSetName = 'Custom')]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName,

        # The GPT folder.
        [Parameter(Mandatory, ParameterSetName = 'Custom')]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The principal's SID.
        [Parameter(Mandatory)]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string]$Sid,

        # The principal's NT account name.
        [Parameter(Mandatory, ParameterSetName = 'Level')]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        # The level, or None.
        [Parameter(Mandatory, ParameterSetName = 'Level')]
        [ValidateSet('Read', 'Apply', 'Edit', 'EditDeleteModifySecurity', 'None')]
        [string]$Level,

        # Deny Apply Group Policy, or stop denying it.
        [Parameter(Mandatory, ParameterSetName = 'DenyApply')]
        [bool]$DenyApply,

        # The principal's entries for the AD object.
        [Parameter(Mandatory, ParameterSetName = 'Custom')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AccessListEntry')]
        [object[]]$DirectoryEntry,

        # The principal's entries for the GPT folder.
        [Parameter(Mandatory, ParameterSetName = 'Custom')]
        [AllowEmptyCollection()]
        [PSTypeName('GpoHammer.AccessListEntry')]
        [object[]]$SysvolEntry
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Level') {
            $braced = '{' + $Id.ToString().ToUpperInvariant() + '}'

            if ($PSCmdlet.ShouldProcess("$Name on GPO $braced", "Set permission level $Level")) {
                $grant = @{
                    Guid            = $Id
                    TargetName      = $Name
                    TargetType      = $script:GpoPermissionTargetType
                    PermissionLevel = $script:GpoPermissionCmdletLevel[$Level]
                    Replace         = $true
                    Server          = $Server
                    DomainName      = $Domain
                    Confirm         = $false
                    ErrorAction     = 'Stop'
                }

                try {
                    $null = Set-GPPermission @grant
                } catch {
                    $text = "Cannot set $Name ($Sid) to $Level on GPO $braced at '$Server': " +
                    $_.Exception.Message
                    throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr, $_.Exception)
                }

                $true
            }
        } elseif ($PSCmdlet.ParameterSetName -eq 'DenyApply') {
            & $script:GpoPermissionContainerScope -DistinguishedName $DistinguishedName
            $verb = if ($DenyApply) { 'Deny' } else { 'Stop denying' }

            if ($PSCmdlet.ShouldProcess($DistinguishedName, "$verb Apply Group Policy to $Sid")) {
                $rule = & $script:GpoPermissionDenyRule -Sid $Sid
                $add = $DenyApply
                # Neither call says whether it changed the list, so compare the list before and after.
                $change = {
                    param ([object]$Acl)

                    $held = $Acl.GetSecurityDescriptorSddlForm('Access')

                    if ($add) {
                        $Acl.AddAccessRule($rule)
                    } else {
                        $Acl.RemoveAccessRuleSpecific($rule)
                    }

                    $Acl.GetSecurityDescriptorSddlForm('Access') -cne $held
                }.GetNewClosure()

                $editArgs = @{ Server = $Server; DistinguishedName = $DistinguishedName; Change = $change }
                & $script:GpoPermissionDirectoryEdit @editArgs
            }
        } else {
            & $script:GpoPermissionContainerScope -DistinguishedName $DistinguishedName

            if ($Path -notmatch $script:GroupPolicyTemplateWritePattern) {
                $text = "Write outside the GPT of a bound GPO: '$Path' is not" +
                ' \\<server>\SYSVOL\<domain>\Policies\{GUID}'
                throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr)
            }

            foreach ($entry in @($DirectoryEntry) + @($SysvolEntry)) {
                if ($entry.Sid -cne $Sid.ToUpperInvariant()) {
                    $text = "Custom entry $($entry.Raw) is not the principal's: its trustee is" +
                    " '$($entry.Trustee)', not $Sid"
                    throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr)
                }

                if ($entry.Flag -ccontains 'ID') {
                    $text = "Custom entry $($entry.Raw) is marked inherited (ID); an inherited entry comes" +
                    ' from the parent and is not written'
                    throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr)
                }
            }

            if ($PSCmdlet.ShouldProcess("$DistinguishedName and $Path", "Replace the custom entries of $Sid")) {
                $forDirectory = @($DirectoryEntry)
                $principal = $Sid
                $edit = $script:GpoPermissionCustomEdit

                # The GPT folder's edit is made and checked in memory first, so a refusal on either
                # side writes neither; it is written after the AD object.
                try {
                    # Access alone, so only the DACL is written back: never the owner.
                    $folder = [System.IO.DirectoryInfo]::new($Path)
                    $sections = [System.Security.AccessControl.AccessControlSections]::Access
                    $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl($folder, $sections)
                    $sysvol = & $edit -Acl $acl -Sid $principal -Entry @($SysvolEntry) -Side 'SYSVOL'
                } catch [GpoHammerException] {
                    throw
                } catch {
                    $text = "Cannot read the access list of '$Path': $($_.Exception.Message)"
                    throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr, $_.Exception)
                }

                $replace = {
                    param ([object]$Acl)

                    & $edit -Acl $Acl -Sid $principal -Entry $forDirectory -Side 'directory'
                }.GetNewClosure()

                # AD can store a form .NET keeps in memory (decision 270), so the write is read back.
                $holds = $script:GpoPermissionCustomHeld
                $readBack = {
                    param ([object]$Acl)

                    $why = 'AD stored them so on the write, and the list was put back as it was'
                    & $holds -Acl $Acl -Sid $principal -Entry $forDirectory -Side 'directory' -Why $why
                }.GetNewClosure()

                $editArgs = @{
                    Server            = $Server
                    DistinguishedName = $DistinguishedName
                    Change            = $replace
                    Check             = $readBack
                }
                $directory = & $script:GpoPermissionDirectoryEdit @editArgs

                if ($sysvol) {
                    try {
                        [System.IO.FileSystemAclExtensions]::SetAccessControl($folder, $acl)
                    } catch {
                        $text = "Cannot write the access list of '$Path': $($_.Exception.Message)"
                        $adr = $script:GpoPermissionWriteAdr
                        throw [GpoHammerException]::new($text, 'Write', $adr, $_.Exception)
                    }
                }

                $directory -or $sysvol
            }
        }
    }
}


function Remove-GpoPermission {
    <#
        .SYNOPSIS
            Removes every entry a SID holds on one GPO, on the AD object and the GPT folder.

        .DESCRIPTION
            For a dead SID (project decision 56), which Set-GPPermission refuses as not a valid
            user, and for a principal held as custom and declared otherwise, before its level is
            set (decision 120 item 9): purges the SID's entries from the AD object's access list, through an
            ActiveDirectory drive bound to -Server, then from the GPT folder's (its DACL alone is
            written, and Windows carries the change to the folder's children). Run it after every
            Set-GpoPermission -Level on the GPO, as Set-GPPermission rebuilds the folder's list from
            the AD object.

            Emits $true when either list held the SID. Refused, Category Write, with the cause: a
            container outside CN=Policies,CN=System or a folder outside
            \\<server>\SYSVOL\<domain>\Policies\{GUID} (ADR-0005 rule 9), or a failed write.

        .PARAMETER Server
            The DC to write to: the PDC emulator (ADR-0005 rule 1).

        .PARAMETER DistinguishedName
            The Group Policy container, from Get-GroupPolicyContainer.

        .PARAMETER Path
            The GPT folder, from Get-GroupPolicyTemplate: on the PDC emulator's own share.

        .PARAMETER Sid
            The SID: a dead one, or a principal held as custom and declared otherwise.

        .EXAMPLE
            $removeArgs = @{ Server = $pdc; DistinguishedName = $gpc.DistinguishedName; Path = $gpt.Path }
            $null = Remove-GpoPermission @removeArgs -Sid 'S-1-5-21-1-2-3-1000' -Confirm:$false

            Removes the dead SID's entries from both access lists.

        .LINK
            docs/adr/0010-gpo-permissions.md
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param (
        # The PDC emulator.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The Group Policy container.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$DistinguishedName,

        # The GPT folder.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        # The SID to purge.
        [Parameter(Mandatory)]
        [ValidatePattern('^S-1-\d+(-\d+)+$')]
        [string]$Sid
    )

    process {
        & $script:GpoPermissionContainerScope -DistinguishedName $DistinguishedName

        if ($Path -notmatch $script:GroupPolicyTemplateWritePattern) {
            $text = "Write outside the GPT of a bound GPO: '$Path' is not" +
            ' \\<server>\SYSVOL\<domain>\Policies\{GUID}'
            throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr)
        }

        if ($PSCmdlet.ShouldProcess("$DistinguishedName and $Path", "Remove every entry of $Sid")) {
            $identity = [System.Security.Principal.SecurityIdentifier]::new($Sid)
            $purge = {
                param ([object]$Acl)

                $held = $Acl.GetSecurityDescriptorSddlForm('Access')
                $Acl.PurgeAccessRules($identity)
                $Acl.GetSecurityDescriptorSddlForm('Access') -cne $held
            }.GetNewClosure()

            $editArgs = @{ Server = $Server; DistinguishedName = $DistinguishedName; Change = $purge }
            $directory = & $script:GpoPermissionDirectoryEdit @editArgs
            $sysvol = $false

            try {
                # Access alone, so only the DACL is written back: never the owner.
                $folder = [System.IO.DirectoryInfo]::new($Path)
                $sections = [System.Security.AccessControl.AccessControlSections]::Access
                $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl($folder, $sections)

                if (& $purge -Acl $acl) {
                    [System.IO.FileSystemAclExtensions]::SetAccessControl($folder, $acl)
                    $sysvol = $true
                }
            } catch {
                $text = "Cannot write the access list of '$Path': $($_.Exception.Message)"
                throw [GpoHammerException]::new($text, 'Write', $script:GpoPermissionWriteAdr, $_.Exception)
            }

            $directory -or $sysvol
        }
    }
}
