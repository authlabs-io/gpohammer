# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Matthew Shortland

#Requires -PSEdition Core
#Requires -Version 7.4

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The domain snapshot - every domain read import and plan share, made once from the PDC emulator
# (ADR-0005 rule 1). It composes the adapters that read each part; each refuses as its own help
# says. Those refusals pass through, but for a GPO's own when import collects them (decision 540).

$script:DomainSnapshotAdr = 'docs/adr/0005-sysvol-write-model.md'

# The SIDs of one access list, as SDDL, in order. RawSecurityDescriptor turns SDDL's aliases into
# SIDs through this machine's own domain, which is the domain read: the account is a member of it.
$script:DomainSnapshotSid = {
    [CmdletBinding()]
    param ([string]$Sddl)

    $descriptor = [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl)

    foreach ($entry in $descriptor.DiscretionaryAcl) {
        $entry.SecurityIdentifier.Value
    }
}

# The network policy areas (ADR-0022 rule 2): each one's word in messages, class, path, attributes
# and reader. Wireless names the XP wireless policy's class, refused for good (decision 305 item 4).
$script:DomainSnapshotWiredKind = @{
    Word   = 'wired policy'
    Class  = $script:WiredPolicyClass
    Path   = $script:WiredPolicyPath
    Guid   = 'ms-net-ieee-8023-GP-PolicyGUID'
    Data   = 'ms-net-ieee-8023-GP-PolicyData'
    Reader = 'Get-WiredPolicy'
}
$script:DomainSnapshotWirelessKind = @{
    Word   = 'wireless policy'
    Class  = $script:WirelessPolicyClass
    Path   = $script:WirelessPolicyPath
    Guid   = 'ms-net-ieee-80211-GP-PolicyGUID'
    Data   = 'ms-net-ieee-80211-GP-PolicyData'
    Reader = 'Get-WirelessPolicy'
}
$script:DomainSnapshotXpWireless = 'msieee80211-Policy'
# The deployed printer's attributes.
$script:DomainSnapshotPrinterAttribute = @('uNCName', 'serverName', 'printerName', 'printAttributes')

# Every object below CN=Policies,CN=System, in one subtree search the content areas held as AD
# objects share (ADR-0022 rule 10), so an object the account cannot read is refused rather than
# dropped (project decision 40). An object at or below a GPO in $Skip, one the account cannot read
# that a mirror skips (PRD-0038), is left out before any check.
$script:DomainSnapshotPolicyObject = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Policies, [string[]]$Skip = @())

    $adr = $script:WiredPolicyAdr

    try {
        $searchArgs = @{
            Server      = $Server
            SearchBase  = $Policies
            SearchScope = 'Subtree'
            LDAPFilter  = '(objectClass=*)'
            Properties  = @('description') + $script:DomainSnapshotPrinterAttribute
            ErrorAction = 'Stop'
        }

        foreach ($kind in @($script:DomainSnapshotWiredKind, $script:DomainSnapshotWirelessKind)) {
            $searchArgs.Properties += @($kind.Guid, $kind.Data)
        }
        $item = @(Get-ADObject @searchArgs)
    } catch {
        $text = "Cannot read the objects below CN=Policies,CN=System from '$Server' through Active"
        $text += " Directory Web Services (TCP 9389): $($_.Exception.Message)"
        throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.unreadable', $_.Exception)
    }

    if ($Skip.Count -gt 0) {
        $ignoreCase = [System.StringComparison]::OrdinalIgnoreCase
        $item = @(foreach ($one in $item) {
                $skipDn = [string]$one.DistinguishedName
                $below = @($Skip | Where-Object -FilterScript {
                        $skipDn.Equals($_, $ignoreCase) -or $skipDn.EndsWith(",$_", $ignoreCase)
                    })

                if ($below.Count -eq 0) {
                    $one
                }
            })
    }

    , $item
}

# Refuses an object of that search the account cannot read, and a Windows XP wireless policy.
$script:DomainSnapshotPolicyCheck = {
    [CmdletBinding()]
    param ([string]$Server, [object[]]$Item)

    $adr = $script:WiredPolicyAdr

    foreach ($one in $Item) {
        if ([string]$one.ObjectClass -eq '') {
            $text = "Cannot read '$($one.DistinguishedName)' on '$Server': the account running GPOHammer"
            $text += ' needs Read on every object below CN=Policies,CN=System'
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.object-unreadable', $null)
        }

        if ([string]$one.ObjectClass -eq $script:DomainSnapshotXpWireless) {
            $text = "'$($one.DistinguishedName)' is a Windows XP wireless policy"
            $text += " ($script:DomainSnapshotXpWireless), which GPOHammer refuses for good;"
            $text += ' delete it in GPMC'
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.xp-wireless', $null)
        }
    }
}

# Each container's index in the snapshot, by GPO GUID.
$script:DomainSnapshotIndex = {
    [CmdletBinding()]
    param ([object[]]$Container)

    $at = @{}

    for ($index = 0; $index -lt $Container.Count; $index++) {
        $at[$Container[$index].Id] = $index
    }

    $at
}

# Each GPO's policy of the network policy area $Kind names, in the containers' order, null for a GPO
# with none (ADR-0022 rules 6, 7 and 10, PRD-0024, PRD-0026). An object of the class is refused by
# name outside its path, beside a second in one GPO, and with a name that needs RDN escaping; the
# engine's reader reads the rest.
$script:DomainSnapshotNetworkPolicy = {
    [CmdletBinding()]
    param ([hashtable]$Kind, [string]$Policies, [object[]]$Item, [object[]]$Container)

    $adr = $script:WiredPolicyAdr
    $word = $Kind.Word
    $dataAttribute = $Kind.Data
    $at = & $script:DomainSnapshotIndex -Container $Container
    $held = [object[]]::new($Container.Count)
    $placed = '^CN=(?<name>(?:[^,\\]|\\.)+),' + [regex]::Escape($Kind.Path) +
    ',CN=(?<gpo>\{[0-9A-Fa-f-]{36}\}),' + [regex]::Escape($Policies) + '$'

    foreach ($one in $Item) {
        $dn = [string]$one.DistinguishedName
        $class = [string]$one.ObjectClass

        if ($class -cne $Kind.Class) {
            continue
        }

        $where = [regex]::Match($dn, $placed, 'IgnoreCase')
        $gpoId = [guid]::Empty

        if (-not $where.Success -or -not [guid]::TryParse($where.Groups['gpo'].Value, [ref]$gpoId) -or
            -not $at.ContainsKey($gpoId)) {
            $text = $word.Substring(0, 1).ToUpperInvariant() + $word.Substring(1)
            $text += " '$dn' is not at CN=<name>,$($Kind.Path) under a GPO's container"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.misplaced', $null)
        }

        $index = $at[$gpoId]
        $gpo = $Container[$index].DisplayName
        $rdn = $where.Groups['name'].Value

        if ($rdn.Contains('\')) {
            $text = "GPO $gpo $word '$rdn' has a name that needs RDN escaping, which GPMC is not"
            $text += ' captured writing'
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.rdn-escaping', $null)
        }

        if ($null -ne $held[$index]) {
            $text = "GPO $gpo holds two $word objects: $($held[$index].Name), $rdn"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.two-objects', $null)
        }

        if ([string]$one.$dataAttribute -eq '') {
            $text = "GPO $gpo $word '$rdn' has no $dataAttribute, which GPMC always writes"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.no-data', $null)
        }

        $readArgs = @{
            Gpo               = $gpo
            Name              = $rdn
            Description       = $one.description
            PolicyData        = [string]$one.$dataAttribute
            PolicyGuid        = $one.($Kind.Guid)
            DistinguishedName = $dn
        }
        $held[$index] = & $Kind.Reader @readArgs
    }

    , $held
}

# Each GPO's deployed printers, in the containers' order (ADR-0022, PRD-0025): null for a GPO
# holding neither side's PushedPrinterConnections, else Machine and User, each null or { Container
# (its distinguished name, or null), Printer (sorted by path, ignoring case) }. Refused by name: a
# connection outside a side's PushedPrinterConnections, another class inside it, and one path twice
# on a side (decision 314); the engine reads the rest.
$script:DomainSnapshotDeployedPrinter = {
    [CmdletBinding()]
    param ([object[]]$Item, [string]$Policies, [object[]]$Container)

    $adr = $script:DeployedPrinterAdr
    $at = & $script:DomainSnapshotIndex -Container $Container
    $held = [object[]]::new($Container.Count)
    $tail = ',CN=(?<side>Machine|User),CN=(?<gpo>\{[0-9A-Fa-f-]{36}\}),' + [regex]::Escape($Policies) + '$'
    $holder = '^CN=' + $script:DeployedPrinterContainer + $tail
    $inside = '^(?<rdn>.+),CN=' + $script:DeployedPrinterContainer + $tail
    $printerRdn = '^CN=(?:[^,\\]|\\.)+$'
    $sideOf = {
        param ([System.Text.RegularExpressions.Match]$Found)

        $gpoId = [guid]::Empty

        if (-not [guid]::TryParse($Found.Groups['gpo'].Value, [ref]$gpoId) -or -not $at.ContainsKey($gpoId)) {
            $null
        } else {
            $index = $at[$gpoId]
            $side = (Get-Culture).TextInfo.ToTitleCase($Found.Groups['side'].Value.ToLowerInvariant())

            if ($null -eq $held[$index]) {
                $held[$index] = [pscustomobject]@{ Machine = $null; User = $null }
            }

            if ($null -eq $held[$index].$side) {
                $held[$index].$side = [pscustomobject]@{
                    Container = $null
                    Printer   = [System.Collections.Generic.List[object]]::new()
                }
            }

            [pscustomobject]@{ Gpo = $Container[$index].DisplayName; Side = $side; Held = $held[$index].$side }
        }
    }

    foreach ($one in $Item) {
        $dn = [string]$one.DistinguishedName
        $class = [string]$one.ObjectClass
        $isPrinter = $class -ceq $script:DeployedPrinterClass
        $box = [regex]::Match($dn, $holder, 'IgnoreCase')

        if ($box.Success -and -not $isPrinter) {
            $found = & $sideOf -Found $box

            if ($null -ne $found) {
                $found.Held.Container = $dn
            }

            continue
        }

        $within = [regex]::Match($dn, $inside, 'IgnoreCase')

        if (-not $within.Success) {
            if ($isPrinter) {
                $text = "Deployed printer '$dn' is not at CN=<GUID>,CN=$script:DeployedPrinterContainer"
                $text += ",CN=Machine or CN=User under a GPO's container"
                throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.printer-misplaced', $null)
            }

            continue
        }

        $found = & $sideOf -Found $within

        if ($null -eq $found -or ($isPrinter -and $within.Groups['rdn'].Value -notmatch $printerRdn)) {
            $text = "Deployed printer '$dn' is not at CN=<GUID>,CN=$script:DeployedPrinterContainer"
            $text += ",CN=Machine or CN=User under a GPO's container"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.printer-misplaced', $null)
        }

        if (-not $isPrinter) {
            $text = "GPO $($found.Gpo) holds '$dn', of class $class, in its $($found.Side) side's"
            $text += " $script:DeployedPrinterContainer, which holds only deployed printers"
            throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.printer-class', $null)
        }

        $readArgs = @{
            Gpo               = $found.Gpo
            Side              = $found.Side
            UncName           = [string]$one.uNCName
            ServerName        = [string]$one.serverName
            PrinterName       = [string]$one.printerName
            PrintAttributes   = $one.printAttributes
            DistinguishedName = $dn
        }
        $printer = Get-DeployedPrinter @readArgs

        foreach ($other in $found.Held.Printer) {
            if ($other.Path -eq $printer.Path) {
                $text = "GPO $($found.Gpo) holds two deployed printers on its $($found.Side) side for one path:"
                $text += " '$($other.Path)', '$($printer.Path)'"
                throw [GpoHammerException]::new($text, 'Precondition', $adr, 'snapshot.two-printers', $null)
            }
        }

        $found.Held.Printer.Add($printer)
    }

    foreach ($gpoHeld in $held) {
        if ($null -eq $gpoHeld) {
            continue
        }

        foreach ($side in 'Machine', 'User') {
            if ($null -ne $gpoHeld.$side) {
                $sorted = $gpoHeld.$side.Printer
                $sorted.Sort([System.Comparison[object]] {
                        param ($Left, $Right)

                        [System.StringComparer]::OrdinalIgnoreCase.Compare($Left.Path, $Right.Path)
                    })
                $gpoHeld.$side.Printer = $sorted.ToArray()
            }
        }
    }

    , $held
}


# The search's objects checked and read: Wired, Wireless and Printer, each in the containers' order.
$script:DomainSnapshotPolicy = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Policies, [object[]]$Item, [object[]]$Container)

    & $script:DomainSnapshotPolicyCheck -Server $Server -Item $Item
    $objectArgs = @{ Policies = $Policies; Item = $Item; Container = $Container }

    [pscustomobject]@{
        Wired    = & $script:DomainSnapshotNetworkPolicy @objectArgs -Kind $script:DomainSnapshotWiredKind
        Wireless = & $script:DomainSnapshotNetworkPolicy @objectArgs -Kind $script:DomainSnapshotWirelessKind
        Printer  = & $script:DomainSnapshotDeployedPrinter @objectArgs
    }
}

# DomainSnapshotPolicy's result with each refusal kept in Refusal (decision 540): each GPO is read
# with its own objects alone, and one already refused is not read, so its objects are not called
# misplaced. Every object below no GPO the snapshot holds is checked by itself, for no GPO.
$script:DomainSnapshotPolicyKept = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Policies, [object[]]$Item, [object[]]$Container, [object]$Refusal)

    $at = & $script:DomainSnapshotIndex -Container $Container
    $own = @{}
    $stray = [System.Collections.Generic.List[object]]::new()
    $tail = '(?:^|,)CN=(?<gpo>\{[0-9A-Fa-f-]{36}\}),' + [regex]::Escape($Policies) + '$'
    $read = [pscustomobject]@{
        Wired    = [object[]]::new($Container.Count)
        Wireless = [object[]]::new($Container.Count)
        Printer  = [object[]]::new($Container.Count)
    }

    foreach ($gpoId in $at.Keys) {
        $own[$gpoId] = [System.Collections.Generic.List[object]]::new()
    }

    foreach ($one in $Item) {
        $where = [regex]::Match([string]$one.DistinguishedName, $tail, 'IgnoreCase')
        $gpoId = [guid]::Empty

        if ($where.Success -and [guid]::TryParse($where.Groups['gpo'].Value, [ref]$gpoId) -and
            $own.ContainsKey($gpoId)) {
            $own[$gpoId].Add($one)
        } else {
            $stray.Add($one)
        }
    }

    for ($index = 0; $index -lt $Container.Count; $index++) {
        $gpoId = [guid]$Container[$index].Id

        if (& $script:ImportContentRefused -Refusal $Refusal -Id $gpoId) {
            continue
        }

        $keptArgs = @{
            Refusal  = $Refusal
            Id       = $gpoId
            Step     = $script:DomainSnapshotPolicy
            Argument = @{
                Server    = $Server
                Policies  = $Policies
                Item      = $own[$gpoId].ToArray()
                Container = @($Container[$index])
            }
        }
        $found = & $script:ImportContentKept @keptArgs

        if ($null -ne $found) {
            $read.Wired[$index] = $found.Wired[0]
            $read.Wireless[$index] = $found.Wireless[0]
            $read.Printer[$index] = $found.Printer[0]
        }
    }

    foreach ($one in $stray) {
        $keptArgs = @{
            Refusal  = $Refusal
            Id       = $null
            Step     = $script:DomainSnapshotPolicy
            Argument = @{ Server = $Server; Policies = $Policies; Item = @($one); Container = @() }
        }
        $null = & $script:ImportContentKept @keptArgs
    }

    $read
}

# Each container's GPT, in order, null for one refused, its refusal, naming the GPO, kept in Refusal
# (decision 540). After a refusal the server's SYSVOL must still answer, or the run stops there:
# otherwise every GPO would be listed for one fault.
$script:DomainSnapshotTemplateKept = {
    [CmdletBinding()]
    param ([string]$Server, [string]$Domain, [object[]]$Container, [object]$Refusal)

    $held = [object[]]::new($Container.Count)
    $share = & $script:GroupPolicyTemplateShare -Server $Server
    $policiesPath = '{0}\{1}\Policies' -f $share, $Domain
    $readOne = {
        param ([object]$One, [string]$From)

        $One | Get-GroupPolicyTemplate -Server $From
    }

    for ($index = 0; $index -lt $Container.Count; $index++) {
        $keptArgs = @{
            Refusal  = $Refusal
            Id       = [guid]$Container[$index].Id
            Step     = $script:ImportContentNamed
            Argument = @{
                Container = $Container[$index]
                Name      = $Container[$index].DisplayName
                Step      = $readOne
                Argument  = @{ One = $Container[$index]; From = $Server }
            }
        }
        $template = & $script:ImportContentKept @keptArgs

        # A step that emits nothing emits AutomationNull, which an array would lose when piped.
        if ($null -ne $template) {
            $held[$index] = $template
        }

        if (& $script:ImportContentRefused -Refusal $Refusal -Id $Container[$index].Id) {
            & $script:GroupPolicyTemplateReach -Policies $policiesPath -Server $Server
        }
    }

    , $held
}

# Adds to Found every SID one GPO's permissions and content hold, and to Place each OU and site its
# preference targets name. Run through ImportContentNamed, so a refusal names the GPO.
$script:DomainSnapshotFound = {
    [CmdletBinding()]
    param ([object]$Container, [object]$Template, [string]$DomainSid, [object]$Found, [object]$Place)

    $Found.AddRange([string[]]@(& $script:DomainSnapshotSid -Sddl $Container.AccessList))
    $Found.AddRange([string[]]@(& $script:DomainSnapshotSid -Sddl $Template.AccessList))

    if ($null -ne $Template.SecurityTemplate) {
        $principals = @(Get-Principal -SecurityTemplate $Template.SecurityTemplate)
        $Found.AddRange([string[]]@($principals | ForEach-Object -Process { $_.Sid }))
    }

    # A preference target's group (project decision 145), OU and site (decision 295), in
    # every preference file, settings' included (decision 205).
    foreach ($xml in @(& $script:PreferenceTargetFile -Template $Template)) {
        foreach ($item in @($xml.Item)) {
            $Found.AddRange([string[]]@(& $script:PreferenceTargetSid -Node $item.Node))
            $Place.AddRange([object[]]@(& $script:PreferenceTargetScope -Node $item.Node))
        }
    }

    # A local group member (ADR-0009 rule 4, PRD-0013).
    foreach ($xml in @($Template.MachineGroupsXml, $Template.UserGroupsXml)) {
        foreach ($item in @(if ($null -ne $xml) { $xml.Item })) {
            $Found.AddRange([string[]]@(& $script:PreferenceLocalGroupSid -Node $item.Node))
        }
    }

    # A global audit entry's trustee (PRD-0020), a domain alias as the domain's SID.
    foreach ($row in @(if ($null -ne $Template.AdvancedAuditPolicy) {
                $Template.AdvancedAuditPolicy.Row
            })) {
        if ($row.SettingValue.StartsWith('S:', [System.StringComparison]::Ordinal)) {
            $descriptorArgs = @{ Text = $row.SettingValue; DomainSid = $DomainSid }
            $sacl = (Get-SecurityDescriptor @descriptorArgs).Sacl
            $Found.AddRange([string[]]@($sacl.Entry | Where-Object -FilterScript { $null -ne $_.Sid } |
                        ForEach-Object -MemberName Sid))
        }
    }

    # An EFS agent's owner (project decision 118 item 4). A malformed EFSBlob gives none
    # here; the certificate reader refuses it by name.
    foreach ($pol in @($Template.MachineRegistryPol, $Template.UserRegistryPol)) {
        foreach ($record in @(if ($null -ne $pol) { $pol.Record })) {
            if ($record.Value -eq $script:CertificateEfsValue -and $record.Type -eq 3) {
                $agents = & $script:CertificateEfsRead -Data $record.Data

                foreach ($agent in @(if ($null -ne $agents) { $agents })) {
                    if ($null -ne $agent.Sid) {
                        $Found.Add($agent.Sid)
                    }
                }
            }
        }
    }

    # Each principal a firewall rule or IPsec tunnel list names (PRD-0017, PRD-0018), so
    # import and plan name it.
    $machinePol = $Template.MachineRegistryPol
    $firewallRecords = @(if ($null -ne $machinePol) { $machinePol.Record })
    $sidArgs = @{ Record = $firewallRecords; DomainSid = $DomainSid }
    $Found.AddRange([string[]]@(& $script:FirewallRecordSid @sidArgs))
    # Each user an AppLocker rule names (PRD-0023).
    $Found.AddRange([string[]]@(& $script:RuleCollectionRecordSid -Record $firewallRecords))

    # Each redirection group a fdeploy1.ini holds (PRD-0016), written lower-case; Everyone,
    # a basic folder's, is not a group to name.
    $fdeploy = $Template.FdeployIni

    foreach ($folder in @(if ($null -ne $fdeploy) { $fdeploy.Folder })) {
        foreach ($section in @($folder.Section)) {
            if ($section.Sid -cne $script:RedirectedFolderEveryone.ToLowerInvariant()) {
                $Found.Add($section.Sid.ToUpperInvariant())
            }
        }
    }
}


function Get-DomainSnapshot {
    <#
        .SYNOPSIS
            Reads everything import and plan need from the domain, once.

        .DESCRIPTION
            Emits one GpoHammer.DomainSnapshot:
              - Server, the server read, and Domain and DomainSid, from Get-ADDomain;
              - ForestRootSid, the forest root domain's SID: DomainSid in the root, else from
                Get-ADDomain of the root, read from the root (project decision 431);
              - GroupPolicyContainer, every one, from Get-GroupPolicyContainer, and
                GroupPolicyTemplate, the GPT of each in the same order, from
                Get-GroupPolicyTemplate;
              - WmiFilter, every one, from Get-WmiFilter;
              - WiredPolicy, each GPO's wired policy in the same order (null for none), from one
                subtree search below CN=Policies,CN=System read by Get-WiredPolicy; refused, Category
                Precondition, for an object the account cannot read, a wired policy outside its path
                or with a name that needs RDN escaping, and a second in one GPO (ADR-0022);
              - WirelessPolicy, each GPO's wireless policy in the same order (null for none), from
                the same search read by Get-WirelessPolicy, refused as wired's; a Windows XP wireless
                policy (msieee80211-Policy) anywhere below CN=Policies,CN=System is refused, Category
                Precondition (decision 305);
              - DeployedPrinter, each GPO's deployed printers in the same order, from the same
                search read by Get-DeployedPrinter: null for a GPO holding neither side's
                PushedPrinterConnections, else Machine and User, each null or { Container,
                Printer }; refused, Category Precondition, for a connection outside a side's
                PushedPrinterConnections, another class inside it, and one path twice on a side
                (PRD-0025);
              - Scope, a dictionary of scopes from Get-Scope: without -DistinguishedName, every
                scope in the domain holding link state, then every site (project decision 303),
                keyed by its own DN; with it, the scopes named, keyed by
                each DN exactly as named, so a link order finds its scope by its own scope: text
                and the directory, not this code, decides which object a DN names;
              - CentralStore, from Get-CentralStore, at the server's
                SYSVOL\<domain>\Policies\PolicyDefinitions;
              - NtAccountName, SID to name (null for a dead SID), from Get-NtAccountName, for every
                SID in both access lists of every GPO, in every security template, in every
                preference target a Drives file holds, in every global audit entry, and in -Sid,
                each asked once, in the order first met;
              - NtAccountSid, name to SID (null for a name nothing holds), from Get-NtAccountName
                -Name, for each name in -AccountName, ignoring case (project decision 174);
              - ScopePresence, by kind (distinguishedName, site) then name ignoring case, whether
                the domain holds it, from Test-Scope, for every OU and site a preference target
                in any GPO names and in -TargetScope (project decision 295);
              - Unreadable, each GPO the account cannot read, as { Id, DistinguishedName } in GUID
                order: empty unless -SkipUnreadable (PRD-0038). Such a GPO, and every object below
                it, is in no other property;
              - Refused, each refusal -CollectRefusal kept, as { Id, Exception }, at most one for each
                GPO: Id is the GPO's, or null for an object below no GPO; empty without the switch.

            Refused as each adapter it calls refuses; without -CollectRefusal, nothing is caught
            here. Without -SkipUnreadable, a GPO the account cannot read is refused (project
            decision 40).

        .PARAMETER Server
            The PDC emulator, from Get-PdcEmulator (ADR-0005 rule 1).

        .PARAMETER DistinguishedName
            The scopes to read, as plan's link orders name them; none reads no scope. Left out,
            every scope holding link state is read, as import needs.

        .PARAMETER Sid
            More SIDs to name: those the declarations' preference targets name, which plan checks
            (project decision 145) and the GPOs may not hold yet.

        .PARAMETER AccountName
            The account names the declarations' scheduled tasks name, which plan resolves
            (project decision 174).

        .PARAMETER TargetScope
            More OUs and sites to look up, as { Kind, Name }, Kind distinguishedName or site:
            those the declarations' preference targets name, which plan checks (project decision
            295).

        .PARAMETER SkipUnreadable
            Leaves out each GPO the account cannot read, and everything below it, listing it in
            Unreadable rather than refusing: a mirror's run (PRD-0038). A domain import and plan
            leave it out.

        .PARAMETER CollectRefusal
            Keeps the refusal of a GPO's template, of its objects or of its SIDs in Refused, and
            reads the other GPOs, for ConvertTo-DeclarationSet to refuse them all together (project
            decision 540): a domain import and a mirror's run. A refused GPO stays in
            GroupPolicyContainer, with null for its template, policies and printers. What is not
            one GPO's content still stops the read: the directory search, the containers, WMI
            filters and scopes, the central store, the name lookups, and a SYSVOL share that no
            longer answers. Plan and one GPO's import leave it out.

        .EXAMPLE
            $snapshot = Get-DomainSnapshot -Server $pdc.Name

            Reads the domain for import.

        .EXAMPLE
            $snapshot = Get-DomainSnapshot -Server $pdc.Name -DistinguishedName $scopes

            Reads the domain for plan, with only the scopes its link orders name.

        .LINK
            docs/adr/0005-sysvol-write-model.md
    #>

    # No SupportsShouldProcess: reading changes nothing (ADR-0001 rule 8).
    [CmdletBinding(DefaultParameterSetName = 'Every')]
    [OutputType('GpoHammer.DomainSnapshot')]
    param (
        # The PDC emulator.
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Server,

        # The scopes to read.
        [Parameter(Mandatory, ParameterSetName = 'Named')]
        [AllowEmptyCollection()]
        [string[]]$DistinguishedName,

        # More SIDs to name.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$Sid = @(),

        # The scheduled task account names to resolve.
        [Parameter()]
        [AllowEmptyCollection()]
        [string[]]$AccountName = @(),

        # More OUs and sites to look up, as { Kind, Name }.
        [Parameter()]
        [AllowEmptyCollection()]
        [object[]]$TargetScope = @(),

        # Leave out each GPO the account cannot read, listing it in Unreadable.
        [Parameter()]
        [switch]$SkipUnreadable,

        # Keep each GPO's refusal in Refused and read the others.
        [Parameter()]
        [switch]$CollectRefusal
    )

    process {
        $domain = Get-ADDomain -Server $Server -ErrorAction Stop
        $forestRootSid = $domain.DomainSID.Value

        # Project decision 431: in a child domain, Enterprise Admins is the forest root's -519.
        if (-not [string]::Equals($domain.Forest, $domain.DNSRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            $forestRoot = Get-ADDomain -Identity $domain.Forest -Server $domain.Forest -ErrorAction Stop
            $forestRootSid = $forestRoot.DomainSID.Value
        }

        # PRD-0038: a GPO the account cannot read comes with -SkipUnreadable by its ID and DN alone.
        $every = @(Get-GroupPolicyContainer -Server $Server -SkipUnreadable:$SkipUnreadable.IsPresent)
        $containers = @($every | Where-Object -FilterScript { $null -ne $_.DisplayName })
        $unreadable = @($every | Where-Object -FilterScript { $null -eq $_.DisplayName } |
                ForEach-Object -Process {
                    [pscustomobject]@{ Id = $_.Id; DistinguishedName = $_.DistinguishedName }
                })
        $refusals = $null

        if ($CollectRefusal) {
            $refusals = [System.Collections.Generic.List[object]]::new()
            $templateArgs = @{
                Server    = $Server
                Domain    = $domain.DNSRoot
                Container = $containers
                Refusal   = $refusals
            }
            $templates = & $script:DomainSnapshotTemplateKept @templateArgs
        } else {
            $templates = @($containers | Get-GroupPolicyTemplate -Server $Server)
        }

        $filters = @(Get-WmiFilter -Server $Server)
        $policies = "CN=Policies,CN=System,$($domain.DistinguishedName)"
        $objectSkip = [string[]]@($unreadable | ForEach-Object -MemberName 'DistinguishedName')
        $policyObject = & $script:DomainSnapshotPolicyObject -Server $Server -Policies $policies -Skip $objectSkip
        $objectArgs = @{ Server = $Server; Policies = $policies; Item = $policyObject; Container = $containers }

        if ($CollectRefusal) {
            $policyRead = & $script:DomainSnapshotPolicyKept @objectArgs -Refusal $refusals
        } else {
            $policyRead = & $script:DomainSnapshotPolicy @objectArgs
        }

        $scopes = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)

        if ($PSCmdlet.ParameterSetName -eq 'Named') {
            if ($DistinguishedName.Count -gt 0) {
                $read = @(Get-Scope -Server $Server -DistinguishedName $DistinguishedName)

                for ($index = 0; $index -lt $DistinguishedName.Count; $index++) {
                    $scopes[$DistinguishedName[$index]] = $read[$index]
                }
            }
        } else {
            # The domain's scopes, then its forest's sites (project decision 303).
            foreach ($scope in @(Get-Scope -Server $Server) + @(Get-Scope -Server $Server -Site)) {
                $scopes[$scope.DistinguishedName] = $scope
            }
        }

        $storePath = '\\{0}\SYSVOL\{1}\Policies\PolicyDefinitions' -f $Server, $domain.DNSRoot
        $store = Get-CentralStore -Path $storePath

        $sids = [System.Collections.Generic.List[string]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $found = [System.Collections.Generic.List[string]]::new()
        $places = [System.Collections.Generic.List[object]]::new()

        for ($index = 0; $index -lt $containers.Count; $index++) {
            if (& $script:ImportContentRefused -Refusal $refusals -Id $containers[$index].Id) {
                continue
            }

            $namedArgs = @{
                Container = $containers[$index]
                Name      = $containers[$index].DisplayName
                Step      = $script:DomainSnapshotFound
                Argument  = @{
                    Container = $containers[$index]
                    Template  = $templates[$index]
                    DomainSid = $domain.DomainSID.Value
                    Found     = $found
                    Place     = $places
                }
            }
            $keptArgs = @{
                Refusal  = $refusals
                Id       = [guid]$containers[$index].Id
                Step     = $script:ImportContentNamed
                Argument = $namedArgs
            }
            & $script:ImportContentKept @keptArgs
        }

        $found.AddRange($Sid)

        foreach ($one in $found) {
            if ($seen.Add($one)) {
                $sids.Add($one)
            }
        }

        $names = @{}

        if ($sids.Count -gt 0) {
            foreach ($answer in @(Get-NtAccountName -Server $Server -Sid $sids.ToArray())) {
                $names[$answer.Sid] = $answer.Name
            }
        }

        $accounts = @{}

        if ($AccountName.Count -gt 0) {
            foreach ($answer in @(Get-NtAccountName -Server $Server -Name $AccountName)) {
                $accounts[$answer.Name] = $answer.Sid
            }
        }

        $places.AddRange($TargetScope)
        $comparer = [System.StringComparer]::OrdinalIgnoreCase
        $presence = @{}

        foreach ($kind in 'distinguishedName', 'site') {
            $presence[$kind] = [System.Collections.Generic.Dictionary[string, bool]]::new($comparer)
        }

        $ask = @{
            distinguishedName = [System.Collections.Generic.List[string]]::new()
            site              = [System.Collections.Generic.List[string]]::new()
        }

        foreach ($place in $places) {
            if (-not $presence[$place.Kind].ContainsKey($place.Name)) {
                $presence[$place.Kind][$place.Name] = $false
                $ask[$place.Kind].Add($place.Name)
            }
        }

        if ($ask['distinguishedName'].Count + $ask['site'].Count -gt 0) {
            $presenceArgs = @{
                Server            = $Server
                DistinguishedName = $ask['distinguishedName'].ToArray()
                SiteName          = $ask['site'].ToArray()
            }

            foreach ($answer in @(Test-Scope @presenceArgs)) {
                $presence[$answer.Kind][$answer.Name] = $answer.Present
            }
        }

        [pscustomobject]@{
            PSTypeName           = 'GpoHammer.DomainSnapshot'
            Server               = $Server
            Domain               = $domain.DNSRoot
            DomainSid            = $domain.DomainSID.Value
            ForestRootSid        = $forestRootSid
            GroupPolicyContainer = $containers
            GroupPolicyTemplate  = $templates
            WmiFilter            = $filters
            WiredPolicy          = $policyRead.Wired
            WirelessPolicy       = $policyRead.Wireless
            DeployedPrinter      = $policyRead.Printer
            Scope                = $scopes
            CentralStore         = $store
            NtAccountName        = $names
            NtAccountSid         = $accounts
            ScopePresence        = $presence
            Unreadable           = $unreadable
            Refused              = [object[]]@(if ($null -ne $refusals) { $refusals })
        }
    }
}
