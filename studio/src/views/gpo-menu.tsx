// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The tree's right-click menus, GPMC's where they fit the Studio. A GPO's (D43), with its link's
// Enforced, Link Enabled and Remove link on a link row (D44); Delete, Import Settings, Back Up, Restore
// and Save Report are left out. A scope's (D44): link a GPO here, Block Inheritance; what changes
// Active Directory itself (Group Policy Update, new OU, delete, rename) is left out. The folders', a
// blueprint's and a WMI filter's (decision 476); no Delete, as a deleted filter file leaves the filter.
import {
  ArrowClockwise16Regular,
  ArrowExportLtr16Regular,
  ArrowImport16Regular,
  Copy16Regular,
  Delete16Regular,
  DismissCircle16Regular,
  DocumentAdd16Regular,
  Link16Regular,
  DocumentCopy16Regular,
  Edit16Regular,
  Rename16Regular,
} from '@fluentui/react-icons'
import {
  ContextMenuCheckItem,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
} from '@/components/ui/context-menu'
import type { LinkFlag } from '@/policy/link-edit'
import { DEFAULT_GPO_REFUSAL, isDefaultGpo } from '@/policy/default-gpos'
import type { LoadedGpo } from '@/policy/load'
import { STATUSES, type GpoStatus } from '@/policy/status'

const copy = (text: string) => void navigator.clipboard?.writeText(text)

export function GpoMenuItems({
  g,
  status,
  canWrite,
  edit,
  setStatus,
  duplicate,
  rename,
  renameDefinition,
  retire,
  convert,
  refresh,
  link,
}: {
  g: LoadedGpo
  /** The status as the GPO's draft has it. */
  status: GpoStatus
  /** Whether the folder can be written: Duplicate writes a file at once. */
  canWrite: boolean
  edit: () => void
  setStatus: (status: GpoStatus) => void
  duplicate: () => void
  rename: () => void
  /** Writes at once, as Duplicate does. */
  renameDefinition: () => void
  /** Opens the Delete confirmation; it writes at once. */
  retire: () => void
  convert: () => void
  refresh: () => void
  /** The link the row is, under a scope: its flags, to set, and its removal. */
  link?: { enabled: boolean; noOverride: boolean; set: (flag: LinkFlag, value: boolean) => void; remove: () => void }
}) {
  return (
    <>
      <ContextMenuItem onSelect={edit}>
        <Edit16Regular /> Edit…
      </ContextMenuItem>
      {link && (
        <>
          <ContextMenuCheckItem checked={link.noOverride} onSelect={() => link.set('noOverride', !link.noOverride)}>
            Enforced
          </ContextMenuCheckItem>
          <ContextMenuCheckItem checked={link.enabled} onSelect={() => link.set('enabled', !link.enabled)}>
            Link Enabled
          </ContextMenuCheckItem>
        </>
      )}
      {!g.gpo.reference && (
        <ContextMenuSub>
          <ContextMenuSubTrigger>
            <span className="size-4" /> GPO Status
          </ContextMenuSubTrigger>
          <ContextMenuSubContent>
            {STATUSES.map((s) => (
              <ContextMenuCheckItem key={s.value} checked={s.value === status} onSelect={() => setStatus(s.value)}>
                {s.label}
              </ContextMenuCheckItem>
            ))}
          </ContextMenuSubContent>
        </ContextMenuSub>
      )}
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={duplicate} disabled={!canWrite}>
        <DocumentCopy16Regular /> Duplicate…
      </ContextMenuItem>
      <ContextMenuItem onSelect={rename}>
        <Rename16Regular /> Rename…
      </ContextMenuItem>
      <ContextMenuItem onSelect={renameDefinition} disabled={!canWrite}>
        <Rename16Regular /> Rename definition…
      </ContextMenuItem>
      <ContextMenuItem
        onSelect={retire}
        disabled={!canWrite || isDefaultGpo(g.guid)}
        title={isDefaultGpo(g.guid) ? DEFAULT_GPO_REFUSAL : undefined}
      >
        <Delete16Regular /> Delete…
      </ContextMenuItem>
      {!g.gpo.reference && (
        <ContextMenuItem onSelect={convert}>
          <ArrowExportLtr16Regular /> Convert to blueprint…
        </ContextMenuItem>
      )}
      {link && (
        <>
          <ContextMenuSeparator />
          <ContextMenuItem onSelect={link.remove}>
            <DismissCircle16Regular /> Remove link
          </ContextMenuItem>
        </>
      )}
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={() => copy(g.definition)}>
        <Copy16Regular /> Copy definition name
      </ContextMenuItem>
      {g.guid && (
        <ContextMenuItem onSelect={() => copy(g.guid!)}>
          <Copy16Regular /> Copy unique ID
        </ContextMenuItem>
      )}
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={refresh}>
        <ArrowClockwise16Regular /> Refresh
      </ContextMenuItem>
    </>
  )
}

export function ScopeMenuItems({
  dn,
  blockInheritance,
  canWrite,
  canLink,
  createAndLink,
  linkExisting,
  setBlockInheritance,
  refresh,
}: {
  dn: string
  /** The scope's Block Inheritance as its draft has it; undefined for a site, which has none. */
  blockInheritance?: boolean
  /** Whether the folder can be written: the new GPO is written at once. */
  canWrite: boolean
  /** Whether the scope has a link order file, or can be given one. */
  canLink: boolean
  createAndLink: () => void
  linkExisting: () => void
  setBlockInheritance: (value: boolean) => void
  refresh: () => void
}) {
  return (
    <>
      <ContextMenuItem onSelect={createAndLink} disabled={!canWrite || !canLink}>
        <DocumentAdd16Regular /> Create a GPO in this domain, and Link it here…
      </ContextMenuItem>
      <ContextMenuItem onSelect={linkExisting} disabled={!canLink}>
        <Link16Regular /> Link an Existing GPO…
      </ContextMenuItem>
      {blockInheritance !== undefined && (
        <ContextMenuCheckItem
          checked={blockInheritance}
          disabled={!canLink}
          onSelect={() => setBlockInheritance(!blockInheritance)}
        >
          Block Inheritance
        </ContextMenuCheckItem>
      )}
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={() => copy(dn)}>
        <Copy16Regular /> Copy distinguished name
      </ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={refresh}>
        <ArrowClockwise16Regular /> Refresh
      </ContextMenuItem>
    </>
  )
}

/** A folder's menu (decision 476): New… where the folder holds what the Studio can create, then Refresh. */
export function FolderMenuItems({
  create,
  refresh,
}: {
  create?: { label: string; run: () => void; disabled: boolean }
  refresh: () => void
}) {
  return (
    <>
      {create && (
        <>
          <ContextMenuItem onSelect={create.run} disabled={create.disabled}>
            <DocumentAdd16Regular /> {create.label}
          </ContextMenuItem>
          <ContextMenuSeparator />
        </>
      )}
      <ContextMenuItem onSelect={refresh}>
        <ArrowClockwise16Regular /> Refresh
      </ContextMenuItem>
    </>
  )
}

/** A blueprint's menu (decision 476): Import, its name, Refresh. */
export function BlueprintMenuItems({
  name,
  importIt,
  refresh,
}: {
  name: string
  importIt: () => void
  refresh: () => void
}) {
  return (
    <>
      <ContextMenuItem onSelect={importIt}>
        <ArrowImport16Regular /> Import…
      </ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={() => copy(name)}>
        <Copy16Regular /> Copy name
      </ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={refresh}>
        <ArrowClockwise16Regular /> Refresh
      </ContextMenuItem>
    </>
  )
}

/** A WMI filter's menu (decision 476): Edit and Copy, written at once, so only in a folder that can be written. */
export function WmiFilterMenuItems({
  definition,
  guid,
  canWrite,
  edit,
  copyIt,
  refresh,
}: {
  definition: string
  guid?: string
  canWrite: boolean
  edit: () => void
  copyIt: () => void
  refresh: () => void
}) {
  return (
    <>
      <ContextMenuItem onSelect={edit} disabled={!canWrite}>
        <Edit16Regular /> Edit…
      </ContextMenuItem>
      <ContextMenuItem onSelect={copyIt} disabled={!canWrite}>
        <DocumentCopy16Regular /> Copy…
      </ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={() => copy(definition)}>
        <Copy16Regular /> Copy definition name
      </ContextMenuItem>
      {guid && (
        <ContextMenuItem onSelect={() => copy(guid)}>
          <Copy16Regular /> Copy unique ID
        </ContextMenuItem>
      )}
      <ContextMenuSeparator />
      <ContextMenuItem onSelect={refresh}>
        <ArrowClockwise16Regular /> Refresh
      </ContextMenuItem>
    </>
  )
}
