// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The left tree, as GPMC lays it out (D23), drawn as Outlook's folder pane. shadcn/ui has no tree,
// so this is built from Collapsible. Which branches are open is kept here, for the whole tree, so a
// branch closed and opened again shows its children as they were. A GPO is a document; a link to
// one under a scope is the same document with a link mark, as GPMC draws a shortcut.
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import {
  BookTemplate20Regular,
  ChevronRight16Regular,
  Document20Regular,
  DocumentLink20Regular,
  DocumentLock20Regular,
  Edit16Regular,
  Filter20Regular,
  Folder20Regular,
  LockClosed12Filled,
  DataTrending20Regular,
  Pulse20Regular,
  BranchRequest20Regular,
  Warning20Regular,
} from '@fluentui/react-icons'
import { ScopeIcon } from './icons'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { ContextMenu, ContextMenuContent, ContextMenuTrigger } from '@/components/ui/context-menu'
import { cn } from '@/lib/utils'
import type { LoadedLinkOrder, Policy } from '@/policy/load'
import { foreignLinkLabel, linkKey } from '@/policy/link-edit'
import type { ScopeNode } from '@/policy/scopes'
import { owners, ownerOfScope } from '@/policy/teams'
import { OwnerLegend, OwnerTag } from './owner-tag'
import { sameSelection, type Selection } from './selection'

type Pick = { sel: Selection; setSel: (s: Selection) => void }

/**
 * The right-click menus the Studio makes: a GPO's (D43), with its link's items when the row is a
 * link under a scope (`at`, the scope's DN), and a scope's (D44); a folder's, a blueprint's and a WMI
 * filter's (decision 476).
 */
export type TreeMenus = {
  gpo: (definition: string, at?: string) => ReactNode
  scope: (dn: string) => ReactNode
  folder: (folder: TreeFolder) => ReactNode
  blueprint: (name: string) => ReactNode
  wmiFilter: (definition: string) => ReactNode
}
/** The tree's folders that have a menu. */
export type TreeFolder = 'sites' | 'gpos' | 'blueprints' | 'wmi'
const Menus = createContext<TreeMenus | undefined>(undefined)

/** A menu's items, made only when it opens. */
const Items = ({ make }: { make: () => ReactNode }) => make()

/** What has unsaved changes: GPOs by definition, scopes by DN in lower case (D49). */
export type Unsaved = { gpos: Set<string>; scopes: Set<string> }
const UnsavedIn = createContext<Unsaved>({ gpos: new Set(), scopes: new Set() })

/** The open branches, by id: a scope's DN, or the name of a folder. */
const Opened = createContext<{ isOpen: (id: string) => boolean; toggle: (id: string, open: boolean) => void }>({
  isOpen: () => false,
  toggle: () => {},
})

function Node({
  id,
  node,
  icon,
  label,
  title,
  depth,
  target,
  sel,
  setSel,
  aside,
  dim,
  edited,
  menu,
  children,
}: Pick & {
  id?: string
  /** The row's place in the tree, for a search to reveal it (`data-node`). */
  node?: string
  icon: ReactNode
  label: string
  title?: string
  depth: number
  target?: Selection
  aside?: ReactNode
  dim?: boolean
  /** Has unsaved changes: tinted as unsaved settings are, with a pencil. */
  edited?: boolean
  /** The items of the menu a right-click opens. */
  menu?: () => ReactNode
  children?: ReactNode
}) {
  const tree = useContext(Opened)
  const open = id ? tree.isOpen(id) : false
  const setOpen = (o: boolean) => id && tree.toggle(id, o)
  const active = target && sameSelection(sel, target)
  const row = (
    <div
      className={cn(
        'relative flex h-8 cursor-pointer items-center gap-1.5 rounded-md pr-2 text-sm transition-colors',
        active
          ? 'bg-brand-tint hover:bg-brand-tint-hover font-semibold'
          : edited
            ? 'bg-brand-tint hover:bg-brand-tint-hover'
            : 'hover:bg-subtle',
        dim && 'text-muted-foreground',
      )}
      style={{ paddingLeft: 4 + depth * 20 }}
      data-node={node ?? id}
      title={title}
      onClick={() => (target ? setSel(target) : setOpen(!open))}
    >
      {active && <span className="bg-brand absolute top-1.5 bottom-1.5 left-0 w-[3px] rounded-full" />}
      {children ? (
        <CollapsibleTrigger
          asChild
          onClick={(e) => e.stopPropagation()}
          className="hover:bg-accent flex size-5 shrink-0 items-center justify-center rounded"
        >
          <span>
            <ChevronRight16Regular className={cn('transition-transform', open && 'rotate-90')} />
          </span>
        </CollapsibleTrigger>
      ) : (
        <span className="w-5 shrink-0" />
      )}
      <span className={cn('flex shrink-0 [&_svg]:size-5', active ? 'text-brand-fg' : 'text-muted-foreground')}>
        {icon}
      </span>
      <span className="truncate">{label}</span>
      {(aside || edited) && (
        <span className="ml-auto flex items-center gap-1">
          {aside}
          {edited && (
            <span title="Unsaved changes" className="flex">
              <Edit16Regular aria-label="Unsaved changes" />
            </span>
          )}
        </span>
      )}
    </div>
  )
  const shown = menu ? (
    <ContextMenu>
      <ContextMenuTrigger asChild>{row}</ContextMenuTrigger>
      <ContextMenuContent>
        <Items make={menu} />
      </ContextMenuContent>
    </ContextMenu>
  ) : (
    row
  )
  if (!children) return shown
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      {shown}
      <CollapsibleContent>{children}</CollapsibleContent>
    </Collapsible>
  )
}

const Count = ({ n, bad }: { n: number; bad?: boolean }) => (
  <span
    className={cn(
      'min-w-5 rounded-full px-1.5 text-center text-xs font-semibold',
      bad ? 'bg-bad text-white' : 'text-muted-foreground',
    )}
  >
    {n}
  </span>
)

/** A scope: its links in order, then the OUs under it, as GPMC shows them. */
function ScopeBranch({
  node,
  depth,
  policy,
  ...p
}: Pick & { node: ScopeNode<LoadedLinkOrder>; depth: number; policy: Policy }) {
  const menus = useContext(Menus)
  const unsaved = useContext(UnsavedIn)
  const links = node.item?.order.links ?? []
  const names = new Map(policy.gpos.map((g) => [g.definition, g.gpo.name]))
  // A reference GPO's link shows the same lock as its row in Group Policy Objects (decision 577).
  const references = new Map(
    policy.gpos.flatMap((g) => (g.gpo.reference ? [[g.definition, g.gpo.reference.kind] as const] : [])),
  )
  return (
    <Node
      id={node.dn}
      menu={menus && (() => menus.scope(node.dn))}
      icon={<ScopeIcon node={node} />}
      label={node.name}
      title={node.dn}
      depth={depth}
      target={{ kind: 'scope', dn: node.dn }}
      edited={unsaved.scopes.has(node.dn.toLowerCase())}
      aside={<OwnerTag owner={ownerOfScope(policy.teams, node.dn)} />}
      {...p}
    >
      {links.map((l, i) => {
        // Another domain's GPO (GPOHammer decision 439) has no definition here: shown, not opened.
        const gpo = l.gpo
        const key = linkKey(l)
        const flags = `link ${i + 1}${l.enabled ? '' : ', disabled'}${l.noOverride ? ', enforced' : ''}`
        return (
          <Node
            key={`${key}-${i}`}
            node={`${node.dn}|${key}`}
            icon={gpo !== undefined && references.has(gpo) ? <DocumentLock20Regular /> : <DocumentLink20Regular />}
            label={gpo === undefined ? foreignLinkLabel(l) : (names.get(gpo) ?? gpo)}
            title={
              gpo === undefined
                ? `Another domain's GPO: ${flags}`
                : references.has(gpo)
                  ? `Reference GPO (${references.get(gpo)}), not managed; definition ${gpo}: ${flags}`
                  : `${gpo}: ${flags}`
            }
            depth={depth + 1}
            target={gpo === undefined ? undefined : { kind: 'gpo', definition: gpo }}
            menu={menus && gpo !== undefined && names.has(gpo) ? () => menus.gpo(gpo, node.dn) : undefined}
            dim={!l.enabled}
            edited={gpo !== undefined && unsaved.gpos.has(gpo)}
            aside={l.noOverride && <LockClosed12Filled className="text-brand-fg" />}
            {...p}
          />
        )
      })}
      {node.children.map((c) => (
        <ScopeBranch key={c.dn} node={c} depth={depth + 1} policy={policy} {...p} />
      ))}
    </Node>
  )
}

/** A row to show: the branches to open down to it, and the row (`data-node`). `n` changes on each pick. */
export type Reveal = { node: string; open: string[]; n: number }

export function PolicyTree({
  policy,
  reveal,
  menus,
  unsaved = { gpos: new Set(), scopes: new Set() },
  drift,
  modeling,
  changes,
  ...p
}: Pick & {
  policy: Policy
  reveal?: Reveal
  menus?: TreeMenus
  unsaved?: Unsaved
  /** The open plan's drift items (unbound GPOs apart), and whether it was refused; none when no plan is open. */
  drift?: { count: number; bad: boolean }
  /** The open modeling report's applied GPOs, and whether it was refused; none when no report is open. */
  modeling?: { count: number; bad: boolean }
  /** How many files differ from the clone's last commit; none when the folder is not a git clone (B9). */
  changes?: number
}) {
  // It opens on the domain's links and top-level OUs, as GPMC does; every other branch is closed.
  const [open, setOpen] = useState(() => new Set(policy.scopes.map((s) => s.dn)))
  // A pick from the search opens the branches down to its row, then scrolls the row into view.
  const [revealed, setRevealed] = useState(reveal?.n)
  if (reveal && reveal.n !== revealed) {
    setRevealed(reveal.n)
    setOpen((prev) => new Set([...prev, ...reveal.open]))
  }
  useEffect(() => {
    if (!reveal) return
    const id = requestAnimationFrame(() =>
      document
        .querySelector(`nav [data-node="${CSS.escape(reveal.node)}"]`)
        ?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }),
    )
    return () => cancelAnimationFrame(id)
  }, [reveal])
  const tree = {
    isOpen: (id: string) => open.has(id),
    toggle: (id: string, o: boolean) =>
      setOpen((prev) => {
        const next = new Set(prev)
        if (o) next.add(id)
        else next.delete(id)
        return next
      }),
  }
  return (
    <Opened value={tree}>
      <Menus value={menus}>
        <UnsavedIn value={unsaved}>
          <OwnerLegend owners={owners(policy.teams)} />
          <div className="space-y-px">
            {policy.scopes
              .filter((s) => !s.isSite)
              .map((s) => (
                <ScopeBranch key={s.dn} node={s} depth={0} policy={policy} {...p} />
              ))}
            {policy.scopes.some((s) => s.isSite) && (
              <Node
                id="sites"
                icon={<Folder20Regular />}
                label="Sites"
                depth={0}
                menu={menus && (() => menus.folder('sites'))}
                {...p}
              >
                {policy.scopes
                  .filter((s) => s.isSite)
                  .map((s) => (
                    <ScopeBranch key={s.dn} node={s} depth={1} policy={policy} {...p} />
                  ))}
              </Node>
            )}
            <Node
              id="gpos"
              icon={<Folder20Regular />}
              label="Group Policy Objects"
              depth={0}
              target={{ kind: 'gpos' }}
              aside={<Count n={policy.gpos.length} />}
              menu={menus && (() => menus.folder('gpos'))}
              {...p}
            >
              {policy.gpos.map((g) => (
                <Node
                  key={g.definition}
                  node={`gpo|${g.definition}`}
                  icon={g.gpo.reference ? <DocumentLock20Regular /> : <Document20Regular />}
                  label={g.gpo.name}
                  title={
                    g.gpo.reference
                      ? `Reference GPO (${g.gpo.reference.kind}); definition: ${g.definition}`
                      : `Definition: ${g.definition}`
                  }
                  depth={1}
                  target={{ kind: 'gpo', definition: g.definition }}
                  menu={menus && (() => menus.gpo(g.definition))}
                  edited={unsaved.gpos.has(g.definition)}
                  {...p}
                />
              ))}
            </Node>
            <Node
              id="blueprints"
              icon={<Folder20Regular />}
              label="GPO Blueprints"
              depth={0}
              target={{ kind: 'blueprints' }}
              aside={<Count n={policy.blueprints.length} />}
              menu={menus && (() => menus.folder('blueprints'))}
              {...p}
            >
              {policy.blueprints.length > 0 &&
                policy.blueprints.map((b) => (
                  <Node
                    key={b.name}
                    node={`blueprint|${b.name}`}
                    icon={<BookTemplate20Regular />}
                    label={b.name}
                    title={b.path}
                    depth={1}
                    target={{ kind: 'blueprint', name: b.name }}
                    menu={menus && (() => menus.blueprint(b.name))}
                    {...p}
                  />
                ))}
            </Node>
            <Node
              id="wmi"
              icon={<Filter20Regular />}
              label="WMI Filters"
              depth={0}
              target={{ kind: 'wmi' }}
              aside={<Count n={policy.wmiFilters.length} />}
              menu={menus && (() => menus.folder('wmi'))}
              {...p}
            >
              {policy.wmiFilters.length > 0 &&
                policy.wmiFilters.map((w) => (
                  <Node
                    key={w.definition}
                    node={`wmi|${w.definition}`}
                    icon={<Filter20Regular />}
                    label={w.filter.name}
                    title={`Definition: ${w.definition}`}
                    depth={1}
                    target={{ kind: 'wmi', definition: w.definition }}
                    menu={menus && (() => menus.wmiFilter(w.definition))}
                    {...p}
                  />
                ))}
            </Node>
            <Node
              node="drift"
              icon={<Pulse20Regular />}
              label="Drift"
              title="What a plan found between the declarations and the domain"
              depth={0}
              target={{ kind: 'drift' }}
              aside={drift && <Count n={drift.count} bad={drift.bad} />}
              {...p}
            />
            <Node
              node="modeling"
              icon={<DataTrending20Regular />}
              label="Modeling"
              title="What applies to a computer and a user, and from which GPO"
              depth={0}
              target={{ kind: 'modeling' }}
              aside={modeling && <Count n={modeling.count} bad={modeling.bad} />}
              {...p}
            />
            {changes !== undefined && (
              <Node
                node="propose"
                icon={<BranchRequest20Regular />}
                label="Propose"
                title="What changed in the clone since its last commit, to propose as a pull request"
                depth={0}
                target={{ kind: 'propose' }}
                aside={<Count n={changes} />}
                {...p}
              />
            )}
            {policy.problems.length > 0 && (
              <div className="mt-3 border-t pt-3">
                <Node
                  icon={<Warning20Regular className="text-bad" />}
                  label="Problems"
                  depth={0}
                  target={{ kind: 'problems' }}
                  aside={<Count n={policy.problems.length} bad />}
                  {...p}
                />
              </div>
            )}
          </div>
        </UnsavedIn>
      </Menus>
    </Opened>
  )
}
