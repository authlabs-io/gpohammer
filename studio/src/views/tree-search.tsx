// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The suite bar's search: finds a domain, OU, GPO or blueprint in the left tree by name and goes to
// it there. A linked GPO is shown at its first link in the domain; one linked nowhere, under Group
// Policy Objects.
import { useMemo, useState, type ReactNode } from 'react'
import {
  BookTemplate20Regular,
  Document20Regular,
  DocumentLink20Regular,
  DocumentLock20Regular,
  Search20Regular,
} from '@fluentui/react-icons'
import { cn } from '@/lib/utils'
import { linksOf, type LoadedLinkOrder, type Policy } from '@/policy/load'
import type { ScopeNode } from '@/policy/scopes'
import { ScopeIcon } from './icons'
import type { Selection } from './selection'
import type { Reveal } from './tree'

type Hit = {
  icon: ReactNode
  label: string
  /** Where it is, as the tree shows it. */
  where: string
  /** Text matched besides the label: a DN, a definition name. */
  also: string
  sel: Selection
  reveal: Omit<Reveal, 'n'>
}

function hitsOf(policy: Policy): Hit[] {
  const hits: Hit[] = []
  // Each scope's branches from the top, to open down to it.
  const path = new Map<string, { names: string[]; open: string[] }>()
  const walk = (n: ScopeNode<LoadedLinkOrder>, names: string[], open: string[]) => {
    if (n.isSite && open.length === 0) open = ['sites'] // a site sits in the tree's Sites folder
    path.set(n.dn, { names: [...names, n.name], open: [...open, n.dn] })
    hits.push({
      icon: <ScopeIcon node={n} />,
      label: n.name,
      where: n.isDomain ? 'Domain' : n.isSite ? 'Sites' : names.join(' > '),
      also: n.dn,
      sel: { kind: 'scope', dn: n.dn },
      reveal: { node: n.dn, open },
    })
    for (const c of n.children) walk(c, [...names, n.name], [...open, n.dn])
  }
  for (const s of policy.scopes) walk(s, [], [])
  for (const g of policy.gpos) {
    const links = linksOf(policy, g.definition).filter((l) => path.has(l.scope))
    const at = links[0] && path.get(links[0].scope)!
    hits.push({
      icon: g.gpo.reference ? <DocumentLock20Regular /> : at ? <DocumentLink20Regular /> : <Document20Regular />,
      label: g.gpo.name,
      where: at
        ? `Linked at ${at.names.join(' > ')}${links.length > 1 ? ` and ${links.length - 1} more` : ''}`
        : 'Group Policy Objects, not linked',
      also: g.definition,
      sel: { kind: 'gpo', definition: g.definition },
      reveal: at
        ? { node: `${links[0].scope}|${g.definition}`, open: at.open }
        : { node: `gpo|${g.definition}`, open: ['gpos'] },
    })
  }
  for (const b of policy.blueprints)
    hits.push({
      icon: <BookTemplate20Regular />,
      label: b.name,
      where: 'GPO Blueprints',
      also: b.path,
      sel: { kind: 'blueprint', name: b.name },
      reveal: { node: `blueprint|${b.name}`, open: ['blueprints'] },
    })
  return hits
}

export function TreeSearch({
  policy,
  pick,
}: {
  policy: Policy
  pick: (sel: Selection, reveal: Omit<Reveal, 'n'>) => void
}) {
  const all = useMemo(() => hitsOf(policy), [policy])
  const [text, setText] = useState('')
  const [open, setOpen] = useState(false)
  const [at, setAt] = useState(0)
  const q = text.trim().toLowerCase()
  // Names that start with the text first, then names and DNs that hold it.
  const hits = q
    ? [
        ...all.filter((h) => h.label.toLowerCase().startsWith(q)),
        ...all.filter((h) => !h.label.toLowerCase().startsWith(q) && `${h.label} ${h.also}`.toLowerCase().includes(q)),
      ].slice(0, 12)
    : []
  const choose = (h: Hit) => {
    pick(h.sel, h.reveal)
    setText('')
    setOpen(false)
  }
  return (
    <div className="relative w-full max-w-[440px]">
      <div className="flex h-8 items-center gap-2 rounded-md bg-white/20 px-2.5 transition-colors focus-within:bg-white focus-within:text-black hover:bg-white/25 focus-within:hover:bg-white">
        <Search20Regular className="size-4 shrink-0 opacity-80" />
        <input
          aria-label="Search the tree"
          className="min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-current placeholder:opacity-80"
          placeholder="Search domains, OUs and GPOs"
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            setAt(0)
            setOpen(true)
          }}
          onFocus={() => setOpen(true)}
          onBlur={() => setOpen(false)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown') setAt((a) => Math.min(a + 1, hits.length - 1))
            else if (e.key === 'ArrowUp') setAt((a) => Math.max(a - 1, 0))
            else if (e.key === 'Enter' && hits[at]) choose(hits[at])
            else if (e.key === 'Escape') {
              setText('')
              e.currentTarget.blur()
            } else return
            e.preventDefault()
          }}
        />
      </div>
      {open && q && (
        <ul
          role="listbox"
          // Wider than the box, so a long GPO name fits; centred under it.
          className="bg-popover text-popover-foreground absolute top-full left-1/2 z-50 mt-1 max-h-[70vh] w-[min(600px,calc(100vw-2rem))] -translate-x-1/2 overflow-y-auto rounded-lg border p-1 shadow-lg"
        >
          {hits.length === 0 && (
            <li className="text-muted-foreground px-3 py-2 text-sm">Nothing in the tree matches.</li>
          )}
          {hits.map((h, i) => (
            <li
              key={`${h.reveal.node}`}
              role="option"
              aria-selected={i === at}
              className={cn(
                'flex cursor-pointer items-center gap-2.5 rounded-md px-2 py-1.5 text-sm',
                i === at && 'bg-brand-tint',
              )}
              title={`${h.label}\n${h.where}`}
              // Keeps the box focused, so the pick lands before the list closes.
              onMouseDown={(e) => e.preventDefault()}
              onMouseEnter={() => setAt(i)}
              onClick={() => choose(h)}
            >
              <span className="text-muted-foreground flex shrink-0 [&_svg]:size-5">{h.icon}</span>
              {/* The name on its own line, where it is below it: the name is what is being looked for. */}
              <span className="flex min-w-0 flex-col">
                <span className="truncate font-semibold">{h.label}</span>
                <span className="text-muted-foreground truncate text-xs">{h.where}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
