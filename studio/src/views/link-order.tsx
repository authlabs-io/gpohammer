// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A scope's links in precedence order, reordered by drag and drop (or the keyboard: focus a handle,
// Space to lift, arrows to move, Space to drop), each link's Enforced and Link Enabled switched in
// place. Every change goes into the scope's link order draft (D27, D44); the page saves it.
import type { CSSProperties } from 'react'
import {
  closestCenter,
  DndContext,
  KeyboardSensor,
  PointerSensor,
  useSensor,
  useSensors,
  type DragEndEvent,
} from '@dnd-kit/core'
import { restrictToParentElement, restrictToVerticalAxis } from '@dnd-kit/modifiers'
import {
  arrayMove,
  SortableContext,
  sortableKeyboardCoordinates,
  useSortable,
  verticalListSortingStrategy,
} from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import { DocumentLock16Regular, ReOrderDotsVertical20Regular } from '@fluentui/react-icons'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { LinkOrder } from '@/generated/declaration'
import { foreignLinkLabel, linkKey, type LinkFlag } from '@/policy/link-edit'
import type { LoadedGpo } from '@/policy/load'
import { cn } from '@/lib/utils'
import { Box } from './common'
import { Toggle } from './toggle'

type Link = LinkOrder['links'][number]
/** A link, by its key (linkKey), and its place in the file as read (undefined when the draft adds it). */
type Item = { id: string; was?: number; link: Link; before?: Link }

export function LinkOrderTable({
  order,
  was,
  gpos,
  open,
  reorder,
  setFlag,
}: {
  /** The order as its draft has it. */
  order: LinkOrder
  /** Each linked GPO's place in the file as read. */
  was: Map<string, { at: number; link: Link }>
  gpos: Map<string, LoadedGpo>
  open: (definition: string) => void
  reorder: (gpos: string[]) => void
  setFlag: (gpo: string, flag: LinkFlag, value: boolean) => void
}) {
  const items: Item[] = order.links.map((link) => ({
    id: linkKey(link),
    was: was.get(linkKey(link))?.at,
    before: was.get(linkKey(link))?.link,
    link,
  }))
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  )

  function onDragEnd({ active, over }: DragEndEvent) {
    if (!over || active.id === over.id) return
    const ids = items.map((x) => x.id)
    reorder(arrayMove(ids, ids.indexOf(String(active.id)), ids.indexOf(String(over.id))))
  }

  return (
    <div className="space-y-3">
      {order.links.length === 0 && (
        <p className="text-muted-foreground text-sm">
          No GPO is linked here. Right-click the scope in the tree to link one.
        </p>
      )}
      <Box>
        <DndContext
          sensors={sensors}
          collisionDetection={closestCenter}
          modifiers={[restrictToVerticalAxis, restrictToParentElement]}
          onDragEnd={onDragEnd}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10" />
                <TableHead className="w-24">Link Order</TableHead>
                <TableHead>GPO</TableHead>
                <TableHead>Enforced</TableHead>
                <TableHead>Link Enabled</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              <SortableContext items={items} strategy={verticalListSortingStrategy}>
                {items.map((item, i) => (
                  <Row
                    key={item.id}
                    item={item}
                    position={i + 1}
                    g={item.link.gpo === undefined ? undefined : gpos.get(item.link.gpo)}
                    open={open}
                    setFlag={setFlag}
                  />
                ))}
              </SortableContext>
            </TableBody>
          </Table>
        </DndContext>
      </Box>
    </div>
  )
}

function Row({
  item,
  position,
  g,
  open,
  setFlag,
}: {
  item: Item
  position: number
  g?: LoadedGpo
  open: (definition: string) => void
  setFlag: (gpo: string, flag: LinkFlag, value: boolean) => void
}) {
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({
    id: item.id,
  })
  const style: CSSProperties = { transform: CSS.Translate.toString(transform), transition }
  const moved = item.was !== position
  // A link the draft changed in place: switched on or off, or enforced.
  const changed =
    !!item.before && (item.before.enabled !== item.link.enabled || item.before.noOverride !== item.link.noOverride)
  return (
    <TableRow
      ref={setNodeRef}
      style={style}
      className={cn(
        'bg-card relative',
        (moved || changed) && 'bg-brand-tint hover:bg-brand-tint-hover',
        isDragging && 'shadow-fluent-16 z-10 opacity-95',
      )}
    >
      <TableCell className="w-10">
        <button
          ref={setActivatorNodeRef}
          {...attributes}
          {...listeners}
          aria-label={`Move ${g?.gpo.name ?? item.link.gpo ?? foreignLinkLabel(item.link)}`}
          title="Drag to change the link order"
          className="text-muted-foreground hover:text-foreground hover:bg-accent flex cursor-grab touch-none items-center rounded-md p-0.5 active:cursor-grabbing"
        >
          <ReOrderDotsVertical20Regular />
        </button>
      </TableCell>
      <TableCell>
        <span className={cn(moved && 'font-semibold')}>{position}</span>
        {moved && <span className="text-muted-foreground ml-2 text-xs">{item.was ? `was ${item.was}` : 'new'}</span>}
      </TableCell>
      <TableCell>
        {g ? (
          <>
            <button className="text-brand-fg text-left hover:underline" onClick={() => open(item.id)}>
              {g.gpo.name}
            </button>
            {g.gpo.reference && (
              // Not managed (decision 572), shown as in the tree (decision 577).
              <span
                className="text-muted-foreground ml-2 inline-flex items-center gap-1 text-xs"
                title={`A reference GPO (${g.gpo.reference.kind}): GPOHammer links it but never writes it`}
              >
                <DocumentLock16Regular className="size-3.5" />
                Reference
              </span>
            )}
          </>
        ) : item.link.gpo === undefined ? (
          <span title="A GPO of another domain, named by its GUID; GPOHammer links it but does not read it">
            {foreignLinkLabel(item.link)}
          </span>
        ) : (
          <span className="text-bad" title="No definition in policy/gpos">
            {item.link.gpo}
          </span>
        )}
      </TableCell>
      <TableCell>
        <Toggle
          checked={!!item.link.noOverride}
          on="Yes"
          off="No"
          onChange={(v) => setFlag(item.id, 'noOverride', v)}
        />
      </TableCell>
      <TableCell>
        <Toggle checked={!!item.link.enabled} on="Yes" off="No" onChange={(v) => setFlag(item.id, 'enabled', v)} />
      </TableCell>
    </TableRow>
  )
}
