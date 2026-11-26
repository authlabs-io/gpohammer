// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A right-click menu in the style of the Studio's other popups (shadcn/ui's context menu, trimmed to
// what the Studio uses), on Radix's ContextMenu.
import * as React from 'react'
import { ContextMenu as Menu } from 'radix-ui'
import { Checkmark16Regular, ChevronRight16Regular } from '@fluentui/react-icons'
import { cn } from '@/lib/utils'

const PANEL =
  'bg-popover text-popover-foreground z-50 min-w-48 overflow-hidden rounded-lg border p-1 shadow-lg data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95'
const ITEM =
  'relative flex cursor-default items-center gap-2 rounded-md px-2 py-1.5 text-sm outline-none select-none focus:bg-subtle data-[disabled]:pointer-events-none data-[disabled]:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0'

export const ContextMenu = Menu.Root
export const ContextMenuTrigger = Menu.Trigger
export const ContextMenuSub = Menu.Sub

export function ContextMenuContent({ className, ...props }: React.ComponentProps<typeof Menu.Content>) {
  return (
    <Menu.Portal>
      <Menu.Content className={cn(PANEL, className)} {...props} />
    </Menu.Portal>
  )
}

export function ContextMenuItem({ className, ...props }: React.ComponentProps<typeof Menu.Item>) {
  return <Menu.Item className={cn(ITEM, className)} {...props} />
}

/** An item with a tick when it is the current choice, as GPMC ticks a GPO's status. */
export function ContextMenuCheckItem({
  checked,
  children,
  className,
  ...props
}: React.ComponentProps<typeof Menu.Item> & { checked: boolean }) {
  return (
    <Menu.Item className={cn(ITEM, 'pl-7', className)} {...props}>
      {checked && (
        <span className="absolute left-2 flex">
          <Checkmark16Regular />
        </span>
      )}
      {children}
    </Menu.Item>
  )
}

export function ContextMenuSubTrigger({ className, children, ...props }: React.ComponentProps<typeof Menu.SubTrigger>) {
  return (
    <Menu.SubTrigger className={cn(ITEM, 'data-[state=open]:bg-subtle', className)} {...props}>
      {children}
      <ChevronRight16Regular className="ml-auto" />
    </Menu.SubTrigger>
  )
}

export function ContextMenuSubContent({ className, ...props }: React.ComponentProps<typeof Menu.SubContent>) {
  return (
    <Menu.Portal>
      <Menu.SubContent className={cn(PANEL, className)} {...props} />
    </Menu.Portal>
  )
}

export function ContextMenuSeparator({ className, ...props }: React.ComponentProps<typeof Menu.Separator>) {
  return <Menu.Separator className={cn('bg-border -mx-1 my-1 h-px', className)} {...props} />
}
