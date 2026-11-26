// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// Fluent's toggle switch. A value is shown read only until the Studio can propose changes (Phase 2),
// in its full colour so it reads as the value, not as a greyed-out control; an option of the page
// itself (onChange given) can be switched.
import { Switch as SwitchPrimitive } from 'radix-ui'
import { cn } from '@/lib/utils'

const READ_ONLY = 'Read only for now: changing this comes with editing.'

export function Toggle({
  checked,
  label,
  on = 'On',
  off = 'Off',
  className,
  onChange,
}: {
  checked: boolean
  label?: string
  on?: string
  off?: string
  className?: string
  onChange?: (checked: boolean) => void
}) {
  return (
    <span
      className={cn('inline-flex items-center gap-2 font-sans text-sm', className)}
      title={onChange ? undefined : READ_ONLY}
    >
      <SwitchPrimitive.Root
        checked={checked}
        disabled={!onChange}
        onCheckedChange={onChange}
        aria-label={label}
        className={cn(
          'inline-flex h-5 w-10 shrink-0 items-center rounded-full border px-[3px] transition-colors',
          checked ? 'bg-brand border-brand' : 'bg-background border-muted-foreground',
          onChange ? 'focus-visible:ring-ring/50 cursor-pointer outline-none focus-visible:ring-3' : 'cursor-default',
        )}
      >
        <SwitchPrimitive.Thumb
          className={cn(
            'block size-3.5 rounded-full transition-transform',
            checked ? 'translate-x-5 bg-white' : 'bg-muted-foreground translate-x-0',
          )}
        />
      </SwitchPrimitive.Root>
      {label && <span>{label}</span>}
      <span className={checked ? 'text-foreground' : 'text-muted-foreground'}>{checked ? on : off}</span>
    </span>
  )
}
