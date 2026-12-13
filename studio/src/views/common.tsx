// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import type { ReactNode } from 'react'
import {
  CheckmarkCircle20Filled,
  ChevronRight12Regular,
  Copy20Regular,
  ErrorCircle20Filled,
  Info20Filled,
  Warning20Filled,
} from '@fluentui/react-icons'
import type { Freshness } from '@/policy/report'
import { cn } from '@/lib/utils'
import logo from '@/assets/logo.png'
import { fromFolder } from '@/policy/working-mode'
import { useFolderPath } from '@/views/working-mode-context'

export const Muted = ({ children, className, title }: { children: ReactNode; className?: string; title?: string }) => (
  <p className={cn('text-muted-foreground text-xs', className)} title={title}>
    {children}
  </p>
)

export type Crumb = { label: string; go?: () => void }

/**
 * A page, as an Azure portal blade: the head (breadcrumb, icon tile, title, kind, commands) sits on
 * the folder pane's grey, and the content in a rounded white box that scrolls.
 */
export function Blade({
  crumbs,
  icon,
  title,
  kind,
  commands,
  children,
}: {
  crumbs: Crumb[]
  icon: ReactNode
  title: ReactNode
  kind: string
  commands?: ReactNode
  children: ReactNode
}) {
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="shrink-0 pb-3">
        <nav className="flex flex-wrap items-center gap-1 px-4 pt-3 text-xs">
          {crumbs.map((c, i) => (
            <span key={i} className="flex items-center gap-1">
              {c.go ? (
                <button className="text-brand-fg hover:underline" onClick={c.go}>
                  {c.label}
                </button>
              ) : (
                <span className="text-muted-foreground">{c.label}</span>
              )}
              <ChevronRight12Regular className="text-muted-foreground" />
            </span>
          ))}
        </nav>
        <div className="flex items-center gap-3 px-4 pt-2">
          <div className="bg-brand-tint text-brand-fg flex size-10 shrink-0 items-center justify-center rounded-lg [&_svg]:size-6">
            {icon}
          </div>
          <div className="min-w-0">
            <h1 className="truncate text-xl leading-7 font-semibold">{title}</h1>
            <div className="text-muted-foreground text-xs">{kind}</div>
          </div>
          {commands && <div className="ml-auto flex shrink-0 items-center gap-1">{commands}</div>}
        </div>
      </div>
      <div className="bg-background mr-2 mb-2 min-h-0 flex-1 overflow-y-auto rounded-xl">
        {/* A column at least as tall as the box, so a page's DraftFooter sits at its foot. */}
        <div className="flex min-h-full flex-col">{children}</div>
      </div>
    </div>
  )
}

/** A command bar button: icon in brand, label in the text colour. */
export function Command({
  icon,
  children,
  onClick,
  disabled,
}: {
  icon: ReactNode
  children: ReactNode
  onClick: () => void
  disabled?: boolean
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      className="[&_svg]:text-brand-fg disabled:text-muted-foreground disabled:[&_svg]:text-muted-foreground flex h-8 items-center gap-1.5 rounded-md px-2 text-sm transition-colors hover:bg-black/5 active:bg-black/10 disabled:pointer-events-none dark:hover:bg-white/10 dark:active:bg-white/15 [&_svg]:size-5"
    >
      {icon}
      {children}
    </button>
  )
}

/** A labelled list, labels bold and coloured apart from the values (D24), a hard line between rows. */
export function Fields({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="divide-divider divide-y text-sm">
      {items.map(([label, value]) => (
        <div key={label} className="grid grid-cols-[220px_1fr] items-baseline gap-2 px-4 py-2.5">
          <dt className="text-label font-semibold">{label}</dt>
          <dd className="font-mono text-[13px] break-all">{value}</dd>
        </div>
      ))}
    </dl>
  )
}

/**
 * A flat box with the hard line, as the Settings tab draws its areas: no shadow. Tables inside get
 * the same hard line between rows and room at the edges.
 */
export const Box = ({ children, className }: { children: ReactNode; className?: string }) => (
  <div
    className={cn(
      'border-divider bg-card overflow-hidden rounded-xl border',
      '[&_tr]:border-divider [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4',
      className,
    )}
  >
    {children}
  </div>
)

/** A heading above a box, as the Settings tab's Computer Configuration and User Configuration. */
export function Section({
  title,
  count,
  flag,
  children,
}: {
  title: ReactNode
  count?: number
  flag?: ReactNode
  children: ReactNode
}) {
  return (
    <section>
      <h2 className="mb-2 flex items-center gap-2 text-base font-semibold">
        {title}
        {count !== undefined && (
          <span className="bg-muted text-muted-foreground rounded-full px-2 text-xs font-semibold">{count}</span>
        )}
        {flag}
      </h2>
      {children}
    </section>
  )
}

/** GPOHammer's advice beside a value: yellow text by the GPOHammer mark, for every tip alike. */
export function Tip({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span className={cn('text-tip flex items-center gap-1.5 text-[13px] font-semibold', className)}>
      <img src={logo} alt="Tip" className="size-4 shrink-0" />
      {children}
    </span>
  )
}

const BAR = {
  info: { box: 'bg-muted border-border', ink: 'text-muted-foreground', icon: <Info20Filled /> },
  warn: { box: 'bg-warn-tint border-warn-line', ink: 'text-warn', icon: <Warning20Filled /> },
  bad: { box: 'bg-bad-tint border-bad-line', ink: 'text-bad', icon: <ErrorCircle20Filled /> },
  good: { box: 'bg-ok-tint border-ok-line', ink: 'text-ok', icon: <CheckmarkCircle20Filled /> },
  // Unsaved changes: the suite bar's amber, the one note that asks the admin to act (D48).
  draft: {
    box: 'draft-bar border-transparent text-white [&_button]:text-white [&_button_svg]:text-white [&_button:hover]:bg-white/15 [&_button:active]:bg-white/25',
    ink: 'text-white',
    icon: <Warning20Filled />,
  },
}

/** Fluent's message bar: tinted, an intent icon, an optional bold title, then the words. */
export function Note({ tone, title, children }: { tone: keyof typeof BAR; title?: string; children: ReactNode }) {
  const { box, ink, icon } = BAR[tone]
  return (
    <div className={cn('flex items-start gap-2 rounded-md border px-3 py-2 text-sm', box)}>
      <span className={cn('mt-px shrink-0 [&_svg]:size-5', ink)}>{icon}</span>
      <div className="leading-5">
        {title && <span className="mr-1.5 font-semibold">{title}</span>}
        {title && ' '}
        {children}
      </div>
    </div>
  )
}

/** How far a saved report can be trusted (D21). */
export function FreshnessNote({ freshness, what = 'definition' }: { freshness: Freshness; what?: string }) {
  if (freshness.state === 'current')
    return (
      <Note tone="good" title="Current">
        This report matches the {what} and the catalog.
      </Note>
    )
  if (freshness.state === 'unverified')
    return (
      <Note tone="info" title="Unverified">
        {freshness.why} Saving the report again with GPOHammer v0.1.0 or later names it.
      </Note>
    )
  return (
    <Note tone="bad" title="Stale">
      {freshness.why}
    </Note>
  )
}

const copy = (text: string) => void navigator.clipboard?.writeText(text)

const FROM_ROOT = ', from the root of your clone'

/**
 * A command to run, with a Copy button. One run from the root of the folder starts with Set-Location to
 * the folder's full path, when it is known, so it pastes into any window (GPOHammer decision 576); the
 * box above it takes the path where the Studio does not know it.
 */
export function Script({ text, label = `PowerShell${FROM_ROOT}` }: { text: string; label?: string }) {
  const folder = useFolderPath()
  const fromRoot = label.endsWith(FROM_ROOT)
  const shown = fromRoot ? fromFolder(text, folder.path) : text
  return (
    <div className="border-divider overflow-hidden rounded-lg border">
      <div className="border-divider bg-muted/40 flex items-center border-b py-0.5 pr-1 pl-3">
        <span className="text-label text-xs font-semibold">
          {fromRoot && folder.path.trim() ? label.slice(0, -FROM_ROOT.length) : label}
        </span>
        <span className="ml-auto">
          <Command icon={<Copy20Regular />} onClick={() => copy(shown)}>
            Copy
          </Command>
        </span>
      </div>
      {fromRoot && (
        <label className="border-divider flex items-center gap-2 border-b px-3 py-1 text-xs">
          <span className="text-muted-foreground shrink-0">This folder’s full path</span>
          <input
            className="min-w-0 flex-1 bg-transparent font-mono outline-none"
            placeholder="such as C:\GPOHammer\corp.example: the folder that holds policy"
            value={folder.path}
            onChange={(e) => folder.setPath(e.target.value)}
          />
        </label>
      )}
      <pre className="max-h-72 overflow-auto px-3 py-2.5 font-mono text-[12.5px] leading-relaxed wrap-break-word whitespace-pre-wrap">
        {shown}
      </pre>
    </div>
  )
}
