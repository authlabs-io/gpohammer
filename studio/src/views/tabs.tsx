// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import type { ReactNode } from 'react'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'

/** Fluent's tab list: plain words, the chosen one bold over a rounded brand bar. */
export function FluentTabs({
  tabs,
  initial,
  value,
  onValueChange,
}: {
  tabs: { value: string; label: string; body: ReactNode }[]
  initial: string
  /** Set with onValueChange when the page chooses the tab itself. */
  value?: string
  onValueChange?: (value: string) => void
}) {
  return (
    <Tabs defaultValue={initial} value={value} onValueChange={onValueChange} className="gap-0">
      <TabsList variant="line" className="h-11! gap-0 px-4 pt-1">
        {tabs.map((t) => (
          <TabsTrigger
            key={t.value}
            value={t.value}
            className="after:bg-brand hover:after:bg-input data-active:after:bg-brand h-full! rounded-md px-3 text-sm font-normal after:inset-x-3! after:bottom-0! after:h-[3px]! after:rounded-full hover:after:opacity-100 data-active:font-semibold"
          >
            {t.label}
          </TabsTrigger>
        ))}
      </TabsList>
      {tabs.map((t) => (
        <TabsContent key={t.value} value={t.value} className="enter px-6 pt-3 pb-8">
          {t.body}
        </TabsContent>
      ))}
    </Tabs>
  )
}
