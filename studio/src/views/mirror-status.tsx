// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// A mirror folder's banner and the last mirror run (PRD-0038, decision 505 item 8). It replaces the
// watcher's chip: a mirror never applies, so there is no apply to show.
import { cn } from '@/lib/utils'
import { MIRROR_BANNER, mirrorStatus } from '@/policy/mirror'
import { whenWords, type Read } from '@/policy/working-mode'
import type { LastMirror } from '@/generated/last-mirror'

const INK = { ok: 'text-ok', warn: 'text-warn', bad: 'text-bad' } as const

export function MirrorPanel({ last }: { last: Read<LastMirror> }) {
  const status = mirrorStatus(last)
  return (
    <div data-testid="mirror-panel">
      <div role="note" className="bg-warn-tint text-warn px-4 py-2 text-sm font-medium">
        {MIRROR_BANNER}
      </div>
      <div className="bg-card border-divider border-b px-4 py-2 text-sm">
        {status.state === 'none' && <span className="text-muted-foreground">{status.headline}</span>}
        {status.state === 'unreadable' && (
          <span className="text-bad">
            <span className="font-semibold">{status.headline}.</span> {status.message}
          </span>
        )}
        {status.state === 'ok' && (
          <>
            <p>
              <span className={cn('font-semibold', INK[status.tone])}>{status.headline}</span>{' '}
              <span className="text-muted-foreground">at {whenWords(status.at)}</span> {status.detail}
            </p>
            {status.notes.map((n) => (
              <p key={n} className="text-muted-foreground text-xs">
                {n}
              </p>
            ))}
            {status.unreadable.length > 0 && (
              <details className="mt-1">
                <summary className="cursor-pointer">GPOs the run could not read</summary>
                <ul className="mt-1 font-mono text-[13px]">
                  {status.unreadable.map((u) => (
                    <li key={u.id}>
                      {u.id} <span className="text-muted-foreground">({u.kept})</span>
                    </li>
                  ))}
                </ul>
                <p className="mt-1">{status.fix}</p>
              </details>
            )}
          </>
        )}
      </div>
    </div>
  )
}
