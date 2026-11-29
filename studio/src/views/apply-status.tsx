// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

// The working mode and, in folder mode, the watcher's last apply (R15, D55): a chip in the suite
// bar, kept current by reading policy/last-apply.json again every half minute, and a section on the
// domain's Details tab. A refusal is shown with its category and design record (D12).
//
// When the watcher looks missing or stopped, the chip warns and a note says so; either opens the
// setup, which hands a server admin GPOHammer's own registration commands to copy (D56).
import { useState, type ReactNode } from 'react'
import {
  CheckmarkCircle16Filled,
  Clock16Regular,
  Copy16Regular,
  ErrorCircle16Filled,
  Warning16Filled,
} from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import type { LastApply } from '@/generated/last-apply'
import type { SettingsFile } from '@/generated/settings'
import type { WatcherTick } from '@/generated/watcher-tick'
import { gpohammerVersion } from '@/generated/versions'
import { cn } from '@/lib/utils'
import {
  healthWords,
  NO_DOMAIN_WORDS,
  patternDefaults,
  SAVE_GRACE_MS,
  TICK_MINUTES,
  watcherCheckCommand,
  watcherCommands,
  watcherDomain,
  watcherNeedsAttention,
  type WatcherHealth,
  type WatcherValues,
} from '@/policy/watcher'
import {
  applyStatus,
  durationWords,
  LAST_APPLY_FILE,
  MODE_WORDS,
  SETTINGS_FILE,
  TICK_WORDS,
  WATCHER_TICK_FILE,
  whenWords,
  type ApplyStatus,
  type Read,
} from '@/policy/working-mode'
import { Box, Fields, Muted, Note, Section } from './common'
import { BOX } from './form-fields'

/** What the views need of the watcher: its last apply, how it looks, and the way to its setup. */
export type Watching = {
  lastApply: Read<LastApply>
  /** The watcher's last tick (R20); missing from a watcher before GPOHammer v0.2.0. */
  tick: Read<WatcherTick>
  health: WatcherHealth
  reapplyInterval: string
  openSetup: () => void
}

const TONE = {
  ok: { ink: 'text-ok', icon: <CheckmarkCircle16Filled /> },
  warn: { ink: 'text-warn', icon: <Warning16Filled /> },
  bad: { ink: 'text-bad', icon: <ErrorCircle16Filled /> },
  none: { ink: 'text-muted-foreground', icon: <Clock16Regular /> },
}

/** The chip's words: the watcher's warning or wait if there is one, else the last apply. */
function chipOf(w: Watching): { tone: keyof typeof TONE; text: string; title: string } {
  const words = healthWords(w.health, w.reapplyInterval)
  if (words)
    return {
      tone: watcherNeedsAttention(w.health) ? 'warn' : 'none',
      text: words.chip,
      title: `${words.detail} Click for more details.`,
    }
  const read = w.lastApply
  if (read.state === 'missing') return { tone: 'none', text: 'Not applied yet', title: `No ${LAST_APPLY_FILE}.` }
  if (read.state === 'unreadable')
    return { tone: 'bad', text: 'Apply status unreadable', title: `${read.message} Click for more details.` }
  const status = applyStatus(read.value)
  return {
    tone: status.tone,
    text: `${status.headline} ${whenWords(status.at)}`,
    title: `${status.detail} Click for the working mode and the last apply.`,
  }
}

/** The suite bar's chip in folder mode: the last apply at a glance, or the watcher's warning. */
export function ApplyChip({ watching, onClick }: { watching: Watching; onClick: () => void }) {
  const chip = chipOf(watching)
  return (
    <button
      className="flex items-center gap-1.5 rounded-md bg-white/15 px-2 py-1 text-sm text-white hover:bg-white/25"
      title={chip.title}
      onClick={onClick}
    >
      <span className={cn('rounded-full bg-white [&_svg]:size-4', TONE[chip.tone].ink)}>{TONE[chip.tone].icon}</span>
      {chip.text}
    </button>
  )
}

/** The watcher's warning, or its wait after a Save; the warning links to the setup. */
export function WatcherNote({ watching }: { watching: Watching }) {
  const words = healthWords(watching.health, watching.reapplyInterval)
  if (!words) return null
  const attention = watcherNeedsAttention(watching.health)
  return (
    <Note tone={attention ? 'warn' : 'info'} title={words.title}>
      {words.detail}{' '}
      {attention && (
        <button className="text-primary font-semibold underline-offset-4 hover:underline" onClick={watching.openSetup}>
          Click here for more details.
        </button>
      )}
    </Note>
  )
}

/** A refusal as GPOHammer gives it: the message and its category (D12). */
export function RefusalNote({ refusal }: { refusal: NonNullable<ApplyStatus['refusal']> }) {
  return (
    <Note tone="bad" title={`Refused: ${refusal.category}`}>
      {refusal.message}
    </Note>
  )
}

/** The watcher's last check of the folder (R20): when, what it did, where and as whom. */
function LastCheckBox({ read }: { read: Read<WatcherTick> }) {
  if (read.state === 'missing') return null
  if (read.state === 'unreadable')
    return (
      <Note tone="bad" title={WATCHER_TICK_FILE}>
        {read.message}
      </Note>
    )
  const tick = read.value
  return (
    <Box>
      <Fields
        items={[
          ['Last check', `${new Date(tick.At).toLocaleString()}: ${TICK_WORDS[tick.Outcome]}`],
          ['Checked by', `${tick.Account} on ${tick.Computer}`],
        ]}
      />
    </Box>
  )
}

function LastApplyBox({ read }: { read: Read<LastApply> }) {
  if (read.state === 'missing') return null
  if (read.state === 'unreadable')
    return (
      <Note tone="bad" title={LAST_APPLY_FILE}>
        {read.message} See Problems.
      </Note>
    )
  const last = read.value
  const status = applyStatus(last)
  const run = last.Result?.Result === 'Run' ? last.Result : undefined
  return (
    <div className="space-y-3">
      <Note tone={status.tone === 'ok' ? 'good' : status.tone} title={status.headline}>
        {status.detail}
      </Note>
      {status.refusal && <RefusalNote refusal={status.refusal} />}
      {run?.Note && run.Note.length > 0 && (
        <Note tone="info" title="GPOHammer notes">
          {run.Note.join(' ')}
        </Note>
      )}
      <Box>
        <Fields
          items={[
            ['Finished', new Date(last.FinishedAt).toLocaleString()],
            ['Started', new Date(last.StartedAt).toLocaleString()],
            ['Last success', last.LastSuccessAt ? new Date(last.LastSuccessAt).toLocaleString() : 'None yet'],
            ['Run by', `${last.Account} on ${last.Computer}`],
            ...(run ? ([['Domain controller', run.Server ?? 'None']] as [string, string][]) : []),
          ]}
        />
      </Box>
    </div>
  )
}

/** The domain's Details: how GPOHammer runs on this folder, and in folder mode its last apply. */
export function WorkingModeSection({ settings, watching }: { settings: Read<SettingsFile>; watching: Watching }) {
  return (
    <Section title="Working mode">
      {settings.state !== 'ok' ? (
        <Note tone="bad" title={SETTINGS_FILE}>
          {settings.state === 'missing'
            ? 'This folder has no settings file, so GPOHammer refuses to plan, apply or validate it. See Problems.'
            : `${settings.message} See Problems.`}
        </Note>
      ) : (
        <div className="space-y-3">
          <Box>
            <Fields
              items={[
                [
                  'Working mode',
                  <span key="m">
                    {MODE_WORDS[settings.value.workingMode].name}{' '}
                    <span className="text-muted-foreground">({settings.value.workingMode})</span>
                  </span>,
                ],
                ['Re-applied every', durationWords(settings.value.reapplyInterval)],
                ['Settings file', SETTINGS_FILE],
              ]}
            />
          </Box>
          <Muted>
            {MODE_WORDS[settings.value.workingMode].detail} The mode is GPOHammer&apos;s setting; a senior admin changes
            it with Set-SettingsFile.
          </Muted>
          {settings.value.workingMode === 'folder' && (
            <>
              <h3 className="pt-2 text-sm font-semibold">Last apply</h3>
              <WatcherNote watching={watching} />
              <LastCheckBox read={watching.tick} />
              <LastApplyBox read={watching.lastApply} />
              {!watcherNeedsAttention(watching.health) && (
                <button
                  className="text-primary text-xs underline-offset-4 hover:underline"
                  onClick={watching.openSetup}
                >
                  How to install the watcher
                </button>
              )}
            </>
          )}
        </div>
      )}
    </Section>
  )
}

/**
 * The chip's view for a folder with no domain in its tree (GPOs only, no scopes.yaml): the same
 * Working mode section the domain's Details tab shows, in a dialog.
 */
export function WorkingModeDialog({
  settings,
  watching,
  close,
}: {
  settings: Read<SettingsFile>
  watching: Watching
  close: () => void
}) {
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="gap-5 p-6 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="text-lg">Last apply</DialogTitle>
          <DialogDescription>
            How GPOHammer runs on this folder. The domain&apos;s Details tab shows this too, once the folder has a
            domain.
          </DialogDescription>
        </DialogHeader>
        <WorkingModeSection settings={settings} watching={watching} />
      </DialogContent>
    </Dialog>
  )
}

type TypedValues = Omit<WatcherValues, 'domainName'>

/**
 * The setup's three typed values (the domain comes from the folder's settings): what the admin typed
 * for this folder in this browser, else what the last apply says (the run's Path is the policy folder
 * as the watcher saw it, and its Account), else the pattern's script path. The browser never knows a
 * folder's full path, and the
 * server's path can differ from the admin's, so with no last apply the folder is left blank.
 */
function useWatcherValues(sourceName: string, lastApply: Read<LastApply>) {
  const key = `gpohammer-studio:watcher-values:${sourceName}`
  const [values, setValues] = useState<TypedValues>(() => {
    const shipped = patternDefaults()
    const run =
      lastApply.state === 'ok' && lastApply.value.Result?.Result === 'Run' ? lastApply.value.Result : undefined
    const known: TypedValues = {
      policyFolder: run?.Path ?? '',
      account: lastApply.state === 'ok' ? lastApply.value.Account : '',
      script: shipped.script,
    }
    try {
      const typed = JSON.parse(localStorage.getItem(key) ?? '{}') as Partial<TypedValues>
      // A box left empty does not hide what the last apply knows.
      const kept = Object.fromEntries(
        Object.entries(typed).filter(([k, v]) => k in known && typeof v === 'string' && v.trim()),
      )
      return { ...known, ...kept }
    } catch {
      return known
    }
  })
  const set = (k: keyof TypedValues, v: string) =>
    setValues((was) => {
      const next = { ...was, [k]: v }
      try {
        localStorage.setItem(key, JSON.stringify(next))
      } catch {
        // Storage refused: the values last while the dialog is open.
      }
      return next
    })
  return [values, set] as const
}

function CopyButton({ text, label, disabled }: { text: string; label: string; disabled?: boolean }) {
  const [copied, setCopied] = useState<'yes' | 'no'>()
  return (
    <Button
      variant="outline"
      size="sm"
      disabled={disabled}
      onClick={() =>
        void navigator.clipboard
          ?.writeText(text)
          .then(() => setCopied('yes'))
          .catch(() => setCopied('no'))
      }
    >
      <Copy16Regular /> {copied === 'yes' ? 'Copied' : copied === 'no' ? 'Copy refused: select the text' : label}
    </Button>
  )
}

// The popup's words follow simple English (D56): numbered steps, one instruction each, the
// condition first, "make sure that" for every check, and terms defined where they first appear.
const FIELDS: { key: keyof TypedValues; label: string; help: string; example: string }[] = [
  {
    key: 'policyFolder',
    label: 'Policy folder',
    help: 'The full path of the policy folder on the server. The path ends in \\policy.',
    example: 'D:\\gpo\\policy',
  },
  {
    key: 'account',
    label: 'Service account (gMSA)',
    help: 'The account that runs the watcher. A gMSA is a group managed service account. Type the $ at the end.',
    example: 'CORP\\gpohammer$',
  },
  {
    key: 'script',
    label: 'GPOHammer.ps1',
    help: 'The full path of GPOHammer.ps1 on the server.',
    example: '',
  },
]

const Steps = ({ children }: { children: ReactNode }) => (
  <ol className="text-muted-foreground list-decimal space-y-1 pl-5 text-sm">{children}</ol>
)
const Code = ({ children }: { children: ReactNode }) => <span className="text-foreground font-mono">{children}</span>

/**
 * How to set up the watcher (D56): who does it, what the account needs, and GPOHammer's own
 * registration commands with this folder's values, to copy into an elevated PowerShell window.
 */
export function WatcherSetupDialog({
  watching,
  settings,
  sourceName,
  close,
}: {
  watching: Watching
  settings: Read<SettingsFile>
  sourceName: string
  close: () => void
}) {
  const [typed, set] = useWatcherValues(sourceName, watching.lastApply)
  const domainName = watcherDomain(settings)
  const words = healthWords(watching.health, watching.reapplyInterval)
  const ready = Object.values(typed).every((v) => v.trim() !== '')
  const commands = domainName === undefined ? '' : watcherCommands({ ...typed, domainName })
  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent className="max-h-[90vh] gap-4 overflow-x-hidden overflow-y-auto p-6 sm:max-w-3xl [&>*]:min-w-0">
        <DialogHeader>
          <DialogTitle className="text-lg">Install the watcher</DialogTitle>
          <DialogDescription>
            The watcher is a scheduled task on a server. Every {TICK_MINUTES} minutes, it applies the changes in this
            folder to the domain. The Studio cannot install the watcher. A server administrator must install it one
            time.
          </DialogDescription>
        </DialogHeader>
        {words && watcherNeedsAttention(watching.health) && (
          <Note tone="warn" title={words.title}>
            {words.detail}
          </Note>
        )}
        <div className="space-y-1">
          <h3 className="text-sm font-semibold">Before you start</h3>
          <Steps>
            <li>Use the server that keeps this folder.</li>
            <li>Make sure that GPOHammer and PowerShell 7.4 or later are installed on that server.</li>
            <li>
              Make sure that the service account can get its password on that server. Run{' '}
              <Code>Test-ADServiceAccount</Code>. The result must be True.
            </li>
            <li>
              Make sure that the service account is in a group that can do these three things:
              <ul className="list-disc pl-5">
                <li>Edit each GPO that GPOHammer manages.</li>
                <li>Link GPOs to each scope that GPOHammer manages.</li>
                <li>Write to SYSVOL on the PDC emulator.</li>
              </ul>
            </li>
          </Steps>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {FIELDS.map((f) => (
            <label key={f.key} className="grid content-start gap-1">
              <span className="text-label text-sm font-semibold">{f.label}</span>
              <input
                className={`${BOX} font-mono`}
                value={typed[f.key]}
                placeholder={f.example}
                spellCheck={false}
                onChange={(e) => set(f.key, e.target.value)}
              />
              <span className="text-muted-foreground text-xs">{f.help}</span>
            </label>
          ))}
        </div>
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">Registration commands</h3>
            <CopyButton text={commands} label="Copy commands" disabled={!ready || domainName === undefined} />
          </div>
          {domainName === undefined ? (
            <Note tone="warn" title="This folder has no domain.">
              {NO_DOMAIN_WORDS}
            </Note>
          ) : (
            <>
              {!ready && <Muted>Fill in all three boxes to copy the commands.</Muted>}
              <pre className="bg-muted max-h-64 overflow-auto rounded-md border p-3 font-mono text-xs leading-5">
                {commands}
              </pre>
            </>
          )}
          <Steps>
            <li>Click Copy commands.</li>
            <li>On the server, right-click PowerShell 7, then click Run as administrator.</li>
            <li>Paste the commands into the window, then press Enter.</li>
            <li>
              Wait {SAVE_GRACE_MS / 60_000} minutes. The first check starts in {TICK_MINUTES} minutes or less. The
              domain read takes some minutes more.
            </li>
            <li>Look at the chip at the top of this page. It shows the result.</li>
          </Steps>
          <Muted>
            These commands come from GPOHammer {gpohammerVersion} (docs/patterns/watcher-task.ps1). The Studio adds only
            your values and the domain. If the watcher is installed but stopped, do these steps again. The commands
            replace the old task.
          </Muted>
        </div>
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">Make sure that the task runs</h3>
            <CopyButton
              text={watcherCheckCommand(domainName ?? '')}
              label="Copy check"
              disabled={domainName === undefined}
            />
          </div>
          <pre className="bg-muted overflow-auto rounded-md border p-3 font-mono text-xs leading-5">
            {domainName === undefined ? NO_DOMAIN_WORDS : watcherCheckCommand(domainName)}
          </pre>
          <Steps>
            <li>Click Copy check.</li>
            <li>Paste the command into the PowerShell window, then press Enter.</li>
            <li>
              Read the number in the LastTaskResult column:
              <ul className="list-disc pl-5">
                <li>
                  <Code>0</Code>: the last check was successful.
                </li>
                <li>
                  <Code>267011</Code>: the task has not run yet.
                </li>
                <li>
                  <Code>267009</Code>: the task is running now.
                </li>
                <li>Any other number: the check failed. Send the number to the GPOHammer team.</li>
              </ul>
            </li>
          </Steps>
        </div>
      </DialogContent>
    </Dialog>
  )
}
