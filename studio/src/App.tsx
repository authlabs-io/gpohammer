// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Matthew Shortland

import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Add20Regular,
  ArrowClockwise20Regular,
  ArrowRight16Regular,
  BranchRequest20Regular,
  FolderArrowUp20Regular,
  FolderOpen20Regular,
  FolderOpen24Regular,
  LockClosed16Regular,
  LockClosed20Regular,
  Save20Regular,
  WeatherMoon20Regular,
  WeatherSunny20Regular,
} from '@fluentui/react-icons'
import { Button } from '@/components/ui/button'
import { gpohammerVersion, catalogVersion } from '@/generated/versions'
import {
  allowRead,
  canPickFolder,
  folderSource,
  forgetFolder,
  pickFolder,
  rememberedFolder,
} from '@/policy/folder-source'
import { accountsIn } from '@/policy/accounts'
import { ApplyChip, WatcherSetupDialog, WorkingModeDialog, type Watching } from '@/views/apply-status'
import { MirrorPanel } from '@/views/mirror-status'
import { roleOf } from '@/policy/mirror'
import { useLastApply, useLastMirror, useNow, useSavedAt, useWatcherTick } from '@/views/use-last-apply'
import { guardWrites } from '@/policy/write-guard'
import { noteWrites, watcherHealth, watcherNeedsAttention } from '@/policy/watcher'
import { folderOfPolicy, saveTargetWords } from '@/policy/working-mode'
import { FolderPathContext, useFolderPathState, WorkingModeContext } from '@/views/working-mode-context'
import { linksOf, loadPolicy, type LoadedGpo, type LoadedLinkOrder } from '@/policy/load'
import { LinkDraftBar } from '@/views/draft-footer'
import type { ReportBase } from '@/policy/draft-rows'
import { usableRows } from '@/policy/report'
import type { ScopeNode } from '@/policy/scopes'
import type { ScopeFocus } from '@/views/selection'
import type { PolicySource } from '@/policy/source'
import { Muted, Note } from '@/views/common'
import type { Selection } from '@/views/selection'
import { GpoView } from '@/views/gpo-view'
import { ReferenceView } from '@/views/reference-view'
import { useSettingsRows } from '@/views/settings-rows'
import { SettingsSearch, type ItemPick } from '@/views/settings-search'
import { BlueprintsView, BlueprintView, ConvertDialog, ImportDialog } from '@/views/blueprint-view'
import { BlueprintMenuItems, FolderMenuItems, GpoMenuItems, ScopeMenuItems, WmiFilterMenuItems } from '@/views/gpo-menu'
import { WmiFilterDialog, type WmiFilterMode } from '@/views/new-wmi-filter'
import type { LoadedBlueprint } from '@/policy/blueprints'
import { LinkGpoDialog } from '@/views/link-gpo'
import {
  addLink,
  checkLinkOrderText,
  isSiteDn,
  linkKey,
  linkFileFor,
  removeLink,
  setBlockInheritance,
  setLinkFlag,
  withLinkDrafts,
} from '@/policy/link-edit'
import { scopeName } from '@/policy/scopes'
import { GposView, ProblemsView, ScopeView, WmiView } from '@/views/other-views'
import { PolicyTree, type Reveal, type TreeFolder } from '@/views/tree'
import { TreeSearch } from '@/views/tree-search'
import { NewGpoDialog, RenameDialog } from '@/views/new-gpo'
import { RenameDefinitionDialog } from '@/views/rename-definition'
import { RetireGpoDialog } from '@/views/retire-gpo'
import { setValues, valueAt } from '@/policy/edit'
import { describeStatus, statusOf, type GpoStatus } from '@/policy/status'
import { keepBase, keptBase } from '@/views/report-bases'
import { ModelingView, type OpenModeling } from '@/views/modeling-view'
import { DriftView, type ExamplePlan, type OpenPlan } from '@/views/drift-view'
import { ProposeView, type UnsavedDraft } from '@/views/propose-view'
import { saveAllDrafts, savedText, type DraftFile } from '@/policy/propose-helpers'
import { checkGpoText } from '@/policy/draft'
import { readChanges } from '@/policy/changes'
import { branchLabel, cloneMoved, readCloneHead, type CloneHead } from '@/policy/clone-watch'
import { cn } from 'cn'
import logo from '@/assets/logo.png'

type Opened = { source: PolicySource; key: string }
const opened = (source: PolicySource): Opened => ({ source, key: `${source.name}-${Date.now()}` })

// Development only, and never in a production build: the examples, as if they were a clone.
const loadExamples = import.meta.env.DEV
  ? () => import('@/policy/examples-source').then((m) => opened(m.examplesSource))
  : undefined
const loadExamplePlans = import.meta.env.DEV
  ? () => import('@/policy/example-plans').then((m) => m.examplePlans)
  : undefined
const loadExampleModelings = import.meta.env.DEV
  ? () => import('@/policy/example-plans').then((m) => m.exampleModelings)
  : undefined
const loadDevFolder = import.meta.env.DEV
  ? () => import('@/policy/dev-folder-source').then((m) => opened(m.devFolderSource))
  : undefined

export default function App() {
  const [dark, setDark] = useState(() => matchMedia('(prefers-color-scheme: dark)').matches)
  const [repo, setRepo] = useState<Opened | null>(null)
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
  }, [dark])
  useEffect(() => {
    // ?examples opens the examples straight away, for screenshots in development.
    if (loadExamples && new URLSearchParams(location.search).has('examples')) void loadExamples().then(setRepo)
    // ?folder opens the dev server's STUDIO_DEV_FOLDER, which can be saved to.
    if (loadDevFolder && new URLSearchParams(location.search).has('folder')) void loadDevFolder().then(setRepo)
  }, [])

  const theme = (
    <SuiteButton label={dark ? 'Light theme' : 'Dark theme'} onClick={() => setDark(!dark)}>
      {dark ? <WeatherSunny20Regular /> : <WeatherMoon20Regular />}
    </SuiteButton>
  )
  return repo ? (
    <Studio repo={repo} theme={theme} onReload={() => setRepo(opened(repo.source))} onClose={() => setRepo(null)} />
  ) : (
    <OpenRepo
      onOpen={(s) => setRepo(opened(s))}
      onExamples={loadExamples && (() => void loadExamples().then(setRepo))}
      theme={theme}
    />
  )
}

/** The Studio's logo: GPOHammer's hammer on an amber hexagon. */
const AppTile = ({ size = 'sm' }: { size?: 'sm' | 'lg' }) => (
  <img
    src={logo}
    alt=""
    className={size === 'sm' ? 'size-7 shrink-0 drop-shadow-[0_1px_2px_rgba(0,0,0,0.4)]' : 'size-14 shrink-0'}
  />
)

function SuiteButton({ label, onClick, children }: { label: string; onClick: () => void; children: ReactNode }) {
  return (
    <button
      className="flex h-9 items-center gap-1.5 rounded-md px-2 text-sm text-white transition-colors hover:bg-white/15 active:bg-white/25 [&_svg]:size-5"
      onClick={onClick}
      aria-label={label}
      title={label}
    >
      {children}
    </button>
  )
}

/** The suite bar across the top, as Outlook and the Microsoft 365 apps draw it. */
function SuiteBar({ children, theme }: { children?: ReactNode; theme: ReactNode }) {
  return (
    <header className="suite-bar flex h-12 shrink-0 items-center gap-3 px-3 text-white">
      <AppTile />
      <span className="text-base font-semibold">GPOHammer Studio</span>
      {children}
      {!children && <div className="flex-1" />}
      {theme}
    </header>
  )
}

function OpenRepo({
  onOpen,
  onExamples,
  theme,
}: {
  onOpen: (s: PolicySource) => void
  onExamples?: () => void
  theme: ReactNode
}) {
  const [remembered, setRemembered] = useState<FileSystemDirectoryHandle>()
  const [error, setError] = useState<string>()
  useEffect(() => {
    void rememberedFolder().then(setRemembered)
  }, [])

  async function pick() {
    setError(undefined)
    try {
      onOpen(folderSource(await pickFolder()))
    } catch (e) {
      if ((e as DOMException).name !== 'AbortError') setError((e as Error).message)
    }
  }
  async function reopen(handle: FileSystemDirectoryHandle) {
    setError(undefined)
    try {
      if (await allowRead(handle)) onOpen(folderSource(handle))
      else setError(`Read access to ${handle.name} was not given.`)
    } catch (e) {
      setError((e as Error).message)
      await forgetFolder()
      setRemembered(undefined)
    }
  }

  const canPick = canPickFolder()
  return (
    <div className="bg-canvas flex h-screen flex-col">
      <SuiteBar theme={theme} />
      <main className="splash relative flex-1 overflow-y-auto">
        <div className="relative mx-auto flex max-w-5xl flex-col items-center px-6 pt-20 pb-24 text-center sm:pt-28">
          <div className="enter text-muted-foreground bg-background/60 flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium backdrop-blur">
            <AppTile />
            GPOHammer {gpohammerVersion}
            <span className="bg-divider h-3 w-px" />
            catalog {catalogVersion}
          </div>
          <h1 className="enter mt-7 max-w-3xl text-[2.75rem] leading-[1.05] font-semibold tracking-[-0.025em] text-balance sm:text-6xl">
            Group Policy, declared in YAML and reviewed like code.
          </h1>
          <p
            className="enter text-muted-foreground mt-6 max-w-2xl text-lg leading-7 text-balance"
            style={{ animationDelay: '60ms' }}
          >
            The Studio shows your domain&apos;s policy as a GPMC-style report, edits it through GPOHammer&apos;s
            settings catalog, and hands each change to review. It reads your clone in this browser; nothing leaves your
            machine.
          </p>
          <div
            className="enter mt-9 flex flex-wrap items-center justify-center gap-3"
            style={{ animationDelay: '120ms' }}
          >
            {canPick ? (
              <>
                {remembered ? (
                  <Button size="lg" className="h-10 px-4 text-sm font-semibold" onClick={() => void reopen(remembered)}>
                    <FolderArrowUp20Regular className="size-5" /> Reopen {remembered.name}
                  </Button>
                ) : (
                  <Button size="lg" className="h-10 px-4 text-sm font-semibold" onClick={() => void pick()}>
                    <FolderOpen20Regular className="size-5" /> Open folder…
                  </Button>
                )}
                {remembered && (
                  <Button
                    size="lg"
                    variant="outline"
                    className="h-10 px-4 text-sm font-semibold"
                    onClick={() => void pick()}
                  >
                    Open another folder…
                  </Button>
                )}
              </>
            ) : (
              <Note tone="warn">This browser cannot open folders. Use Microsoft Edge or Google Chrome.</Note>
            )}
          </div>
          {canPick && (
            <p className="enter text-muted-foreground mt-4 text-sm" style={{ animationDelay: '160ms' }}>
              Pick the folder of your clone of the policy repo: the one that holds{' '}
              <span className="text-foreground font-semibold">policy/</span>.
            </p>
          )}
          {onExamples && (
            <button
              className="enter text-brand-fg mt-2 inline-flex items-center gap-1 text-sm font-medium hover:underline"
              style={{ animationDelay: '160ms' }}
              onClick={onExamples}
            >
              Use the examples (development only) <ArrowRight16Regular />
            </button>
          )}
          {error && (
            <div className="mt-6 w-full max-w-md text-left">
              <Note tone="bad">{error}</Note>
            </div>
          )}

          <StudioPreview />

          <ul
            className="enter mt-20 grid w-full gap-x-10 gap-y-10 text-left sm:grid-cols-3"
            style={{ animationDelay: '240ms' }}
          >
            <Feature icon={<LockClosed20Regular />} title="Read in the browser">
              The Studio opens the clone through the browser&apos;s folder picker and reads the declaration set as it
              is. No server, no agent, no copy of your domain anywhere else.
            </Feature>
            <Feature icon={<BranchRequest20Regular />} title="Propose, then merge">
              Every edit is a whole definition file. Propose shows what changed against the clone&apos;s HEAD and gives
              you the branch, commit and pull request lines; the merge applies it.
            </Feature>
            <Feature icon={<Save20Regular />} title="Or just Save">
              A team without git keeps a plain folder. Save writes the file, and the watcher on a domain-joined server
              applies the folder on its next tick and reports back here.
            </Feature>
          </ul>
        </div>
      </main>
    </div>
  )
}

/** One cell of the splash page's feature row: an icon on a brand tint, a title, two lines. */
function Feature({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) {
  return (
    <li className="flex flex-col gap-3">
      <span className="bg-brand-tint text-brand-fg flex size-9 items-center justify-center rounded-lg [&_svg]:size-5">
        {icon}
      </span>
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="text-muted-foreground text-sm leading-6">{children}</p>
    </li>
  )
}

/** The product in a frame, drawn from the Studio's own tokens: the suite bar, the folder pane, a report. */
function StudioPreview() {
  const rows = [
    ['Minimum password length', '14 characters'],
    ['Password must meet complexity requirements', 'Enabled'],
    ['Audit: Force audit policy subcategory settings', 'Enabled'],
    ['Interactive logon: Machine inactivity limit', '900 seconds'],
    ['Network security: LAN Manager authentication level', 'Send NTLMv2 response only. Refuse LM & NTLM'],
  ]
  const tree = ['Domain', 'Domain Controllers', 'Servers', 'Workstations', 'Group Policy Objects', 'Drift', 'Modeling']
  return (
    <div
      aria-hidden
      className="enter splash-frame mt-20 w-full overflow-hidden rounded-2xl border text-left select-none"
      style={{ animationDelay: '200ms' }}
    >
      <div className="suite-bar flex h-9 items-center gap-2 px-3 text-white">
        <AppTile />
        <span className="text-sm font-semibold">GPOHammer Studio</span>
        <span className="ml-auto h-5 w-32 rounded-md bg-white/15" />
      </div>
      <div className="bg-pane flex h-[22rem]">
        <div className="hidden w-52 shrink-0 flex-col gap-0.5 p-3 pt-4 text-[13px] sm:flex">
          {tree.map((name, i) => (
            <span
              key={name}
              className={cn(
                'rounded-md px-2 py-1',
                i === 1 ? 'bg-background shadow-fluent-4 font-semibold' : 'text-muted-foreground',
                i >= 5 && 'mt-0.5',
              )}
            >
              {name}
            </span>
          ))}
        </div>
        <div className="bg-background mt-2 mr-2 mb-2 flex min-w-0 flex-1 flex-col rounded-xl p-5 sm:ml-0">
          <div className="text-muted-foreground text-xs">Domain Controllers › Default Domain Controllers Policy</div>
          <div className="mt-1 flex items-center gap-2 text-lg font-semibold">
            <AppTile /> Default Domain Controllers Policy
          </div>
          <div className="mt-4 flex gap-4 border-b text-sm">
            <span className="border-brand text-foreground -mb-px border-b-2 pb-2 font-semibold">Settings</span>
            <span className="text-muted-foreground pb-2">Scope</span>
            <span className="text-muted-foreground pb-2">Delegation</span>
            <span className="text-muted-foreground pb-2">Definition</span>
          </div>
          <div className="text-label mt-3 text-[11px] font-semibold tracking-wide uppercase">
            Computer Configuration › Security Settings
          </div>
          <table className="mt-2 w-full table-fixed text-[13px]">
            <tbody>
              {rows.map(([key, value]) => (
                <tr key={key} className="border-divider border-t first:border-t-0">
                  <td className="text-label w-1/2 py-1.5 pr-3 font-semibold">{key}</td>
                  <td className="truncate py-1.5">{value}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
const findScope = (nodes: ScopeNode<LoadedLinkOrder>[], dn: string): ScopeNode<LoadedLinkOrder> | undefined => {
  for (const n of nodes) {
    if (n.dn.toLowerCase() === dn.toLowerCase()) return n
    const found = findScope(n.children, dn)
    if (found) return found
  }
}

function Studio({
  repo: opened,
  theme,
  onReload,
  onClose,
}: {
  repo: Opened
  theme: ReactNode
  onReload: () => void
  onClose: () => void
}) {
  // The folder, with each write under policy/ noted: the watcher's next apply should follow it (D56).
  const [savedAt, noteSave] = useSavedAt(opened.source.name)
  const repo = useMemo(
    () => ({ ...opened, source: noteWrites(guardWrites(opened.source), noteSave) }),
    // noteSave only sets state and storage; the source is made again only for a new folder or reload.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [opened],
  )
  const query = useQuery({
    queryKey: ['policy', repo.key],
    queryFn: async () => {
      // Where the clone stands as the files are read: the focus check compares against it (decision 500).
      const head = await readCloneHead(opened.source)
      const policy = await loadPolicy(repo.source)
      loadedHead.current = head
      setHead(head)
      return policy
    },
    staleTime: Infinity,
  })
  const loadedHead = useRef<CloneHead | null>(null)
  const [head, setHead] = useState<CloneHead | null>(null)
  // What changed in the clone while drafts were unsaved: shown as a banner with Reload.
  const [cloneChange, setCloneChange] = useState<string>()
  const [sel, setSel] = useState<Selection | null>(null)
  // The plan the Drift view has open (B3), kept while the admin moves about the tree.
  const [plan, setPlan] = useState<OpenPlan>()
  const [examplePlans, setExamplePlans] = useState<ExamplePlan[]>()
  // The modeling report the Modeling view has open, kept the same way.
  const [modeling, setModeling] = useState<OpenModeling>()
  const [exampleModelings, setExampleModelings] = useState<ExamplePlan[]>()
  useEffect(() => {
    if (loadExamplePlans && repo.source.name === 'examples') void loadExamplePlans().then(setExamplePlans)
    if (loadExampleModelings && repo.source.name === 'examples') void loadExampleModelings().then(setExampleModelings)
  }, [repo.source.name])
  // The tree row the suite bar's search last picked, to open down to and scroll to.
  const [reveal, setReveal] = useState<Reveal>()
  // Add GPO setting, open on an item's form when duplicating or editing one.
  const [finding, setFinding] = useState<{ start?: ItemPick }>()
  // New GPO, or Duplicate with the GPO to copy (D42, D43), or a new GPO to link at a scope (D44).
  const [creating, setCreating] = useState<false | { from?: LoadedGpo; at?: string }>(false)
  // The scope Link an Existing GPO is open for (D44).
  const [linking, setLinking] = useState<string>()
  // The GPO a right-click menu is renaming or converting to a blueprint (D43).
  const [renaming, setRenaming] = useState<LoadedGpo>()
  // The GPO whose definition name a right-click menu is renaming (decision 490).
  const [renamingDefinition, setRenamingDefinition] = useState<LoadedGpo>()
  // The GPO a right-click menu is deleting (decision 491).
  const [retiring, setRetiring] = useState<LoadedGpo>()
  const [converting, setConverting] = useState<LoadedGpo>()
  // New, Edit or Copy of a WMI filter, from its page or the tree (decision 476).
  const [wmiDialog, setWmiDialog] = useState<WmiFilterMode>()
  // The blueprint a right-click menu is importing (decision 476).
  const [importing, setImporting] = useState<LoadedBlueprint>()
  // Each GPO's Definition draft by definition name; a GPO with none shows its file.
  const [drafts, setDrafts] = useState<Record<string, string>>({})
  const setDraft = (definition: string, text: string) => setDrafts((d) => ({ ...d, [definition]: text }))
  // Each scope's link order draft by file path (D44); the tree and pages show the policy with them.
  const [linkDrafts, setLinkDrafts] = useState<Record<string, string>>({})
  const setLinkDraft = (path: string, text: string) => setLinkDrafts((d) => ({ ...d, [path]: text }))
  const policy = useMemo(() => query.data && withLinkDrafts(query.data, linkDrafts), [query.data, linkDrafts])
  // In folder mode the watcher applies the folder; its last apply is read again while open (D55).
  const workingMode = query.data?.settings.state === 'ok' ? query.data.settings.value.workingMode : undefined
  const mirror = roleOf(query.data?.settings ?? { state: 'missing' }) === 'mirror'
  // A mirror never applies: no watcher chip, no apply status, no Propose (decision 505 item 8).
  const folderMode = workingMode === 'folder' && !mirror
  // Propose (B9, D72): the clone's changes against its last commit, read again after each reload of
  // the folder and when the window regains focus (a commit made outside changes them). Not in folder mode.
  const changes = useQuery({
    queryKey: ['changes', repo.key, query.dataUpdatedAt],
    // Unguarded: reading the changes must not refresh what the guard holds.
    queryFn: () => readChanges(opened.source),
    enabled: !!repo.source.write && !!query.data && !folderMode && !mirror,
    staleTime: 0,
  })
  const lastMirror = useLastMirror(repo.source, repo.key, mirror)
  const lastApply = useLastApply(repo.source, repo.key, folderMode) ?? query.data?.lastApply ?? { state: 'missing' }
  // The folder's full path for pasted commands: typed in this browser, else where the last apply ran (decision 576).
  const lastRun =
    lastApply.state === 'ok' && lastApply.value.Result?.Result === 'Run' ? lastApply.value.Result : undefined
  const folderPath = useFolderPathState(repo.key, lastRun ? folderOfPolicy(lastRun.Path) : '')
  // Every tick of the watcher, quiet ones included, so a stopped one shows within minutes (R20, D66).
  const tick = useWatcherTick(repo.source, repo.key, folderMode)
  const domain = policy?.scopes.find((s) => s.isDomain)
  // With no domain in the tree, the chip opens the working mode in a dialog instead.
  const [showApply, setShowApply] = useState(false)
  // Whether the watcher looks set up and running, and its setup for a server admin (D56).
  const now = useNow(folderMode)
  const [showSetup, setShowSetup] = useState(false)
  const reapplyInterval = query.data?.settings.state === 'ok' ? query.data.settings.value.reapplyInterval : 'PT24H'
  const watching: Watching = {
    lastApply,
    tick,
    health: folderMode ? watcherHealth(lastApply, reapplyInterval, savedAt, now, tick) : { state: 'ok' },
    reapplyInterval,
    openSetup: () => setShowSetup(true),
  }
  // What has unsaved changes, for the tree's marks and the browser's leave-page warning (D49).
  const unsaved = useMemo(() => {
    const gpos = new Set(
      (query.data?.gpos ?? []).filter((g) => (drafts[g.definition] ?? g.text) !== g.text).map((g) => g.definition),
    )
    const scopes = new Set(
      (policy?.linkOrders ?? [])
        .filter((l) => linkDrafts[l.path] !== undefined && linkDrafts[l.path] !== l.read)
        .map((l) => l.order.scope.toLowerCase()),
    )
    return { gpos, scopes }
  }, [query.data, policy, drafts, linkDrafts])
  const anyUnsaved = unsaved.gpos.size + unsaved.scopes.size > 0
  // The same drafts as files to save, for Propose's Save all (decision 500 item 4).
  const draftFiles = useMemo(() => {
    const files: (DraftFile & UnsavedDraft)[] = []
    for (const g of query.data?.gpos ?? []) {
      const text = drafts[g.definition]
      if (text !== undefined && text !== g.text)
        files.push({
          path: g.path,
          read: g.text,
          text,
          check: checkGpoText,
          label: g.gpo.name,
          sel: { kind: 'gpo', definition: g.definition },
        })
    }
    for (const [path, text] of Object.entries(linkDrafts)) {
      const had = query.data?.linkOrders.find((l) => l.path === path)
      if (text === (had?.read ?? null)) continue
      const dn = policy?.linkOrders.find((l) => l.path === path)?.order.scope
      files.push({
        path,
        read: had?.read ?? null,
        text,
        check: checkLinkOrderText,
        label: dn ? `${scopeName(dn)}'s link order` : path,
        sel: dn ? { kind: 'scope', dn } : { kind: 'gpos' },
      })
    }
    return files
  }, [query.data, policy, drafts, linkDrafts])
  async function saveAll(): Promise<string | null> {
    const r = await saveAllDrafts(repo.source, draftFiles)
    if (!r.ok) return r.message
    // As each box's own Save does: the draft becomes the file's text, then the folder is read again.
    setDrafts((d) => ({
      ...d,
      ...Object.fromEntries(
        draftFiles.flatMap((f) => (f.sel.kind === 'gpo' ? [[f.sel.definition, savedText(f.text)]] : [])),
      ),
    }))
    setLinkDrafts((d) => ({
      ...d,
      ...Object.fromEntries(draftFiles.filter((f) => f.sel.kind !== 'gpo').map((f) => [f.path, savedText(f.text)])),
    }))
    await query.refetch()
    return null
  }
  // On regaining focus, compare the clone with what was loaded: reload when nothing is unsaved, else warn.
  const unsavedNow = useRef(anyUnsaved)
  unsavedNow.current = anyUnsaved
  useEffect(() => setCloneChange(undefined), [repo.key, query.dataUpdatedAt])
  useEffect(() => {
    if (!repo.source.write || folderMode) return
    let busy = false
    const check = async () => {
      const loaded = loadedHead.current
      if (busy || !loaded) return
      busy = true
      try {
        const moved = await cloneMoved(repo.source, loaded)
        if (!moved) setCloneChange(undefined)
        else if (unsavedNow.current) setCloneChange(moved)
        else onReload()
      } finally {
        busy = false
      }
    }
    const onFocus = () => void check()
    window.addEventListener('focus', onFocus)
    return () => window.removeEventListener('focus', onFocus)
  }, [repo.source, folderMode, onReload])
  // Drafts live only in this page: closing or reloading it with any unsaved asks first.
  useEffect(() => {
    if (!anyUnsaved) return
    const ask = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener('beforeunload', ask)
    return () => window.removeEventListener('beforeunload', ask)
  }, [anyUnsaved])
  // What each change to a draft did, oldest first, by `gpo:<definition>` or `links:<path>`: the
  // Unsaved changes note shows the latest and counts the rest. A change made to a draft that matches
  // its file (saved, discarded or new) starts the list again.
  const [changeNotes, setChangeNotes] = useState<Record<string, string[]>>({})
  const noteChange = (key: string, before: string | null, file: string | null, note: string) =>
    setChangeNotes((n) => ({ ...n, [key]: before === file ? [note] : [...(n[key] ?? []), note] }))
  /** A change to a GPO's draft, with what it did. */
  function changeGpo(g: LoadedGpo, text: string, note: string) {
    noteChange(`gpo:${g.definition}`, drafts[g.definition] ?? g.text, g.text, note)
    setDraft(g.definition, text)
  }
  /** A change to a scope's link order, into its draft, shown on the scope's page with Save. */
  function changeLinks(
    dn: string,
    change: (text: string) => string,
    note: string,
    tab: ScopeFocus['tab'] | 'stay' = 'linked',
  ) {
    const file = policy && linkFileFor(policy, dn)
    if (!file) return
    noteChange(`links:${file.path}`, file.text, file.read, note)
    setLinkDraft(file.path, change(file.text))
    if (tab === 'stay') return
    // Called only from a menu, a switch or a dialog, never while rendering.
    // oxlint-disable-next-line react/purity
    setSel({ kind: 'scope', dn, focus: { note, tab, n: Date.now() } })
  }
  const gpoName = (definition: string) => policy?.gpos.find((g) => g.definition === definition)?.gpo.name ?? definition

  const current: Selection | null =
    sel ?? (policy?.gpos[0] ? { kind: 'gpo', definition: policy.gpos[0].definition } : { kind: 'gpos' })

  const openGpo = current?.kind === 'gpo' ? policy?.gpos.find((x) => x.definition === current.definition) : undefined
  // GPOHammer's last rows for each GPO and the text they were made from, kept once a save makes the
  // report stale, so the Settings tab still shows its words for what the save left as it was (D34).
  const [bases, setBases] = useState<Record<string, ReportBase>>({})
  const openRows = openGpo && usableRows(openGpo)
  // A report that does not name its file is taken for the file as first read, unless the browser
  // kept the text it was made from at an earlier save (D41); only a report made from the file as it
  // is now (current) replaces it.
  const had = openGpo && bases[openGpo.definition]
  const reportCurrent = openGpo?.report?.freshness.state === 'current'
  if (openGpo && openRows && (!had || (had.text !== openGpo.text && reportCurrent))) {
    const kept = !had && !reportCurrent ? keptBase(repo.source.name, openGpo.definition, openRows) : undefined
    setBases((b) => ({ ...b, [openGpo.definition]: kept ?? { rows: openRows, text: openGpo.text } }))
  }
  // Keep the base across a reload while the file has moved on from it; forget it once they agree.
  const openBase = openGpo && bases[openGpo.definition]
  useEffect(() => {
    if (!openGpo || !openBase) return
    const moved = openBase.text !== openGpo.text && openGpo.report?.freshness.state !== 'current'
    keepBase(repo.source.name, openGpo.definition, moved ? openBase : undefined)
  }, [repo.source.name, openGpo, openBase])
  const openText = openGpo && (drafts[openGpo.definition] ?? openGpo.text)
  // Accounts an account box offers: every one the repo's GPOs name, and Windows' own.
  const accounts = useMemo(
    () => accountsIn((policy?.gpos ?? []).map((x) => ({ name: x.gpo.name, text: drafts[x.definition] ?? x.text }))),
    [policy, drafts],
  )
  const shownRows = useSettingsRows(openGpo, openText, openGpo && bases[openGpo.definition], repo)

  /** A GPO's right-click menu in the tree (D43). A change goes into its draft and shows it on Details. */
  function gpoMenu(definition: string, at?: string) {
    const g = policy?.gpos.find((x) => x.definition === definition)
    if (!g) return null
    const link =
      at &&
      policy?.linkOrders
        .find((l) => l.order.scope.toLowerCase() === at.toLowerCase())
        ?.order.links.find((l) => l.gpo === definition)
    const here = at && scopeName(at)
    const text = drafts[definition] ?? g.text
    const show = (entry: string, note: string) =>
      setSel({ kind: 'gpo', definition, focus: { entry, node: 'gpo.details', n: Date.now(), note } })
    return (
      <GpoMenuItems
        g={g}
        status={(valueAt(text, '$.status') as GpoStatus | undefined) ?? statusOf(g.gpo)}
        canWrite={!!repo.source.write}
        edit={() => setSel({ kind: 'gpo', definition })}
        setStatus={(status) => {
          const note = `Set GPO Status to “${describeStatus(status).label}” in the draft.`
          changeGpo(g, setValues(text, [['$.status', status]]), note)
          show('$.status', note)
        }}
        duplicate={() => setCreating({ from: g })}
        rename={() => setRenaming(g)}
        renameDefinition={() => setRenamingDefinition(g)}
        retire={() => setRetiring(g)}
        convert={() => setConverting(g)}
        refresh={onReload}
        link={
          link && at
            ? {
                enabled: link.enabled,
                noOverride: link.noOverride,
                set: (flag, value) =>
                  changeLinks(
                    at,
                    (t) => setLinkFlag(t, definition, flag, value),
                    flag === 'enabled'
                      ? `${value ? 'Enabled' : 'Disabled'} the link to ${g.gpo.name} at ${here} in the draft.`
                      : `${value ? 'Enforced' : 'Stopped enforcing'} the link to ${g.gpo.name} at ${here} in the draft.`,
                  ),
                remove: () =>
                  changeLinks(
                    at,
                    (t) => removeLink(t, definition),
                    `Removed the link to ${g.gpo.name} at ${here} in the draft. The GPO stays.`,
                  ),
              }
            : undefined
        }
      />
    )
  }

  /** A scope's right-click menu in the tree (D44). */
  function scopeMenu(dn: string) {
    if (!policy) return null
    const order = findScope(policy.scopes, dn)?.item?.order
    const name = scopeName(dn)
    return (
      <ScopeMenuItems
        dn={dn}
        blockInheritance={isSiteDn(dn) ? undefined : !!order?.blockInheritance}
        canWrite={!!repo.source.write}
        canLink={!!linkFileFor(policy, dn)}
        createAndLink={() => setCreating({ at: dn })}
        linkExisting={() => setLinking(dn)}
        setBlockInheritance={(v) =>
          changeLinks(
            dn,
            (t) => setBlockInheritance(t, v),
            `${v ? 'Blocked' : 'Stopped blocking'} inheritance at ${name} in the draft.`,
            'details',
          )
        }
        refresh={onReload}
      />
    )
  }

  /** A folder's right-click menu in the tree (decision 476). */
  function folderMenu(folder: TreeFolder) {
    const canWrite = !!repo.source.write
    const create =
      folder === 'gpos'
        ? { label: 'New…', run: () => setCreating({}), disabled: !canWrite }
        : folder === 'wmi'
          ? { label: 'New…', run: () => setWmiDialog({ kind: 'new' }), disabled: !canWrite }
          : undefined
    return <FolderMenuItems create={create} refresh={onReload} />
  }

  /** A blueprint's right-click menu in the tree (decision 476). */
  function blueprintMenu(name: string) {
    const b = policy?.blueprints.find((x) => x.name === name)
    if (!b) return null
    return <BlueprintMenuItems name={name} importIt={() => setImporting(b)} refresh={onReload} />
  }

  /** A WMI filter's right-click menu in the tree (decision 476). */
  function wmiFilterMenu(definition: string) {
    const w = policy?.wmiFilters.find((x) => x.definition === definition)
    if (!w) return null
    return (
      <WmiFilterMenuItems
        definition={definition}
        guid={w.guid}
        canWrite={!!repo.source.write}
        edit={() => setWmiDialog({ kind: 'edit', filter: w })}
        copyIt={() => setWmiDialog({ kind: 'copy', from: w })}
        refresh={onReload}
      />
    )
  }

  function detail() {
    if (!policy || !current) return null
    switch (current.kind) {
      case 'gpo': {
        const g = policy.gpos.find((x) => x.definition === current.definition)
        return g?.gpo.reference ? (
          <ReferenceView key={g.definition} policy={policy} g={g} go={setSel} plan={plan} />
        ) : g ? (
          <GpoView
            key={g.definition}
            policy={policy}
            g={g}
            go={setSel}
            focus={current.focus}
            add={(start) => setFinding({ start })}
            notes={changeNotes[`gpo:${g.definition}`] ?? []}
            change={(text, note, entry, node) => {
              changeGpo(g, text, note)
              setSel({ kind: 'gpo', definition: g.definition, focus: { entry, node, n: Date.now(), note } })
            }}
            source={repo.source}
            saved={() => query.refetch()}
            text={drafts[g.definition] ?? g.text}
            setText={(t) => setDraft(g.definition, t)}
            rows={g === openGpo ? shownRows : undefined}
            accounts={accounts}
            savedLinks={query.data ? linksOf(query.data, g.definition) : []}
            setLinkFlag={(at, flag, value) =>
              changeLinks(
                at,
                (t) => setLinkFlag(t, g.definition, flag, value),
                flag === 'enabled'
                  ? `${value ? 'Enabled' : 'Disabled'} the link to ${g.gpo.name} at ${scopeName(at)} in the draft.`
                  : `${value ? 'Enforced' : 'Stopped enforcing'} the link to ${g.gpo.name} at ${scopeName(at)} in the draft.`,
                'stay',
              )
            }
            linkBars={linksOf(policy, g.definition).map(({ scope }) => {
              const file = linkFileFor(policy, scope)
              return (
                file && (
                  <LinkDraftBar
                    key={file.path}
                    file={file}
                    setText={(t) => setLinkDraft(file.path, t)}
                    source={repo.source}
                    saved={() => query.refetch()}
                    notes={changeNotes[`links:${file.path}`] ?? []}
                    what={`${scopeName(scope)}'s link order`}
                  />
                )
              )
            })}
          />
        ) : (
          <div className="bg-background mt-2 mr-2 mb-2 flex-1 rounded-xl p-6">
            <Note tone="bad">
              The link names <span className="font-semibold">{current.definition}</span>, but there is no GPO definition
              for it in policy/gpos.
            </Note>
          </div>
        )
      }
      case 'scope': {
        const node = findScope(policy.scopes, current.dn)
        const file = linkFileFor(policy, current.dn)
        return node ? (
          <ScopeView
            key={node.dn}
            policy={policy}
            node={node}
            go={setSel}
            file={file}
            setText={(t) => file && setLinkDraft(file.path, t)}
            source={repo.source}
            saved={() => query.refetch()}
            focus={current.focus}
            notes={(file && changeNotes[`links:${file.path}`]) ?? []}
            record={(note) => file && noteChange(`links:${file.path}`, file.text, file.read, note)}
            watching={watching}
          />
        ) : null
      }
      case 'gpos':
        return <GposView policy={policy} go={setSel} />
      case 'wmi':
        return (
          <WmiView policy={policy} picked={current.definition} canWrite={!!repo.source.write} open={setWmiDialog} />
        )
      case 'blueprints':
        return <BlueprintsView policy={policy} go={setSel} source={repo.source} />
      case 'blueprint': {
        const b = policy.blueprints.find((x) => x.name === current.name)
        return b ? <BlueprintView key={b.name} policy={policy} b={b} go={setSel} repo={repo} /> : null
      }
      case 'problems':
        return <ProblemsView policy={policy} />
      case 'modeling':
        return (
          <ModelingView
            policy={policy}
            modeling={modeling}
            setModeling={setModeling}
            go={setSel}
            examples={exampleModelings}
          />
        )
      case 'drift':
        return <DriftView policy={policy} plan={plan} setPlan={setPlan} go={setSel} examples={examplePlans} />
      case 'propose':
        if (mirror) return null
        return (
          <ProposeView
            policy={policy}
            source={repo.source}
            changes={changes.data}
            reading={changes.isFetching}
            reread={() => void changes.refetch()}
            discarded={(path) => {
              const definitions = (query.data?.gpos ?? []).filter((g) => g.path === path).map((g) => g.definition)
              setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => !definitions.includes(k))))
              setLinkDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => k !== path)))
              void query.refetch()
            }}
            unsaved={draftFiles}
            saveAll={saveAll}
            go={setSel}
          />
        )
    }
  }

  return (
    <WorkingModeContext.Provider value={mirror ? 'mirror' : workingMode}>
      <FolderPathContext.Provider value={folderPath}>
        <div className="bg-canvas flex h-screen flex-col">
          <SuiteBar theme={theme}>
            {/* The folder, and whether Save writes to it, in one chip; the tooltip says what Save does. */}
            <span
              className="flex cursor-default items-center gap-1.5 rounded-md bg-white/15 px-2 py-1 text-sm"
              title={
                repo.source.write
                  ? saveTargetWords(repo.source.name, mirror ? 'mirror' : workingMode)
                  : `${repo.source.name}: read only. The Studio reads this folder and writes nothing.`
              }
            >
              <FolderOpen20Regular className="size-4" />
              {repo.source.name}
              {!repo.source.write && <LockClosed16Regular className="size-3.5" aria-label="Read only" />}
            </span>
            {head && repo.source.write && !folderMode && (
              <span
                className="rounded-md bg-white/15 px-2 py-1 text-sm"
                title="The clone's branch, read when the folder was loaded."
              >
                {branchLabel(head)}
              </span>
            )}
            {folderMode && (
              <ApplyChip
                watching={watching}
                onClick={() =>
                  watcherNeedsAttention(watching.health)
                    ? setShowSetup(true)
                    : domain
                      ? setSel({ kind: 'scope', dn: domain.dn, focus: { note: '', tab: 'details', n: Date.now() } })
                      : setShowApply(true)
                }
              />
            )}
            {showApply && query.data && (
              <WorkingModeDialog settings={query.data.settings} watching={watching} close={() => setShowApply(false)} />
            )}
            {showSetup && (
              <WatcherSetupDialog
                watching={watching}
                settings={query.data?.settings ?? { state: 'missing' }}
                sourceName={repo.source.name}
                close={() => setShowSetup(false)}
              />
            )}
            <div className="flex flex-1 justify-center">
              {policy && (
                <TreeSearch
                  policy={policy}
                  pick={(to, show) => {
                    setSel(to)
                    setReveal({ ...show, n: Date.now() })
                  }}
                />
              )}
            </div>
            {repo.source.write && policy && !policy.empty && (
              <SuiteButton label="New GPO" onClick={() => setCreating({})}>
                <Add20Regular /> New GPO
              </SuiteButton>
            )}
            <SuiteButton label="Read the folder again" onClick={onReload}>
              <ArrowClockwise20Regular />
            </SuiteButton>
            <SuiteButton label="Change folder" onClick={onClose}>
              <FolderOpen24Regular /> Change folder
            </SuiteButton>
          </SuiteBar>
          {mirror && <MirrorPanel last={lastMirror} />}
          {cloneChange && (
            <div role="alert" className="bg-warn-tint text-warn flex items-center gap-3 px-4 py-2 text-sm">
              <span className="flex-1">
                The clone changed outside the Studio ({cloneChange}). Reload to see it; unsaved drafts are lost.
              </span>
              <button type="button" className="rounded border border-current px-3 py-1 font-medium" onClick={onReload}>
                Reload
              </button>
            </div>
          )}
          <div className="bg-pane flex min-h-0 flex-1">
            <nav className="mr-2 flex w-[280px] shrink-0 flex-col">
              <div className="scroll-quiet flex-1 py-3 pl-2">
                {policy && current && (
                  <PolicyTree
                    policy={policy}
                    sel={current}
                    setSel={setSel}
                    reveal={reveal}
                    menus={{
                      gpo: gpoMenu,
                      scope: scopeMenu,
                      folder: folderMenu,
                      blueprint: blueprintMenu,
                      wmiFilter: wmiFilterMenu,
                    }}
                    unsaved={unsaved}
                    modeling={
                      modeling && {
                        count: modeling.report.Gpo.filter((g) => g.Applies).length,
                        bad: modeling.report.Refusal !== null,
                      }
                    }
                    changes={changes.data?.ok ? changes.data.changes.length : undefined}
                    drift={
                      plan && {
                        count: plan.run.Drift.filter((d) => d.Action !== 'Import').length,
                        bad: plan.run.Outcome === 'Refused' || plan.run.Outcome === 'PartialApply',
                      }
                    }
                  />
                )}
              </div>
              <div className="text-muted-foreground px-4 py-2 text-[11px]">
                GPOHammer {gpohammerVersion} · catalog {catalogVersion}
              </div>
            </nav>
            <main className="flex min-w-0 flex-1 flex-col">
              {policy && !policy.empty ? (
                detail()
              ) : (
                <div className="bg-background mt-2 mr-2 mb-2 flex-1 space-y-3 rounded-xl p-6">
                  {query.isPending && <Muted>Reading {repo.source.name}…</Muted>}
                  {query.isError && <Note tone="bad">Could not read the folder: {String(query.error)}</Note>}
                  {policy?.empty && (
                    <Note tone="warn">
                      There is no <span className="font-semibold">policy/</span> folder in {repo.source.name}. Pick the
                      root of a clone of the policy repo.
                    </Note>
                  )}
                </div>
              )}
            </main>
          </div>
          {renaming && policy && (
            <RenameDialog
              policy={policy}
              g={renaming}
              text={drafts[renaming.definition] ?? renaming.text}
              close={() => setRenaming(undefined)}
              renamed={(text) => {
                changeGpo(renaming, text, 'Renamed the GPO in the draft.')
                setRenaming(undefined)
                setSel({
                  kind: 'gpo',
                  definition: renaming.definition,
                  focus: { entry: '$.name', node: 'gpo.details', n: Date.now(), note: 'Renamed the GPO in the draft.' },
                })
              }}
            />
          )}
          {renamingDefinition && policy && (
            <RenameDefinitionDialog
              policy={policy}
              source={repo.source}
              g={renamingDefinition}
              draft={drafts[renamingDefinition.definition]}
              close={() => setRenamingDefinition(undefined)}
              renamed={(definition) => {
                const old = renamingDefinition.definition
                void query.refetch().then(() => {
                  setRenamingDefinition(undefined)
                  setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => k !== old)))
                  setSel({ kind: 'gpo', definition })
                  setReveal({ node: `gpo|${definition}`, open: ['gpos'], n: Date.now() })
                })
              }}
            />
          )}
          {retiring && policy && (
            <RetireGpoDialog
              policy={policy}
              source={repo.source}
              g={retiring}
              draft={drafts[retiring.definition]}
              close={() => setRetiring(undefined)}
              retired={(definition) => {
                void query.refetch().then(() => {
                  setRetiring(undefined)
                  setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => k !== definition)))
                  if (domain) setSel({ kind: 'scope', dn: domain.dn })
                  else setSel({ kind: 'gpos' })
                })
              }}
            />
          )}
          {converting && policy && (
            <ConvertDialog g={converting} policy={policy} source={repo.source} close={() => setConverting(undefined)} />
          )}
          {wmiDialog && policy && repo.source && (
            <WmiFilterDialog
              key={wmiDialog.kind}
              policy={policy}
              source={repo.source}
              mode={wmiDialog}
              close={() => setWmiDialog(undefined)}
              saved={(definition) =>
                void query.refetch().then(() => {
                  setWmiDialog(undefined)
                  setSel({ kind: 'wmi', definition })
                  setReveal({ node: `wmi|${definition}`, open: ['wmi'], n: Date.now() })
                })
              }
            />
          )}
          {importing && policy && (
            <ImportDialog b={importing} policy={policy} source={repo.source} close={() => setImporting(undefined)} />
          )}
          {creating && policy && (
            <NewGpoDialog
              policy={policy}
              source={repo.source}
              from={creating.from}
              at={creating.at && scopeName(creating.at)}
              close={() => setCreating(false)}
              created={(definition) => {
                const at = creating.at
                void query.refetch().then(() => {
                  setCreating(false)
                  if (at) {
                    changeLinks(
                      at,
                      (t) => addLink(t, definition),
                      `Created the GPO and linked it here, last, in the draft.`,
                    )
                    setReveal({ node: `${at}|${definition}`, open: [at], n: Date.now() })
                    return
                  }
                  setSel({ kind: 'gpo', definition })
                  setReveal({ node: `gpo|${definition}`, open: ['gpos'], n: Date.now() })
                })
              }}
            />
          )}
          {linking && policy && (
            <LinkGpoDialog
              policy={policy}
              at={scopeName(linking)}
              linked={new Set(findScope(policy.scopes, linking)?.item?.order.links.map((l) => linkKey(l)))}
              close={() => setLinking(undefined)}
              link={(definition) => {
                changeLinks(
                  linking,
                  (t) => addLink(t, definition),
                  `Linked ${gpoName(definition)} here, last, in the draft.`,
                )
                setLinking(undefined)
                setReveal({ node: `${linking}|${definition}`, open: [linking], n: Date.now() })
              }}
            />
          )}
          {finding && policy && (
            <SettingsSearch
              close={() => setFinding(undefined)}
              start={finding.start}
              source={repo}
              accounts={accounts}
              gpo={
                openGpo && {
                  g: openGpo,
                  rows: shownRows,
                  text: openText!,
                }
              }
              go={({ entry: e }) => {
                if (!openGpo) return
                setSel({
                  kind: 'gpo',
                  definition: openGpo.definition,
                  focus: { entry: e.id, node: e.node, n: Date.now() },
                })
                setFinding(undefined)
              }}
              edit={({ entry: e }, text, note, item) => {
                if (!openGpo) return
                changeGpo(openGpo, text, note ?? 'Changed a setting in the draft.')
                setSel({
                  kind: 'gpo',
                  definition: openGpo.definition,
                  focus: { entry: e.id, node: e.node, n: Date.now(), note, item },
                })
                setFinding(undefined)
              }}
            />
          )}
        </div>
      </FolderPathContext.Provider>
    </WorkingModeContext.Provider>
  )
}
