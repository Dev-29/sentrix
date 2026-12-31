// What the pages have in common.
import type { LucideIcon } from 'lucide-react'
import { type FormEvent, type ReactNode, createContext, useCallback, useContext, useEffect, useState } from 'react'
import { ApiError, type FieldInfo, type Role, type Session, type Status, get } from './api'
import { everythingWith } from './query'
import { Link } from './router'
import { age, fullTime } from './time'

const roles: Role[] = ['viewer', 'analyst', 'admin']

export const SessionContext = createContext<Session | null>(null)

export function useSession(): Session {
  const session = useContext(SessionContext)
  if (!session) throw new Error('there is no session')
  return session
}

// useMay reports whether the user has a role. It only hides what wouldn't work: the
// server decides.
export function useMay(needed: Role): boolean {
  return roles.indexOf(useSession().role) >= roles.indexOf(needed)
}

// What every page can use: how much there is to do, and the fields of an event.
export interface SiteData {
  status: Status | undefined
  reload: () => void
  fields: FieldInfo[]
}

export const SiteContext = createContext<SiteData>({ status: undefined, reload: () => {}, fields: [] })

export function useSite(): SiteData {
  return useContext(SiteContext)
}

export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} · Sentrix`
  }, [title])
}

// useData loads something, and again every few milliseconds while the page can be
// seen. It keeps old data while newer data loads or fails to. Without a path it waits.
export function useData<T>(path: string | undefined, every = 0): { data: T | undefined; error: ApiError | undefined; reload: () => void } {
  const [state, setState] = useState<{ path?: string; data?: T; error?: ApiError }>({})
  const [turn, setTurn] = useState(0)
  const reload = useCallback(() => setTurn((n) => n + 1), [])
  useEffect(() => {
    if (path === undefined) return undefined
    const controller = new AbortController()
    get<T>(path, controller.signal).then(
      (data) => setState({ path, data }),
      (error: unknown) => {
        if (controller.signal.aborted) return
        setState((old) => ({ ...(old.path === path ? old : { path }), error: asError(error) }))
      },
    )
    return () => controller.abort()
  }, [path, turn])
  useEffect(() => {
    if (!every) return undefined
    const timer = setInterval(() => {
      if (!document.hidden) reload()
    }, every)
    return () => clearInterval(timer)
  }, [every, reload])
  const current = state.path === path ? state : {}
  return { data: current.data, error: current.error, reload }
}

function asError(error: unknown): ApiError {
  return error instanceof ApiError ? error : new ApiError(0, String(error))
}

// useAction runs one change at a time and keeps its error.
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError>()
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true)
    setError(undefined)
    try {
      await action()
    } catch (e) {
      setError(asError(e))
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}

// Characters that can't be seen, or that change how the text around them looks.
// oxlint-disable-next-line no-control-regex
const hidden = /[\p{C}\p{Zl}\p{Zp}]|[^\P{Zs} ]/gu

function code(character: string): string {
  const number = (character.codePointAt(0) ?? 0).toString(16)
  return number.length <= 2 ? `\\x${number.padStart(2, '0')}` : `\\u{${number}}`
}

// Text shows text from a log. React never takes it for HTML. Hidden characters show
// as codes, because they can disguise what a line says.
export function Text({ children }: { children: string }) {
  const parts: ReactNode[] = []
  let end = 0
  for (const match of children.matchAll(hidden)) {
    parts.push(children.slice(end, match.index))
    parts.push(
      <span className="code" key={match.index}>
        {code(match[0])}
      </span>,
    )
    end = match.index + match[0].length
  }
  parts.push(children.slice(end))
  return <>{parts}</>
}

// visible does the same as Text where only plain text can be, such as in a tooltip.
export function visible(text: string): string {
  return text.replaceAll(hidden, code)
}

const number = new Intl.NumberFormat('en')

export function count(n: number): string {
  return number.format(n)
}

// many returns a number with its noun, such as "2 alerts".
export function many(n: number, one: string, more = `${one}s`): string {
  return `${count(n)} ${n === 1 ? one : more}`
}

export function capital(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1)
}

// Age shows how long ago something was, and the time in a tooltip.
export function Age({ at }: { at: string | undefined }) {
  if (!at) return <>never</>
  return (
    <span className="age" title={`${fullTime(at)} UTC`}>
      {age(at)}
    </span>
  )
}

export type Tone = 'critical' | 'high' | 'medium' | 'low' | 'ok' | 'accent' | ''

export const levels = ['critical', 'high', 'medium', 'low', 'informational']

// A level comes from a rule, so it is only used as a class if it is known.
export function levelClass(level: string): string {
  return levels.includes(level) ? level : 'informational'
}

export function Icon({ of: Shape }: { of: LucideIcon }) {
  return <Shape className="icon" aria-hidden="true" />
}

export function Tile({ icon, tone = '' }: { icon: LucideIcon; tone?: string | undefined }) {
  return (
    <span className={`tile ${tone}`}>
      <Icon of={icon} />
    </span>
  )
}

export function Pill({ tone = '', icon, children }: { tone?: string; icon?: LucideIcon; children: ReactNode }) {
  return (
    <span className={`pill ${tone}`}>
      {icon && <Icon of={icon} />}
      {children}
    </span>
  )
}

export function LevelPill({ level }: { level: string }) {
  return <Pill tone={levelClass(level)}>{capital(level)}</Pill>
}

// Severity shows a level as bars, so that it doesn't depend on the colour alone.
export function Severity({ level }: { level: string }) {
  const on = 4 - levels.indexOf(levelClass(level))
  return (
    <span className={`severity ${levelClass(level)}`}>
      <svg width="18" height="12" viewBox="0 0 18 12" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <rect key={n} className={n > on ? 'off' : undefined} x={5 * n - 5} y={12 - 3 * n} width="3" height={3 * n} rx="1" />
        ))}
      </svg>
      {capital(level)}
    </span>
  )
}

export function Ring({ risk, level, big = false }: { risk: number; level: string; big?: boolean }) {
  return (
    <span className={`ring ${levelClass(level)}${big ? ' big' : ''}`} title={`Risk ${risk} of 100`}>
      <svg viewBox="0 0 44 44" aria-hidden="true">
        <circle cx="22" cy="22" r="19" />
        <circle className="arc" cx="22" cy="22" r="19" pathLength="100" strokeDasharray={`${risk} 100`} />
      </svg>
      {risk}
    </span>
  )
}

export function Failure({ error }: { error: ApiError | undefined }) {
  return error ? (
    <p className="failure" role="alert">
      {error.message}
    </p>
  ) : null
}

export function Loading({ error }: { error?: ApiError | undefined }) {
  return error ? <Failure error={error} /> : <p className="note loading">Loading…</p>
}

export function Page({ title, statement, actions, children }: { title: string; statement?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useTitle(title)
  return (
    <main>
      <header className="page">
        <div>
          <h1>
            <Text>{title}</Text>
          </h1>
          {statement && <p className="statement">{statement}</p>}
        </div>
        {actions}
      </header>
      {children}
    </main>
  )
}

export function Panel({ title, side, className = '', children }: { title?: ReactNode; side?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <section className={`panel ${className}`}>
      {title && (
        <header>
          <h2>{title}</h2>
          {side}
        </header>
      )}
      {children}
    </section>
  )
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div className="field">
      <label>
        <span>{label}</span>
        {children}
      </label>
      {hint && <small>{hint}</small>}
    </div>
  )
}

export function onSubmit(action: () => void) {
  return (event: FormEvent) => {
    event.preventDefault()
    action()
  }
}

// Confirm asks before it does something that can't be undone.
export function Confirm({ label, question, action, busy }: { label: string; question: string; action: () => void; busy: boolean }) {
  const [asking, setAsking] = useState(false)
  if (!asking) {
    return (
      <button type="button" className="button danger" disabled={busy} onClick={() => setAsking(true)}>
        {label}
      </button>
    )
  }
  return (
    <span className="confirm">
      <span>{question}</span>
      <button
        type="button"
        className="button danger"
        disabled={busy}
        onClick={() => {
          setAsking(false)
          action()
        }}
      >
        {label}
      </button>
      <button type="button" className="button" onClick={() => setAsking(false)}>
        Cancel
      </button>
    </span>
  )
}

// Secret shows something that is only shown once.
export function Secret({ label, value }: { label: string; value: string }) {
  return (
    <div className="secret">
      <span className="k">{label}</span>
      <code>{value}</code>
      <button type="button" className="button" onClick={() => void navigator.clipboard.writeText(value)}>
        Copy
      </button>
    </div>
  )
}

export function RuleLink({ id, title }: { id: string; title: string }) {
  return (
    <Link className="title" to={`/rules/${encodeURIComponent(id)}`}>
      <Text>{title}</Text>
    </Link>
  )
}

const maxPivot = 300 // characters; a search for more than 1,000 bytes isn't allowed

// Pivot shows a value from a log and leads to all recent events with it.
export function Pivot({ field, value, children }: { field: string; value: string; children?: ReactNode }) {
  if (value.length > maxPivot) return <code>{children ?? <Text>{value}</Text>}</code>
  return (
    <Link className="pivot" to={everythingWith(field, value)} title="Find all events with this value">
      {children ?? <Text>{value}</Text>}
    </Link>
  )
}

export function Avatar({ name, large = false }: { name: string; large?: boolean }) {
  return (
    <span className={large ? 'avatar large' : 'avatar'} aria-hidden="true">
      {name.slice(0, 2)}
    </span>
  )
}
