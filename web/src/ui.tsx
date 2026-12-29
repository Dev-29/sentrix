// What the pages have in common.
import { type FormEvent, type ReactNode, createContext, useCallback, useContext, useEffect, useState } from 'react'
import { ApiError, type Role, type Session, get } from './api'
import { Link } from './router'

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

export function useTitle(title: string) {
  useEffect(() => {
    document.title = `${title} · Sentrix`
  }, [title])
}

// useData loads something, and again every few milliseconds while the page can be
// seen. It keeps old data while newer data loads or fails to.
export function useData<T>(path: string, every = 0): { data: T | undefined; error: ApiError | undefined; reload: () => void } {
  const [state, setState] = useState<{ path: string; data?: T; error?: ApiError }>({ path: '' })
  const [turn, setTurn] = useState(0)
  const reload = useCallback(() => setTurn((n) => n + 1), [])
  useEffect(() => {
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
  const current = state.path === path ? state : { data: undefined, error: undefined }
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

// Text shows text from a log. React never takes it for HTML. Hidden characters show
// as codes, because they can disguise what a line says.
export function Text({ children }: { children: string }) {
  const parts: ReactNode[] = []
  let end = 0
  for (const match of children.matchAll(hidden)) {
    parts.push(children.slice(end, match.index))
    const code = (match[0].codePointAt(0) ?? 0).toString(16)
    parts.push(
      <span className="code" key={match.index}>
        {code.length <= 2 ? `\\x${code.padStart(2, '0')}` : `\\u{${code}}`}
      </span>,
    )
    end = match.index + match[0].length
  }
  parts.push(children.slice(end))
  return <>{parts}</>
}

export function formatTime(time: string): string {
  const date = new Date(time)
  return Number.isNaN(date.getTime()) ? time : date.toISOString().replace('T', ' ').slice(0, 19)
}

export function age(time: string): string {
  const seconds = Math.round((Date.now() - new Date(time).getTime()) / 1000)
  const [n, unit] = duration(Math.abs(seconds))
  const text = `${n} ${unit}`
  return seconds < 0 ? `in ${text}` : `${text} ago`
}

export function duration(seconds: number): [number, string] {
  if (seconds < 120) return [seconds, 's']
  if (seconds < 7200) return [Math.round(seconds / 60), 'min']
  if (seconds < 172_800) return [Math.round(seconds / 3600), 'h']
  return [Math.round(seconds / 86_400), 'days']
}

// Time shows a time in UTC, like the logs, and how long ago that was.
export function Time({ at, short = false }: { at: string | undefined; short?: boolean }) {
  if (!at) return <span className="quiet">never</span>
  return (
    <time dateTime={at} title={`${formatTime(at)} UTC`}>
      {short ? age(at) : formatTime(at)}
    </time>
  )
}

export const levels = ['critical', 'high', 'medium', 'low', 'informational']

export function Level({ level }: { level: string }) {
  return <span className={`level level-${levels.includes(level) ? level : 'low'}`}>{level}</span>
}

export function State({ state, tone = 'plain' }: { state: string; tone?: 'good' | 'bad' | 'plain' }) {
  return <span className={`state state-${tone}`}>{state}</span>
}

export function Failure({ error }: { error: ApiError | undefined }) {
  return error ? (
    <p className="failure" role="alert">
      {error.message}
    </p>
  ) : null
}

export function Loading({ error }: { error?: ApiError | undefined }) {
  return error ? <Failure error={error} /> : <p className="quiet loading">Loading…</p>
}

export function Page({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  useTitle(title)
  return (
    <main>
      <header className="page-head">
        <h1>
          <Text>{title}</Text>
        </h1>
        {actions}
      </header>
      {children}
    </main>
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
      <button type="button" disabled={busy} onClick={() => setAsking(true)}>
        {label}
      </button>
    )
  }
  return (
    <span className="confirm">
      {question}
      <button
        type="button"
        className="danger"
        disabled={busy}
        onClick={() => {
          setAsking(false)
          action()
        }}
      >
        {label}
      </button>
      <button type="button" onClick={() => setAsking(false)}>
        Cancel
      </button>
    </span>
  )
}

// Secret shows something that is only shown once.
export function Secret({ label, value }: { label: string; value: string }) {
  return (
    <div className="secret">
      <span>{label}</span>
      <code>{value}</code>
      <button type="button" onClick={() => void navigator.clipboard.writeText(value)}>
        Copy
      </button>
    </div>
  )
}

export function RuleLink({ id, title }: { id: string; title: string }) {
  return (
    <Link to={`/rules/${encodeURIComponent(id)}`}>
      <Text>{title}</Text>
    </Link>
  )
}
