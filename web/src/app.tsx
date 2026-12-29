import { useCallback, useEffect, useState } from 'react'
import { ApiError, type Session, get, onSessionChange, post } from './api'
import { AccountPage } from './pages/account'
import { AgentsPage } from './pages/agents'
import { AlertPage } from './pages/alert'
import { AlertsPage } from './pages/alerts'
import { AuditPage } from './pages/audit'
import { HealthPage } from './pages/health'
import { Login, Setup } from './pages/login'
import { RulePage, RulesPage } from './pages/rules'
import { SearchPage } from './pages/search'
import { UsersPage } from './pages/users'
import { Link, navigate, useLocation } from './router'
import { Failure, Page, SessionContext, useMay } from './ui'

export function App() {
  // undefined: not known yet. null: nobody is logged in.
  const [session, setSession] = useState<Session | null>()
  const [error, setError] = useState<ApiError>()
  const load = useCallback(() => {
    get<Session>('/api/session').then(
      (s) => {
        setSession(s)
        setError(undefined)
      },
      (e: unknown) => {
        if (e instanceof ApiError && e.status === 401) setSession(null)
        else setError(e instanceof ApiError ? e : new ApiError(0, String(e)))
      },
    )
  }, [])
  useEffect(() => {
    onSessionChange(() => setSession((old) => (old ? undefined : old)))
  }, [])
  useEffect(() => {
    if (session === undefined) load()
  }, [session, load])

  if (session === undefined) return <div className="door">{error ? <Failure error={error} /> : null}</div>
  if (session === null) return <Login done={setSession} />
  return (
    <SessionContext value={session}>
      {session.ready ? <Site logout={() => setSession(null)} changed={load} /> : <Setup changed={load} logout={() => setSession(null)} />}
    </SessionContext>
  )
}

function Site({ logout, changed }: { logout: () => void; changed: () => void }) {
  const location = useLocation()
  const isAdmin = useMay('admin')
  return (
    <>
      <nav className="bar" aria-label="Main">
        <span className="brand">Sentrix</span>
        <NavLink to="/alerts" path={location.pathname} label="Alerts" />
        <NavLink to="/search" path={location.pathname} label="Search" />
        <NavLink to="/rules" path={location.pathname} label="Rules" />
        <NavLink to="/agents" path={location.pathname} label="Agents" />
        <NavLink to="/health" path={location.pathname} label="Health" />
        {isAdmin && <NavLink to="/users" path={location.pathname} label="Users" />}
        {isAdmin && <NavLink to="/audit" path={location.pathname} label="Audit log" />}
        <span className="spacer" />
        <span className="quiet">Times in UTC</span>
        <AccountLink path={location.pathname} />
        <button type="button" onClick={() => void post('/api/logout').finally(logout)}>
          Log out
        </button>
      </nav>
      <CurrentPage location={location} changed={changed} />
    </>
  )
}

function AccountLink({ path }: { path: string }) {
  return <NavLink to="/account" path={path} label="Account" />
}

function NavLink({ to, path, label }: { to: `/${string}`; path: string; label: string }) {
  const here = path === to || path.startsWith(`${to}/`)
  return (
    <Link to={to} aria-current={here ? 'page' : undefined}>
      {label}
    </Link>
  )
}

function CurrentPage({ location, changed }: { location: URL; changed: () => void }) {
  const [, name = '', id = '', rest] = location.pathname.split('/')
  const isAdmin = useMay('admin')
  useEffect(() => {
    if (name === '') navigate('/alerts')
  }, [name])
  if (rest === undefined) {
    if (name === '') return null
    if (name === 'alerts' && /^\d+$/.test(id)) return <AlertPage key={id} id={id} />
    if (name === 'rules' && id) return <RulePage key={id} id={id} />
    if (!id) {
      if (name === 'alerts') return <AlertsPage location={location} />
      if (name === 'search') return <SearchPage key={location.search} location={location} />
      if (name === 'rules') return <RulesPage />
      if (name === 'agents') return <AgentsPage />
      if (name === 'health') return <HealthPage />
      if (name === 'account') return <AccountPage changed={changed} />
      if (name === 'users' && isAdmin) return <UsersPage />
      if (name === 'audit' && isAdmin) return <AuditPage location={location} />
    }
  }
  return (
    <Page title="Not found">
      <p>
        There is no such page, or your role doesn't include it. <Link to="/alerts">Go to the alerts</Link>
      </p>
    </Page>
  )
}
