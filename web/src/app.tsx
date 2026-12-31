import { useCallback, useEffect, useMemo, useState } from 'react'
import { ApiError, type FieldInfo, type Session, type Status, get, onSessionChange } from './api'
import { AccountPage } from './pages/account'
import { AgentsPage } from './pages/agents'
import { AlertPage } from './pages/alert'
import { AlertsPage } from './pages/alerts'
import { AuditPage } from './pages/audit'
import { HealthPage } from './pages/health'
import { Login, Setup } from './pages/login'
import { OverviewPage } from './pages/overview'
import { RulePage, RulesPage } from './pages/rules'
import { SearchPage } from './pages/search'
import { UsersPage } from './pages/users'
import { Link, replace, useLocation } from './router'
import { Sidebar, TopBar } from './shell'
import { setServerTime } from './time'
import { Failure, Page, SessionContext, SiteContext, useData, useMay } from './ui'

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

  if (session === undefined) return <div className="login">{error ? <Failure error={error} /> : null}</div>
  if (session === null) return <Login done={setSession} />
  return (
    <SessionContext value={session}>
      {session.ready ? <Site logout={() => setSession(null)} changed={load} /> : <Setup changed={load} logout={() => setSession(null)} />}
    </SessionContext>
  )
}

function Site({ logout, changed }: { logout: () => void; changed: () => void }) {
  const location = useLocation()
  const { data: status, reload } = useData<Status>('/api/status', 15_000)
  const fields = useData<{ fields: FieldInfo[] }>('/api/fields').data?.fields
  useEffect(() => {
    if (status) setServerTime(status.now)
  }, [status])
  const site = useMemo(() => ({ status, reload, fields: fields ?? [] }), [status, reload, fields])
  return (
    <SiteContext value={site}>
      <div className="app">
        <Sidebar path={location.pathname} logout={logout} />
        <div className="stage">
          <TopBar />
          <CurrentPage location={location} changed={changed} logout={logout} />
        </div>
      </div>
    </SiteContext>
  )
}

function CurrentPage({ location, changed, logout }: { location: URL; changed: () => void; logout: () => void }) {
  const [, name = '', id = '', rest] = location.pathname.split('/')
  const isAdmin = useMay('admin')
  useEffect(() => {
    if (name === '') replace('/overview')
  }, [name])
  if (rest === undefined) {
    if (name === '') return null
    if (name === 'alerts' && /^\d+$/.test(id)) return <AlertPage key={id} id={id} />
    if (name === 'rules' && id) return <RulePage key={id} id={id} />
    if (!id) {
      if (name === 'overview') return <OverviewPage location={location} />
      if (name === 'alerts') return <AlertsPage location={location} />
      if (name === 'search') return <SearchPage key={location.search} location={location} />
      if (name === 'rules') return <RulesPage />
      if (name === 'agents') return <AgentsPage />
      if (name === 'health') return <HealthPage />
      if (name === 'account') return <AccountPage changed={changed} logout={logout} />
      if (name === 'users' && isAdmin) return <UsersPage />
      if (name === 'audit' && isAdmin) return <AuditPage location={location} />
    }
  }
  return (
    <Page title="Not found">
      <p>
        There is no such page, or your role doesn't include it. <Link to="/overview">Go to the overview</Link>
      </p>
    </Page>
  )
}
