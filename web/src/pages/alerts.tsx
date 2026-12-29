import type { Alert } from '../api'
import { Link, navigate, useLocation, withParams } from '../router'
import { Failure, Level, Loading, Page, State, Text, Time, levels, useData } from '../ui'

const views: { name: string; label: string; status: string }[] = [
  { name: '', label: 'Open', status: 'new,investigating' },
  { name: 'new', label: 'New', status: 'new' },
  { name: 'investigating', label: 'Investigating', status: 'investigating' },
  { name: 'closed', label: 'Closed', status: 'closed' },
  { name: 'suppressed', label: 'Suppressed', status: 'suppressed' },
]

export function AlertsPage({ location }: { location: URL }) {
  const params = location.searchParams
  const view = views.find((v) => v.name === (params.get('view') ?? '')) ?? views[0]
  const request = new URLSearchParams({ status: view?.status ?? '' })
  for (const name of ['level', 'rule', 'sort', 'after']) {
    const value = params.get(name)
    if (value) request.set(name, value)
  }
  const { data, error } = useData<{ alerts: Alert[]; next?: string }>(`/api/alerts?${request.toString()}`, 15_000)
  return (
    <Page title="Alerts">
      <div className="toolbar">
        <div className="tabs">
          {views.map((v) => (
            <Link key={v.name} to={withParams(location, { view: v.name, after: '' })} aria-current={v === view ? 'true' : undefined}>
              {v.label}
            </Link>
          ))}
        </div>
        <label>
          Level{' '}
          <select value={params.get('level') ?? ''} onChange={(e) => navigate(withParams(location, { level: e.target.value, after: '' }))}>
            <option value="">all</option>
            {levels.map((l) => (
              <option key={l}>{l}</option>
            ))}
          </select>
        </label>
        <label>
          Order{' '}
          <select value={params.get('sort') ?? ''} onChange={(e) => navigate(withParams(location, { sort: e.target.value, after: '' }))}>
            <option value="">newest first</option>
            <option value="risk">highest risk first</option>
          </select>
        </label>
        {params.get('rule') && <Link to={withParams(location, { rule: '', after: '' })}>Show the alerts of all rules</Link>}
      </div>
      {data && <Failure error={error} />}
      {data ? <AlertTable alerts={data.alerts} /> : <Loading error={error} />}
      <Pages next={data?.next ?? ''} />
    </Page>
  )
}

function Pages({ next }: { next: string }) {
  const location = useLocation()
  return (
    <div className="pages">
      {location.searchParams.get('after') && <Link to={withParams(location, { after: '' })}>Back to the start</Link>}
      {next && <Link to={withParams(location, { after: next })}>Next page</Link>}
    </div>
  )
}

export function AlertTable({ alerts }: { alerts: Alert[] }) {
  if (alerts.length === 0) return <p className="empty">No alerts here.</p>
  return (
    <div className="scroll">
      <table className="alerts">
        <thead>
          <tr>
            <th className="number">Risk</th>
            <th>Level</th>
            <th>Alert</th>
            <th>Status</th>
            <th className="number">Events</th>
            <th>Last event</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.id}>
              <td className="number risk">{a.risk_score}</td>
              <td>
                <Level level={a.level} />
              </td>
              <td className="wide">
                <Link to={`/alerts/${a.id}`} className="title">
                  <Text>{a.title}</Text>
                </Link>
                <div className="group">
                  {a.group.map((g) => (
                    <span key={g.field}>
                      {g.field} <b>{g.value ? <Text>{g.value}</Text> : '(none)'}</b>
                    </span>
                  ))}
                  {a.detail && <Text>{a.detail}</Text>}
                </div>
              </td>
              <td>
                <AlertStatus alert={a} />
              </td>
              <td className="number">
                {a.events}
                {a.more_events && '+'}
              </td>
              <td className="time">
                <Time at={a.last_event_at} short />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function AlertStatus({ alert }: { alert: Alert }) {
  const reason = alert.close_reason ? `: ${alert.close_reason.replace('_', ' ')}` : ''
  return <State state={alert.status + reason} tone={alert.status === 'new' ? 'bad' : 'plain'} />
}
