import { Globe, Siren } from 'lucide-react'
import { useState, useSyncExternalStore } from 'react'
import { type Alert, type AlertDetail, type Evidence, type Overview, type RuleDetail, post } from '../api'
import { stages, stagesOf } from '../attack'
import { AlertTimeline } from '../charts'
import { Queue, facts, reasons } from '../queue'
import { Link, navigate, replace, withParams } from '../router'
import { oneLine, tellStory } from '../story'
import { day, now, shortTime } from '../time'
import { Age, Failure, LevelPill, Loading, Page, Panel, Pivot, Ring, RuleLink, Text, Tile, capital, count, levelClass, levels, useAction, useData, useMay, useSite } from '../ui'

const views: { name: string; label: string; status: string }[] = [
  { name: '', label: 'Open', status: 'new,investigating' },
  { name: 'new', label: 'New', status: 'new' },
  { name: 'investigating', label: 'Investigating', status: 'investigating' },
  { name: 'closed', label: 'Closed', status: 'closed' },
  { name: 'suppressed', label: 'Suppressed', status: 'suppressed' },
]

// Next to the list there is only room for an alert in a wide window.
const wide = window.matchMedia('(min-width: 1181px)')

function onWide(changed: () => void) {
  wide.addEventListener('change', changed)
  return () => wide.removeEventListener('change', changed)
}

export function AlertsPage({ location }: { location: URL }) {
  const params = location.searchParams
  const { status } = useSite()
  const view = views.find((v) => v.name === (params.get('view') ?? '')) ?? views[0]
  const request = new URLSearchParams({ status: view?.status ?? '' })
  for (const name of ['level', 'rule', 'host', 'sort', 'after']) {
    const value = params.get(name)
    if (value) request.set(name, value)
  }
  const { data, error, reload } = useData<{ alerts: Alert[]; next?: string }>(`/api/alerts?${request.toString()}`, 15_000)
  const raised = useData<Overview>('/api/overview?range=24h', 30_000)
  const isWide = useSyncExternalStore(onWide, () => wide.matches)
  const shown = isWide ? (data?.alerts.find((a) => String(a.id) === params.get('show')) ?? data?.alerts[0]) : undefined
  const recent = raised.data?.raised.filter((a) => a.open && Date.parse(a.created_at) >= now() - day)
  const onlyRule = params.get('rule')
  return (
    <Page title="Alerts" statement={status && <Statement open={status.open} fresh={status.new} />}>
      <div className="grid">
        <Panel className="s12">
          <figure className="timeline">
            <figcaption>{recent?.length === 0 ? 'No open alert is from the last 24 hours.' : 'Open alerts in the last 24 hours. Taller means more risk.'}</figcaption>
            {recent ? <AlertTimeline alerts={recent} /> : <Loading error={raised.error} />}
          </figure>
        </Panel>
        <Panel className={shown ? 's8' : 's12'}>
          <div className="toolbar tight">
            <div className="tabs">
              {views.map((v) => (
                <Link key={v.name} to={withParams(location, { view: v.name, after: '', show: '' })} aria-current={v === view ? 'true' : undefined}>
                  {v.label}
                </Link>
              ))}
            </div>
            <span className="push" />
            <select aria-label="Level" value={params.get('level') ?? ''} onChange={(e) => navigate(withParams(location, { level: e.target.value, after: '', show: '' }))}>
              <option value="">All levels</option>
              {levels.map((l) => (
                <option key={l} value={l}>
                  {capital(l)}
                </option>
              ))}
            </select>
            <select aria-label="Order" value={params.get('sort') ?? ''} onChange={(e) => navigate(withParams(location, { sort: e.target.value, after: '', show: '' }))}>
              <option value="">Newest first</option>
              <option value="risk">Highest risk first</option>
            </select>
          </div>
          {(onlyRule || params.get('host')) && (
            <p className="note only">
              {onlyRule ? 'Only the alerts of one rule.' : <>Only the alerts on <Text>{params.get('host') ?? ''}</Text>.</>}{' '}
              <Link to={withParams(location, { rule: '', host: '', after: '', show: '' })}>Show all</Link>
            </p>
          )}
          {data && <Failure error={error} />}
          {data ? (
            <>
              {data.alerts.length === 0 && <p className="empty">No alerts here.</p>}
              <Queue
                alerts={data.alerts}
                selected={shown?.id}
                onSelect={(id) => (isWide ? replace(withParams(location, { show: String(id) })) : navigate(`/alerts/${id}`))}
              />
            </>
          ) : (
            <Loading error={error} />
          )}
          <div className="pages">
            {params.get('after') && <Link to={withParams(location, { after: '', show: '' })}>Back to the start</Link>}
            {data?.next && <Link to={withParams(location, { after: data.next, show: '' })}>Next page</Link>}
          </div>
        </Panel>
        {shown && (
          <div className="s4 beside">
            <Preview key={shown.id} alert={shown} changed={reload} />
          </div>
        )}
      </div>
    </Page>
  )
}

function Statement({ open, fresh }: { open: number; fresh: number }) {
  if (open === 0) return <>None is open.</>
  const some = open === 1 ? '1 is open.' : `${count(open)} are open.`
  if (fresh === 0) return <>{some} Someone is looking at {open === 1 ? 'it' : 'each of them'}.</>
  if (fresh === open) return <>{some} Nobody has looked at {open === 1 ? 'it' : 'them'} yet.</>
  return (
    <>
      {some} Nobody has looked at {count(fresh)} of them yet.
    </>
  )
}

const labels: Record<string, string> = { 'user.name': 'User', 'host.name': 'Host', 'source.ip': 'From', source_type: 'Source' }

function Preview({ alert, changed }: { alert: Alert; changed: () => void }) {
  const evidence = useData<{ events: Evidence[] }>(alert.events > 0 ? `/api/alerts/${alert.id}/events` : undefined)
  const rule = useData<RuleDetail>(`/api/rules/${encodeURIComponent(alert.rule_id)}`)
  const events = evidence.data?.events ?? []
  const known = alert.events === 0 || evidence.data
  return (
    <Panel title={`Alert ${alert.id}`} side={<Link to={`/alerts/${alert.id}`}>Open full page</Link>}>
      <div className="row wide-gap">
        <Ring big risk={alert.risk_score} level={alert.level} />
        <div>
          <LevelPill level={alert.level} />
          <p className="note">
            Raised <Age at={alert.created_at} />
          </p>
        </div>
      </div>
      {known ? <p className="statement prev">{tellStory(alert, events).sentence}</p> : <Loading error={evidence.error} />}
      <dl className="kv">
        {facts(alert).map((f) => (
          <div key={f.field}>
            <dt>{labels[f.field] ?? f.field}</dt>
            <dd>
              <Pivot field={f.field} value={f.value} />
            </dd>
          </div>
        ))}
        {rule.data && stagesOf(rule.data.tags).length > 0 && (
          <div>
            <dt>Stage</dt>
            <dd>
              {stagesOf(rule.data.tags)
                .map((s) => stages[s])
                .join(', ')}
            </dd>
          </div>
        )}
        <div>
          <dt>Rule</dt>
          <dd>
            <RuleLink id={alert.rule_id} title={alert.title} />
          </dd>
        </div>
      </dl>
      <Next alert={alert} events={events} />
      <Work alert={alert} changed={changed} />
    </Panel>
  )
}

// Next shows what came after the first event: the last event of this alert, and later
// alerts on the same host.
function Next({ alert, events }: { alert: Alert; events: Evidence[] }) {
  const host = alert.group.find((g) => g.field === 'host.name')?.value
  const { data } = useData<{ alerts: Alert[] }>(host ? `/api/alerts?${new URLSearchParams({ status: 'new,investigating,closed', host }).toString()}` : undefined)
  const later = (data?.alerts ?? []).filter((a) => a.created_at > alert.created_at).toReversed()
  const last = events.length > 1 ? events.at(-1) : undefined
  if (!last && later.length === 0) return null
  return (
    <>
      <h3>What happened next</h3>
      <ul className="rail">
        {last && (
          <li>
            <Tile icon={Globe} tone={levelClass(alert.level)} />
            <div>
              <p>
                Event {events.length} of this alert{' '}
                <code className="clip">
                  <Text>{last.event ? oneLine(last.event) : ''}</Text>
                </code>
              </p>
            </div>
            <time>{shortTime(last.time)}</time>
          </li>
        )}
        {later.slice(0, 3).map((a) => (
          <li key={a.id}>
            <Tile icon={Siren} tone={levelClass(a.level)} />
            <div>
              <p>
                <Link to={`/alerts/${a.id}`}>
                  <Text>{a.title}</Text>
                </Link>{' '}
                on this host
              </p>
            </div>
            <time>{shortTime(a.created_at)}</time>
          </li>
        ))}
      </ul>
      {later.length > 3 && <p className="note foot">and {later.length - 3} more alerts</p>}
    </>
  )
}

// Work has the next step of an investigation. An alert can only be closed by someone
// who has started to investigate it.
export function Work({ alert, changed }: { alert: Alert | AlertDetail; changed: () => void }) {
  const mayChange = useMay('analyst')
  const { reload } = useSite()
  const [reason, setReason] = useState('')
  const [comment, setComment] = useState('')
  const { busy, error, run } = useAction()
  if (!mayChange || (alert.status !== 'new' && alert.status !== 'investigating')) return null
  const send = (action: string, body?: unknown) => {
    void run(async () => {
      await post(`/api/alerts/${alert.id}/${action}`, body)
      changed()
      reload()
    })
  }
  return (
    <div className="work">
      {alert.status === 'new' ? (
        <button type="button" className="button primary" disabled={busy} onClick={() => send('investigate')}>
          Start investigating
        </button>
      ) : (
        <form
          className="actions"
          onSubmit={(e) => {
            e.preventDefault()
            send('close', { reason, comment })
          }}
        >
          <label>
            Close as{' '}
            <select value={reason} onChange={(e) => setReason(e.target.value)} required>
              <option value="">Choose…</option>
              {Object.entries(reasons).map(([key, name]) => (
                <option key={key} value={key}>
                  {capital(name.replace('a ', ''))}
                </option>
              ))}
            </select>
          </label>
          {reason && <input className="comment" aria-label="Comment" placeholder="Why? (optional)" value={comment} onChange={(e) => setComment(e.target.value)} />}
          <button type="submit" className="button primary" disabled={busy}>
            Close alert
          </button>
        </form>
      )}
      <Failure error={error} />
    </div>
  )
}
