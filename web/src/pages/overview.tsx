import type { ReactNode } from 'react'
import type { Activity, Agent, Alert, Overview, Risk, RuleInList, Steps } from '../api'
import { Bar, Columns, Key, byHost } from '../charts'
import { Coverage } from '../coverage'
import { Queue } from '../queue'
import { Link, navigate, withParams } from '../router'
import { Age, Failure, Loading, Page, Panel, Pill, Ring, Severity, Text, count, many, useData, useSite } from '../ui'

const ranges: Record<string, { label: string; step: string }> = {
  '1h': { label: 'Last hour', step: 'minute' },
  '24h': { label: 'Last 24 hours', step: 'hour' },
  '7d': { label: 'Last 7 days', step: 'six hours' },
  '30d': { label: 'Last 30 days', step: 'day' },
}

export function OverviewPage({ location }: { location: URL }) {
  const asked = location.searchParams.get('range') ?? ''
  const range = asked in ranges ? asked : '24h'
  const overview = useData<Overview>(`/api/overview?range=${range}`, 30_000)
  const first = useData<{ alerts: Alert[] }>('/api/alerts?status=new,investigating&sort=risk', 30_000)
  const agents = useData<{ agents: Agent[] }>('/api/agents', 30_000)
  const rules = useData<{ rules: RuleInList[] }>('/api/rules', 60_000)
  const { data } = overview
  const top = first.data?.alerts.slice(0, 5)
  return (
    <Page
      title="Overview"
      statement={<Statement first={top?.[0]} isEmpty={agents.data?.agents.length === 0} />}
      actions={
        <div className="actions">
          <label>
            Time{' '}
            <select value={range} onChange={(e) => navigate(withParams(location, { range: e.target.value }))}>
              {Object.entries(ranges).map(([key, r]) => (
                <option key={key} value={key}>
                  {r.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      }
    >
      <div className="grid">
        <Events range={range} raised={data?.raised ?? []} />
        <OpenAlerts data={data} error={overview.error} />
        <Panel className="s8" title="Look at these first" side={<Link to="/alerts?sort=risk">See all</Link>}>
          <Failure error={first.data && first.error} />
          {top ? top.length > 0 ? <Queue alerts={top} /> : <p className="note">No alert is open.</p> : <Loading error={first.error} />}
        </Panel>
        <div className="s4 stack">
          <Panel title="Hosts by risk">
            {data?.hosts.length === 0 && <p className="note">No open alert is about a host.</p>}
            <ul className="list">
              {data?.hosts.map((r) => (
                <AtRisk key={r.name} risk={r} about={many(r.alerts, 'open alert')}>
                  <HostState agents={agents.data?.agents ?? []} host={r.name} />
                </AtRisk>
              ))}
            </ul>
          </Panel>
          <Panel title="Users by risk">
            {data?.users.length === 0 && <p className="note">No open alert is about one user.</p>}
            <ul className="list">
              {data?.users.map((r) => (
                <AtRisk key={r.name} risk={r} about={r.alerts > 1 ? `${r.title} and ${r.alerts - 1} more` : r.title}>
                  <Age at={r.last_event_at} />
                </AtRisk>
              ))}
            </ul>
          </Panel>
        </div>
        <Panel className="s12" title="Coverage by attack stage" side={<Link to="/rules">Rules</Link>}>
          {rules.data ? <Coverage rules={rules.data.rules} open={data?.open ?? []} /> : <Loading error={rules.error} />}
        </Panel>
      </div>
    </Page>
  )
}

function Statement({ first, isEmpty }: { first: Alert | undefined; isEmpty: boolean }) {
  const { status } = useSite()
  if (!status) return null
  const { open, stopped_agents: stopped } = status
  const alerts = open === 0 ? 'No alert is open' : `${many(open, 'alert is', 'alerts are')} open`
  const silent = stopped === 1 ? 'one agent has stopped' : `${stopped} agents have stopped`
  return (
    <>
      {stopped > 0 ? `${alerts} and ${silent}.` : `${alerts}.`}
      {open > 0 && first && (
        <>
          {' Start with '}
          <Link to={`/alerts/${first.id}`}>
            <Text>{first.title}</Text>
          </Link>
          .
        </>
      )}
      {isEmpty && (
        <>
          {' No agent is enrolled yet. '}
          <Link to="/agents">Add the first one</Link>.
        </>
      )}
    </>
  )
}

function Events({ range, raised }: { range: string; raised: Overview['raised'] }) {
  const { data, error } = useData<Activity>(`/api/activity?range=${range}`, 60_000)
  if (!data) {
    return (
      <Panel className="s8" title="Events">
        <Loading error={error} />
      </Panel>
    )
  }
  const series = byHost(data.sources)
  const total = series.reduce((sum, s) => sum + s.counts.reduce((a, b) => a + b, 0), 0)
  return (
    <Panel className="s8" title={many(total, 'event')} side={<Key series={series} alerts={raised.length > 0} />}>
      <Failure error={error} />
      <Chart steps={data} series={series} raised={raised} label={`Events by ${ranges[range]?.step}, ${count(total)} in all, with a marker where an alert was raised`} />
    </Panel>
  )
}

function Chart({ steps, series, raised, label }: { steps: Steps; series: ReturnType<typeof byHost>; raised: Overview['raised']; label: string }) {
  if (series.length === 0) return <p className="note">No agent has sent anything in this time.</p>
  return <Columns steps={steps} series={series} alerts={raised} label={label} />
}

const shownLevels = ['critical', 'high', 'medium', 'low']

function OpenAlerts({ data, error }: { data: Overview | undefined; error: Parameters<typeof Loading>[0]['error'] }) {
  const { status } = useSite()
  const open = data?.open ?? []
  const total = open.reduce((sum, o) => sum + o.alerts, 0)
  const by = (level: string) => open.reduce((sum, o) => sum + (o.level === level ? o.alerts : 0), 0)
  const all = by('informational') > 0 ? [...shownLevels, 'informational'] : shownLevels
  return (
    <Panel className="s4" title="Open alerts" side={<Link to="/alerts">See all</Link>}>
      <Failure error={data && error} />
      {data ? (
        <>
          <div className="hero">
            <b>{count(total)}</b>
            {total > 0 && status && <span>{status.new === 0 ? 'someone is looking at all of them' : `${count(status.new)} not looked at yet`}</span>}
          </div>
          <div className="levels">
            {all.map((level) => (
              <Link key={level} to={`/alerts?level=${level}`}>
                <Severity level={level} />
                <Bar level={level} share={total > 0 ? by(level) / total : 0} />
                <b>{count(by(level))}</b>
              </Link>
            ))}
          </div>
        </>
      ) : (
        <Loading error={error} />
      )}
    </Panel>
  )
}

function AtRisk({ risk, about, children }: { risk: Risk; about: string; children: ReactNode }) {
  return (
    <li>
      <Ring risk={risk.risk_score} level={risk.level} />
      <div className="grow">
        <b>
          <Text>{risk.name}</Text>
        </b>
        <small>
          <Text>{about}</Text>
        </small>
      </div>
      <div className="end">{children}</div>
    </li>
  )
}

const tones = { working: 'ok', enrolled: '', stopped: 'high', revoked: '' }

// HostState shows the state of the agent on a host. A host can have old ones too.
function HostState({ agents, host }: { agents: Agent[]; host: string }) {
  const states = agents.filter((a) => a.host_name === host).map((a) => a.state)
  const state = (['working', 'stopped', 'enrolled', 'revoked'] as const).find((s) => states.includes(s))
  return state ? <Pill tone={tones[state]}>{state.charAt(0).toUpperCase() + state.slice(1)}</Pill> : null
}
