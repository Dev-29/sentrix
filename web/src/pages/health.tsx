import { Database, Inbox, type LucideIcon, RadioTower, Send, ShieldCheck } from 'lucide-react'
import type { ReactNode } from 'react'
import type { Activity, Agent, Health } from '../api'
import { Columns, Key, Pulse, byHost } from '../charts'
import { Link } from '../router'
import { age } from '../time'
import { Age, Failure, Icon, Loading, Page, Panel, Pill, RuleLink, Text, count, many, useData } from '../ui'

export function HealthPage() {
  const { data, error } = useData<Health>('/api/health', 15_000)
  const agents = useData<{ agents: Agent[] }>('/api/agents', 15_000)
  if (!data) {
    return (
      <Page title="System health">
        <Loading error={error} />
      </Page>
    )
  }
  const events = data.sources.reduce((sum, s) => sum + s.events, 0)
  const failed = data.sources.reduce((sum, s) => sum + s.failed, 0)
  const watched = agents.data?.agents.filter((a) => a.state === 'working' || a.state === 'stopped') ?? []
  const stopped = watched.filter((a) => a.state === 'stopped').length
  const { waiting, failing, since } = data.notifications
  // Behind the agents, in the order of an event.
  const later = [
    data.queue_error && 'The queue doesn’t answer.',
    data.events_error && 'The event database doesn’t answer.',
    data.failing_rules.length > 0 && `${many(data.failing_rules.length, 'rule fails', 'rules fail')}.`,
    failing > 0 && 'Notifications can’t be sent.',
  ].filter(Boolean)
  const first = stopped > 0 ? `${stopped === 1 ? 'One agent has' : `${stopped} agents have`} stopped.` : ''
  let statement = [first, ...later].filter(Boolean).join(' ')
  if (later.length === 0) statement = stopped > 0 ? `${first} Everything after ${stopped === 1 ? 'it' : 'them'} is working.` : 'Everything is working.'
  return (
    <Page title="System health" statement={statement}>
      <Failure error={error} />
      <div className="grid">
        <Panel className="s12" title="The way an event takes">
          <ul className="pipe">
            <Station icon={RadioTower} name="Agents" bad={stopped > 0} value={agents.data ? `${watched.length - stopped} of ${watched.length}` : '…'}>
              {stopped > 0 ? <Link to="/agents">{stopped} stopped reporting</Link> : 'reporting'}
            </Station>
            <Station icon={Inbox} name="Received" bad={Boolean(data.events_error)} value={data.events_error ? '?' : count(events)}>
              {data.events_error ? 'can’t be read right now' : 'events in the last hour'}
            </Station>
            <Station icon={Database} name="Waiting to be stored" bad={Boolean(data.queue_error)} value={data.queue_error ? '?' : count(data.pending)}>
              {data.queue_error ? 'can’t be read right now' : failed > 0 ? `${count(failed)} of the last hour not parsed` : 'all of the last hour parsed'}
            </Station>
            <Station icon={ShieldCheck} name="Rules" bad={data.failing_rules.length > 0} value={data.failing_rules.length === 0 ? 'OK' : `${data.failing_rules.length} failing`}>
              {data.last_run_at ? `last ran ${age(data.last_run_at)}` : 'none has run yet'}
            </Station>
            <Station icon={Send} name="Notifications waiting" bad={failing > 0} value={count(waiting)}>
              {failing > 0 && since ? `${failing} failed before, the oldest ${age(since)}` : waiting === 0 ? 'all sent' : 'on their way'}
            </Station>
          </ul>
        </Panel>
        {data.failing_rules.length > 0 && (
          <Panel className="s12" title="Failing rules">
            <ul className="list">
              {data.failing_rules.map((r) => (
                <li key={r.id}>
                  <div className="grow">
                    <RuleLink id={r.id} title={r.title} />
                    <p className="failure">
                      <Text>{r.last_error ?? ''}</Text>
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          </Panel>
        )}
        <Stored />
        <Sources health={data} />
      </div>
    </Page>
  )
}

function Station({ icon, name, value, bad, children }: { icon: LucideIcon; name: string; value: string; bad: boolean; children: ReactNode }) {
  return (
    <li className={bad ? 'bad' : undefined}>
      <div className="head">
        <Icon of={icon} />
        {name}
      </div>
      <strong>{value}</strong>
      <small>{children}</small>
    </li>
  )
}

function Stored() {
  const { data, error } = useData<Activity>('/api/activity?range=24h', 60_000)
  const series = byHost(data?.sources ?? [])
  return (
    <Panel className="s12" title="Events stored by hour" side={<Key series={series} />}>
      <Failure error={data && error} />
      {!data && <Loading error={error} />}
      {data && series.length === 0 && <p className="note">Nothing was stored in the last 24 hours.</p>}
      {data && series.length > 0 && <Columns steps={data} series={series} label="Events stored in each of the last 24 hours" />}
    </Panel>
  )
}

function Sources({ health }: { health: Health }) {
  const { data } = useData<Activity>('/api/activity?range=1h', 60_000)
  const minutes = (s: Health['sources'][number]) =>
    data?.sources.find((x) => x.agent_id === s.agent_id && x.host_name === s.host_name && x.source_type === s.source_type)?.events ?? Array.from({ length: 60 }, () => 0)
  return (
    <Panel className="s12 flush" title="Sources in the last 7 days">
      {health.sources.length === 0 ? (
        <p className="empty">{health.events_error ? 'The sources can’t be read right now.' : 'No source has sent anything.'}</p>
      ) : (
        <div className="scroll">
          <table className="pulses">
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">Source</th>
                <th scope="col">Events in the last hour</th>
                <th scope="col" className="num">
                  Total
                </th>
                <th scope="col" className="num">
                  Not parsed
                </th>
                <th scope="col" className="num">
                  Last event stored
                </th>
              </tr>
            </thead>
            <tbody>
              {health.sources.map((s) => (
                <tr key={`${s.agent_id} ${s.host_name} ${s.source_type}`}>
                  <td data-label="Host" className="strong">
                    <Text>{s.host_name}</Text>
                  </td>
                  <td data-label="Source" className="mono">
                    <Text>{s.source_type}</Text>
                  </td>
                  <td data-label="Events in the last hour">{data && <Pulse name={s.host_name} counts={minutes(s)} lastAt={s.last_at} height={32} />}</td>
                  <td data-label="Total" className="num">
                    {count(s.events)}
                  </td>
                  <td data-label="Not parsed" className="num">
                    {s.failed > 0 ? <Pill tone="high">{count(s.failed)}</Pill> : 0}
                  </td>
                  <td data-label="Last event stored" className="num">
                    <Age at={s.last_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  )
}
