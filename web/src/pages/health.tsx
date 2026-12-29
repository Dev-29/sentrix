import type { ReactNode } from 'react'
import type { Agent, Health } from '../api'
import { Link } from '../router'
import { Failure, Loading, Page, RuleLink, State, Text, Time, useData } from '../ui'

const count = new Intl.NumberFormat('en')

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
  return (
    <Page title="System health">
      <Failure error={error} />
      <div className="tiles">
        <Tile label="Agents" bad={stopped > 0} value={agents.data ? `${watched.length - stopped} of ${watched.length}` : '…'}>
          {stopped > 0 ? <Link to="/agents">{stopped} stopped reporting</Link> : 'are reporting'}
        </Tile>
        <Tile label="Events in the last hour" bad={!!data.events_error} value={data.events_error ? '?' : count.format(events)}>
          {data.events_error ?? `${count.format(failed)} of them couldn't be parsed`}
        </Tile>
        <Tile label="Queue" bad={!!data.queue_error} value={data.queue_error ? '?' : count.format(data.pending)}>
          {data.queue_error ?? 'events wait to be stored'}
        </Tile>
        <Tile label="Rules" bad={data.failing_rules.length > 0} value={data.failing_rules.length === 0 ? 'OK' : `${data.failing_rules.length} failing`}>
          last run <Time at={data.last_run_at} short />
        </Tile>
        <Tile label="Notifications" bad={data.notifications.failing > 0} value={count.format(data.notifications.waiting)}>
          {data.notifications.failing > 0 ? (
            <>
              waiting, {data.notifications.failing} failed before, oldest from <Time at={data.notifications.since} short />
            </>
          ) : (
            'wait to be sent'
          )}
        </Tile>
      </div>
      {data.failing_rules.length > 0 && (
        <section>
          <h2>Failing rules</h2>
          <ul>
            {data.failing_rules.map((r) => (
              <li key={r.id}>
                <RuleLink id={r.id} title={r.title} />:{' '}
                <span className="failure">
                  <Text>{r.last_error ?? ''}</Text>
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
      <section>
        <h2>Sources in the last 7 days</h2>
        {data.sources.length === 0 ? (
          <p className="empty">{data.events_error ? 'The sources can’t be read right now.' : 'No source has sent anything.'}</p>
        ) : (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Source</th>
                  <th className="number">Events in the last hour</th>
                  <th className="number">Not parsed</th>
                  <th>Last event stored</th>
                </tr>
              </thead>
              <tbody>
                {data.sources.map((s) => (
                  <tr key={`${s.agent_id} ${s.host_name} ${s.source_type}`}>
                    <td className="wide">
                      <Text>{s.host_name}</Text>
                    </td>
                    <td>
                      <Text>{s.source_type}</Text>
                    </td>
                    <td className="number">{count.format(s.events)}</td>
                    <td className="number">{s.failed > 0 ? <State state={count.format(s.failed)} tone="bad" /> : 0}</td>
                    <td className="time">
                      <Time at={s.last_at} short />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </Page>
  )
}

function Tile({ label, value, bad, children }: { label: string; value: string; bad: boolean; children: ReactNode }) {
  return (
    <div className={bad ? 'tile bad' : 'tile'}>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{children}</small>
    </div>
  )
}
