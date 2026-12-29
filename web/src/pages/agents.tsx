import { useState } from 'react'
import { type Agent, post } from '../api'
import { Confirm, Failure, Loading, Page, Secret, State, Text, Time, formatTime, useAction, useData, useMay } from '../ui'

export function AgentsPage() {
  const { data, error, reload } = useData<{ agents: Agent[] }>('/api/agents', 15_000)
  const isAdmin = useMay('admin')
  const { busy, error: failed, run } = useAction()
  const revoke = (id: string) => {
    void run(async () => {
      await post(`/api/agents/${encodeURIComponent(id)}/revoke`)
      reload()
    })
  }
  return (
    <Page title="Agents">
      <Failure error={failed} />
      {isAdmin && <NewToken />}
      {data ? (
        <div className="scroll">
          <Failure error={error} />
          {data.agents.length === 0 && <p className="empty">No agent is enrolled yet.</p>}
          {data.agents.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>Host</th>
                  <th>State</th>
                  <th>Last report</th>
                  <th>Last event</th>
                  <th className="number">Buffer</th>
                  <th>Version</th>
                  <th>Agent ID</th>
                  {isAdmin && <th aria-label="Actions" />}
                </tr>
              </thead>
              <tbody>
                {data.agents.map((a) => (
                  <tr key={a.id}>
                    <td className="wide">{a.host_name ? <Text>{a.host_name}</Text> : <span className="quiet">unknown</span>}</td>
                    <td>
                      <State state={a.state} tone={tones[a.state]} />
                    </td>
                    <td className="time">
                      <Time at={a.last_seen_at} short />
                    </td>
                    <td className="time">
                      <Time at={a.last_event_at} short />
                    </td>
                    <td className="number">{a.buffer_max_bytes > 0 && `${Math.round((100 * a.buffer_bytes) / a.buffer_max_bytes)} %`}</td>
                    <td>
                      <Text>{a.version}</Text>
                    </td>
                    <td className="mono">
                      <Text>{a.id}</Text>
                    </td>
                    {isAdmin && (
                      <td>
                        {a.state !== 'revoked' && (
                          <Confirm label="Revoke" question="Block it for good? It has to enrol again." busy={busy} action={() => revoke(a.id)} />
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ) : (
        <Loading error={error} />
      )}
    </Page>
  )
}

const tones = { working: 'good', enrolled: 'plain', stopped: 'bad', revoked: 'plain' } as const

function NewToken() {
  const [minutes, setMinutes] = useState('15')
  const [token, setToken] = useState<{ token: string; fingerprint: string; expires_at: string }>()
  const { busy, error, run } = useAction()
  return (
    <details className="card">
      <summary>Add an agent</summary>
      <p>
        Create a token on this page, then run <code>siem-agent enroll</code> on the new host. A token enrols one agent and is shown only once.
      </p>
      <div className="row">
        <label>
          Valid for{' '}
          <select value={minutes} onChange={(e) => setMinutes(e.target.value)}>
            <option value="15">15 minutes</option>
            <option value="60">1 hour</option>
            <option value="1440">24 hours</option>
          </select>
        </label>
        <button
          type="button"
          className="primary"
          disabled={busy}
          onClick={() => void run(async () => setToken(await post('/api/agents/tokens', { minutes: Number(minutes) })))}
        >
          Create token
        </button>
      </div>
      <Failure error={error} />
      {token && (
        <>
          <Secret label="Token" value={token.token} />
          <Secret label="CA fingerprint" value={token.fingerprint} />
          <p className="quiet">The token works until {formatTime(token.expires_at)} UTC.</p>
        </>
      )}
    </details>
  )
}
