import { useState } from 'react'
import { type Agent, type AgentList, type System, type Token, downloadPackage, post } from '../api'
import { Confirm, Failure, Loading, Page, Secret, State, Text, Time, formatTime, useAction, useData, useMay } from '../ui'

export function AgentsPage() {
  const [since, setSince] = useState<number>() // when the last token was created
  const { data, error, reload } = useData<AgentList>('/api/agents', since ? 3_000 : 15_000)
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
      {isAdmin && data && (
        <AddComputer list={data} joined={since ? data.agents.filter((a) => new Date(a.created_at).getTime() >= since) : []} onToken={setSince} />
      )}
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

// AddComputer leads from the package to the first report of a new agent. The token is
// not in the package, so that one package is enough and nobody can misuse a copy.
function AddComputer({ list, joined, onToken }: { list: AgentList; joined: Agent[]; onToken: (created: number) => void }) {
  const [system, setSystem] = useState<System>('linux')
  const [address, setAddress] = useState('')
  const [minutes, setMinutes] = useState('15')
  const [token, setToken] = useState<Token>()
  const { busy, error, run } = useAction()
  const createToken = async () => {
    const created = await post<Token>('/api/agents/tokens', { minutes: Number(minutes) })
    setToken(created)
    onToken(new Date(created.expires_at).getTime() - Number(minutes) * 60_000)
  }
  return (
    <details className="card">
      <summary>Add a computer</summary>
      {list.only_here && (
        <p className="notice">
          This server accepts agents only from the computer it runs on. To watch others, set <code>gateway.addr</code> and{' '}
          <code>gateway.enrolment_addr</code> to addresses that they can reach.
        </p>
      )}
      <Failure error={error} />
      <ol className="steps">
        <li>
          <div className="row">
            <label>
              System{' '}
              <select value={system} onChange={(e) => setSystem(e.target.value as System)}>
                <option value="linux">Linux</option>
                <option value="windows">Windows</option>
              </select>
            </label>
            {list.addresses.length > 1 && (
              <label>
                Address of this server{' '}
                <select value={address || list.addresses[0]} onChange={(e) => setAddress(e.target.value)}>
                  {list.addresses.map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </label>
            )}
            <button type="button" className="primary" disabled={busy} onClick={() => void run(() => downloadPackage(system, address))}>
              Download package
            </button>
          </div>
          <p className="quiet">You need it only once: it fits all your {system === 'linux' ? 'Linux' : 'Windows'} computers and has no secret in it.</p>
        </li>
        {system === 'linux' ? (
          <li>
            Copy it to the computer. Run this there, in the folder with the file:
            <Secret label="Command" value="sudo sh sentrix-agent-linux.sh" />
          </li>
        ) : (
          <li>
            Copy it to the computer. Right-click it there and choose <strong>Extract All</strong>, then start <strong>Install.cmd</strong> in the new
            folder. Windows may warn about an unknown publisher, because the package isn’t signed: choose <strong>More info</strong>, then{' '}
            <strong>Run anyway</strong>.
          </li>
        )}
        <li>
          <div className="row">
            It asks for a token. Create one for each computer, valid for{' '}
            <select aria-label="Valid for" value={minutes} onChange={(e) => setMinutes(e.target.value)}>
              <option value="15">15 minutes</option>
              <option value="60">1 hour</option>
              <option value="1440">24 hours</option>
            </select>
            <button type="button" className="primary" disabled={busy} onClick={() => void run(createToken)}>
              Create token
            </button>
          </div>
          {token && (
            <>
              <Secret label="Token" value={token.token} />
              <p className="quiet">
                It works once, until {formatTime(token.expires_at)} UTC. To enrol by hand, you also need the CA’s fingerprint: <code>{token.fingerprint}</code>
              </p>
            </>
          )}
        </li>
        {token && (
          <li aria-live="polite">
            {joined.length === 0 && <span className="quiet">Waiting for the computer…</span>}
            {joined.map((a) => (
              <p key={a.id}>
                {a.last_seen_at ? (
                  <strong>
                    <Text>{a.host_name}</Text> has joined.
                  </strong>
                ) : (
                  'A computer has used a token, but hasn’t reported yet. If this takes longer than a minute, it can’t reach the port for agents: is 8443 open in the firewall?'
                )}
              </p>
            ))}
          </li>
        )}
      </ol>
    </details>
  )
}
