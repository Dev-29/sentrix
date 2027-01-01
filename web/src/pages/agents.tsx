import { Laptop, Plus, Terminal } from 'lucide-react'
import { useState } from 'react'
import { type Activity, type Agent, type AgentList, type System, type Token, downloadPackage, post } from '../api'
import { Pulse } from '../charts'
import { searchPath } from '../query'
import { Link } from '../router'
import { dayTime, fullTime, longLength, now } from '../time'
import { Age, Confirm, Failure, Icon, Loading, Page, Panel, Pill, Secret, Text, Tile, capital, many, useAction, useData, useMay, useSite } from '../ui'

const tones = { working: 'ok', enrolled: 'accent', stopped: 'high', revoked: '' }
const order = ['stopped', 'enrolled', 'working']

export function AgentsPage() {
  const [since, setSince] = useState<number>() // when the last token was created
  const { data, error, reload } = useData<AgentList>('/api/agents', since ? 3_000 : 15_000)
  const hour = useData<Activity>('/api/activity?range=1h', 60_000)
  const week = useData<Activity>('/api/activity?range=7d')
  const site = useSite()
  const isAdmin = useMay('admin')
  const [adding, setAdding] = useState(false)
  const { busy, error: failed, run } = useAction()
  const revoke = (id: string) => {
    void run(async () => {
      await post(`/api/agents/${encodeURIComponent(id)}/revoke`)
      reload()
      site.reload()
    })
  }
  const active = data?.agents.filter((a) => a.state !== 'revoked').toSorted((a, b) => order.indexOf(a.state) - order.indexOf(b.state)) ?? []
  const revoked = data?.agents.filter((a) => a.state === 'revoked') ?? []
  return (
    <Page
      title="Agents"
      statement={data && <Statement agents={active} />}
      actions={
        isAdmin && (
          <button type="button" className="button primary" aria-expanded={adding} onClick={() => setAdding(!adding)}>
            <Icon of={Plus} />
            Add an agent
          </button>
        )
      }
    >
      <Failure error={failed ?? (data && error)} />
      {data ? (
        <div className="grid">
          {adding && (
            <Panel className="s12" title="Watch another host">
              <AddAgent list={data} joined={since ? data.agents.filter((a) => new Date(a.created_at).getTime() >= since) : []} onToken={setSince} />
            </Panel>
          )}
          {active.map((a) => (
            <Host key={a.id} agent={a} hour={hour.data} week={week.data} busy={busy} onRevoke={isAdmin ? () => revoke(a.id) : undefined} />
          ))}
          {!adding && isAdmin && (
            <Panel className="s12" title="Watch another host">
              <ol className="steps">
                <li>
                  <span>
                    <b>Download the package</b>One fits all your Linux hosts, another all with Windows.
                  </span>
                </li>
                <li>
                  <span>
                    <b>Install the agent</b>It asks for a token, which works for one host and expires after 15 minutes.
                  </span>
                </li>
                <li>
                  <span>
                    <b>Wait for the first report</b>The host appears here as soon as it sends one.
                  </span>
                </li>
              </ol>
            </Panel>
          )}
          {revoked.length > 0 && <Revoked agents={revoked} />}
        </div>
      ) : (
        <Loading error={error} />
      )}
    </Page>
  )
}

function Statement({ agents }: { agents: Agent[] }) {
  const stopped = agents.filter((a) => a.state === 'stopped')
  const only = stopped[0]
  if (agents.length === 0) return <>No agent is enrolled yet.</>
  if (stopped.length === 1 && only?.last_seen_at) {
    return (
      <>
        <Text>{only.host_name || only.id}</Text> stopped reporting {longLength(now() - Date.parse(only.last_seen_at))} ago.
      </>
    )
  }
  if (stopped.length > 0) return <>{stopped.length} of {agents.length} agents have stopped reporting.</>
  return <>{agents.length === 1 ? 'The only agent is' : agents.length === 2 ? 'Both agents are' : `All ${agents.length} agents are`} reporting.</>
}

interface HostProps {
  agent: Agent
  hour: Activity | undefined
  week: Activity | undefined
  busy: boolean
  onRevoke: (() => void) | undefined
}

function Host({ agent: a, hour, week, busy, onRevoke }: HostProps) {
  const mine = (activity: Activity | undefined) => activity?.sources.filter((s) => s.agent_id === a.id) ?? []
  const minutes = Array.from({ length: 60 }, (_, i) => mine(hour).reduce((sum, s) => sum + (s.events[i] ?? 0), 0))
  const sends = [...new Set(mine(week).map((s) => s.source_type))]
  return (
    <section className="panel host s6">
      <header>
        <Tile icon={sends.some((s) => s.startsWith('windows')) ? Laptop : Terminal} tone={tones[a.state]} />
        <h2>
          {a.host_name ? <Text>{a.host_name}</Text> : 'Unknown host'}
          <code>
            <Text>{a.id}</Text>
          </code>
        </h2>
        <Pill tone={tones[a.state]}>{capital(a.state)}</Pill>
      </header>
      <div className="well">
        {hour ? <Pulse name={a.host_name} counts={minutes} lastAt={a.last_event_at} height={72} /> : <Loading />}
        <div className="axis">
          <span>1 h ago</span>
          <span>30 min ago</span>
          <span>Now</span>
        </div>
      </div>
      <dl className="meta">
        <div>
          <dt>Last report</dt>
          <dd>
            <Age at={a.last_seen_at} />
          </dd>
        </div>
        <div>
          <dt>Last event</dt>
          {/* A new agent says it with its next report. */}
          <dd>{a.last_event_at || !minutes.some(Boolean) ? <Age at={a.last_event_at} /> : '–'}</dd>
        </div>
        <div>
          <dt>Buffer used</dt>
          <dd>{a.buffer_max_bytes > 0 ? `${Math.round((100 * a.buffer_bytes) / a.buffer_max_bytes)}%` : '–'}</dd>
        </div>
        <div>
          <dt>Version</dt>
          <dd>{a.version ? <Text>{a.version}</Text> : '–'}</dd>
        </div>
      </dl>
      <div className="row foot">
        <span className="note">
          {sends.length === 0 && week && 'Has sent nothing in the last 7 days'}
          {sends.length > 0 && 'Sends '}
          {sends.slice(0, 4).map((s, i) => (
            <span key={s}>
              {i > 0 && ', '}
              <code>
                <Text>{s}</Text>
              </code>
            </span>
          ))}
          {sends.length > 4 && ` and ${sends.length - 4} more`}
        </span>
        <span className="push" />
        <Link className="button" to={searchPath([{ field: 'agent.id', op: 'is', value: a.id, not: false }], '24h')}>
          Show events
        </Link>
        {onRevoke && <Confirm label="Revoke" question="Block it for good? It has to enrol again." busy={busy} action={onRevoke} />}
      </div>
    </section>
  )
}

function Revoked({ agents }: { agents: Agent[] }) {
  return (
    <Panel className="s12 flush" title="Revoked agents" side={<Pill>{agents.length}</Pill>}>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              <th scope="col">Host</th>
              <th scope="col">Agent</th>
              <th scope="col">Enrolled</th>
              <th scope="col" className="num">
                Last report
              </th>
            </tr>
          </thead>
          <tbody>
            {agents.map((a) => (
              <tr key={a.id}>
                <td data-label="Host" className="strong">
                  {a.host_name ? <Text>{a.host_name}</Text> : 'Unknown host'}
                </td>
                <td data-label="Agent" className="mono">
                  <Text>{a.id}</Text>
                </td>
                <td data-label="Enrolled">{dayTime(a.created_at)}</td>
                <td data-label="Last report" className="num">
                  <Age at={a.last_seen_at} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

// AddAgent leads from the package to the first report of a new agent. The token is not
// in the package, so that one package is enough and nobody can misuse a copy.
function AddAgent({ list, joined, onToken }: { list: AgentList; joined: Agent[]; onToken: (created: number) => void }) {
  const [system, setSystem] = useState<System>('linux')
  const [address, setAddress] = useState('')
  const [choice, setChoice] = useState<'' | 'more' | 'sysmon'>('')
  const [webLogs, setWebLogs] = useState(false)
  const [minutes, setMinutes] = useState('15')
  const [token, setToken] = useState<Token>()
  const { busy, error, run } = useAction()
  const more = choice !== ''
  const sysmon = choice === 'sysmon' && system === 'windows'
  const createToken = async () => {
    const created = await post<Token>('/api/agents/tokens', { minutes: Number(minutes) })
    setToken(created)
    onToken(new Date(created.expires_at).getTime() - Number(minutes) * 60_000)
  }
  return (
    <>
      {list.only_here && (
        <p className="notice">
          This server accepts agents only from the computer it runs on. To watch others, set <code>gateway.addr</code> and{' '}
          <code>gateway.enrolment_addr</code> to addresses that they can reach.
        </p>
      )}
      <Failure error={error} />
      <ol className="steps down">
        <li>
          <div>
            <b>Download the package</b>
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
              <button type="button" className="button primary" disabled={busy} onClick={() => void run(() => downloadPackage(system, address))}>
                Download package
              </button>
            </div>
            <p>You need it only once: it fits all your {system === 'linux' ? 'Linux' : 'Windows'} hosts and has no secret in it.</p>
          </div>
        </li>
        <li>
          <div>
            <b>Install the agent</b>
            <div className="row">
              <label>
                Collect{' '}
                <select value={sysmon ? 'sysmon' : more ? 'more' : ''} onChange={(e) => setChoice(e.target.value as typeof choice)}>
                  <option value="">{system === 'linux' ? 'Logins, sudo and services' : 'Logins, services and Defender'}</option>
                  <option value="more">{system === 'linux' ? 'Also files and programs' : 'Also programs and scripts'}</option>
                  {system === 'windows' && <option value="sysmon">Also connections, DNS and the registry</option>}
                </select>
              </label>
              {system === 'linux' && (
                <label className="choice">
                  <input type="checkbox" checked={webLogs} onChange={(e) => setWebLogs(e.target.checked)} /> Also its web server
                </label>
              )}
            </div>
            {system === 'linux' ? (
              <>
                <p>Copy the package to the host. Run this there, in the folder with the file:</p>
                <Secret label="Command" value={`sudo sh sentrix-agent-linux.sh${more ? ' --audit' : ''}${webLogs ? ' --web' : ''}`} />
                {more && (
                  <p>
                    This also sets up <strong>auditd</strong>, and installs it if it is missing. The kernel then records who tries to open secret files, changes
                    cron jobs, services or accounts, or starts programs from <code>/tmp</code>. Rules that auditd already has stay as they are. It also
                    works on a host that has the agent already.
                  </p>
                )}
                {webLogs && (
                  <p>
                    The agent then also reads the access logs of <strong>nginx</strong>, <strong>Apache</strong> and <strong>Caddy</strong>, from the beginning
                    of the current file on. Their addresses can contain private data, such as search words or tokens. Containers need a setting in Docker first:
                    the guide describes it.
                    {more && ' auditd then also records which programs the web server starts, and which files it changes in folders such as /var/www.'}
                  </p>
                )}
              </>
            ) : (
              <>
                <p>
                  Copy the package to the host. Right-click it there and choose <strong>Extract All</strong>, then start{' '}
                  <strong>{sysmon ? 'Install with Sysmon.cmd' : more ? 'Install with more logging.cmd' : 'Install.cmd'}</strong> in the new folder. Windows may warn about an unknown publisher,
                  because the package isn’t signed: choose <strong>More info</strong>, then <strong>Run anyway</strong>.
                </p>
                {more && (
                  <p>
                    Windows then also records each start of a program with its command line, and each PowerShell script. Many rules need that. Passwords in
                    commands and scripts are recorded too, so tell the people who use the host. It also works on a host that has the agent already.
                  </p>
                )}
                {sysmon && (
                  <p>
                    This also turns on <strong>Sysmon</strong>, a part of Windows 11 and Windows Server 2025. It records the connections and DNS queries of each
                    program, and so also which websites people visit. Expect about twice as many events. Windows may need a restart, and then the same file
                    again. A Sysmon that is there already keeps its settings.
                  </p>
                )}
              </>
            )}
          </div>
        </li>
        <li>
          <div>
            <b>Give it a token</b>
            <div className="row">
              <label>
                Valid for{' '}
                <select value={minutes} onChange={(e) => setMinutes(e.target.value)}>
                  <option value="15">15 minutes</option>
                  <option value="60">1 hour</option>
                  <option value="1440">24 hours</option>
                </select>
              </label>
              <button type="button" className="button primary" disabled={busy} onClick={() => void run(createToken)}>
                Create token
              </button>
            </div>
            {token ? (
              <>
                <Secret label="Token" value={token.token} />
                <p>
                  It works once, until {fullTime(token.expires_at)} UTC. To enrol by hand, you also need the CA’s fingerprint: <code>{token.fingerprint}</code>
                </p>
              </>
            ) : (
              <p>The installation asks for it. Create one for each host.</p>
            )}
          </div>
        </li>
        {token && (
          <li aria-live="polite">
            <div>
              <b>Wait for the first report</b>
              {joined.length === 0 && <p>Waiting for the host…</p>}
              {joined.map((a) => (
                <p key={a.id}>
                  {a.last_seen_at ? (
                    <Pill tone="ok">
                      <Text>{a.host_name}</Text> has joined.
                    </Pill>
                  ) : (
                    'A host has used a token, but hasn’t reported yet. If this takes longer than a minute, it can’t reach the port for agents: is 8443 open in the firewall?'
                  )}
                </p>
              ))}
              {joined.length > 1 && <p>{many(joined.length, 'host')} since this token was created.</p>}
            </div>
          </li>
        )}
      </ol>
    </>
  )
}
