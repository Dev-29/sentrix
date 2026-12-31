import { Check, Plus } from 'lucide-react'
import { useState } from 'react'
import { type AuditPage, type Role, type User, post } from '../api'
import { AuditRail } from '../audit'
import { Link } from '../router'
import { day, now } from '../time'
import { Age, Avatar, Confirm, Failure, Field, Icon, Loading, Page, Panel, Pill, Secret, capital, count, onSubmit, useAction, useData, useSession } from '../ui'

const roles: { role: Role; about: string }[] = [
  { role: 'analyst', about: 'Reads everything and handles alerts.' },
  { role: 'viewer', about: 'Reads everything except this page and the audit log.' },
  { role: 'admin', about: 'Also manages rules, agents and users.' },
]

export function UsersPage() {
  const me = useSession()
  const { data, error, reload } = useData<{ users: User[] }>('/api/users')
  const { busy, error: failed, run } = useAction()
  const [password, setPassword] = useState<{ name: string; password: string }>()
  const [who, setWho] = useState(me.name)
  const send = (name: string, action: string, body?: unknown) => {
    void run(async () => {
      const answer = await post<{ password?: string } | null>(`/api/users/${encodeURIComponent(name)}/${action}`, body)
      setPassword(answer?.password ? { name, password: answer.password } : undefined)
      reload()
    })
  }
  return (
    <Page title="Users" statement={data && <Statement users={data.users} />}>
      <Failure error={failed ?? (data && error)} />
      {password && (
        <div className="notice">
          <p>
            Give this password to <strong>{password.name}</strong> in a safe way. It is shown only now, and has to be changed at the first login.
          </p>
          <Secret label="Password" value={password.password} />
        </div>
      )}
      <div className="grid">
        <div className="s8 stack">
          <Panel className="flush" title="People">
            {data ? (
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Name</th>
                      <th scope="col">Role</th>
                      <th scope="col">State</th>
                      <th scope="col">One-time codes</th>
                      <th scope="col" className="num">
                        Last seen
                      </th>
                      {data.users.length > 1 && <th aria-label="Actions" />}
                    </tr>
                  </thead>
                  <tbody>
                    {data.users.map((u) => (
                      <tr key={u.name}>
                        <td data-label="Name">
                          <button type="button" className="row nowrap pick" aria-pressed={u.name === who} title={`What ${u.name} did today`} onClick={() => setWho(u.name)}>
                            <Avatar name={u.name} />
                            <b>{u.name}</b>
                            {u.name === me.name && <span className="k">you</span>}
                          </button>
                        </td>
                        <td data-label="Role">
                          {u.name === me.name ? (
                            capital(u.role)
                          ) : (
                            <select aria-label={`Role of ${u.name}`} value={u.role} disabled={busy} onChange={(e) => send(u.name, 'role', { role: e.target.value })}>
                              {roles.map((r) => (
                                <option key={r.role} value={r.role}>
                                  {capital(r.role)}
                                </option>
                              ))}
                            </select>
                          )}
                        </td>
                        <td data-label="State">
                          <UserState user={u} />
                        </td>
                        <td data-label="One-time codes">
                          {u.has_codes ? (
                            <Pill tone="ok" icon={Check}>
                              Set up
                            </Pill>
                          ) : (
                            <Pill>Not set up</Pill>
                          )}
                        </td>
                        <td data-label="Last seen" className="num">
                          <Age at={u.last_seen_at} />
                        </td>
                        {data.users.length > 1 && (
                          <td className="num">
                            {u.name !== me.name && (
                              <span className="row doing">
                                {u.disabled ? (
                                  <button type="button" className="button" disabled={busy} onClick={() => send(u.name, 'enable')}>
                                    Enable
                                  </button>
                                ) : (
                                  <Confirm label="Disable" question="End all sessions?" busy={busy} action={() => send(u.name, 'disable')} />
                                )}
                                <Confirm label="Reset" question="New password, no codes?" busy={busy} action={() => send(u.name, 'reset')} />
                              </span>
                            )}
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Loading error={error} />
            )}
          </Panel>
          <Panel title="Add a user">
            <NewUser
              created={(name, first) => {
                setPassword({ name, password: first })
                reload()
              }}
            />
          </Panel>
        </div>
        <Today name={who} />
      </div>
    </Page>
  )
}

function Statement({ users }: { users: User[] }) {
  const can = users.filter((u) => !u.disabled)
  const safe = can.filter((u) => u.has_codes).length
  const people = `${count(can.length)} ${can.length === 1 ? 'person' : 'people'} can log in`
  if (safe === can.length) return <>{people}, and one-time codes protect {can.length === 1 ? 'the account' : 'all accounts'}.</>
  if (safe === 0) return <>{people}, without one-time codes.</>
  return (
    <>
      {people}, and one-time codes protect {safe} of the accounts.
    </>
  )
}

function UserState({ user }: { user: User }) {
  if (user.disabled) return <Pill>Disabled</Pill>
  return user.ready ? <Pill tone="ok">Active</Pill> : <Pill tone="medium">First login pending</Pill>
}

const shownEntries = 10

// Today shows what a user did today. The searches of one minute would fill it, so the
// audit log has the rest.
function Today({ name }: { name: string }) {
  const { data, error } = useData<AuditPage>(`/api/audit?${new URLSearchParams({ actor: name }).toString()}`)
  const midnight = Math.floor(now() / day) * day
  const entries = data?.entries.filter((e) => Date.parse(e.at) >= midnight) ?? []
  return (
    <Panel className="s4" title={`What ${name} did today`} side={<Link to={`/audit?${new URLSearchParams({ actor: name }).toString()}`}>Audit log</Link>}>
      {!data && <Loading error={error} />}
      {data && entries.length === 0 && <p className="note">Nothing yet.</p>}
      <AuditRail entries={entries.slice(0, shownEntries)} />
      {entries.length > shownEntries && <p className="note foot">and {entries.length - shownEntries} more</p>}
    </Panel>
  )
}

function NewUser({ created }: { created: (name: string, password: string) => void }) {
  const [name, setName] = useState('')
  const [role, setRole] = useState<string>('analyst')
  const { busy, error, run } = useAction()
  const submit = onSubmit(() => {
    void run(async () => {
      const answer = await post<{ password: string }>('/api/users', { name, role })
      created(name, answer.password)
      setName('')
    })
  })
  return (
    <form onSubmit={submit}>
      <div className="inline">
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value)} required autoComplete="off" />
        </Field>
        <Field label="Role">
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            {roles.map((r) => (
              <option key={r.role} value={r.role}>
                {capital(r.role)}
              </option>
            ))}
          </select>
        </Field>
        <button type="submit" className="button primary" disabled={busy}>
          <Icon of={Plus} />
          Add user
        </button>
      </div>
      <p className="note hint">{roles.find((r) => r.role === role)?.about} A name has lower-case letters, digits, dots, hyphens and underscores.</p>
      <Failure error={error} />
    </form>
  )
}
