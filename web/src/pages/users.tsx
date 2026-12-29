import { useState } from 'react'
import { type Role, type User, post } from '../api'
import { Confirm, Failure, Field, Loading, Page, Secret, State, Time, onSubmit, useAction, useData, useSession } from '../ui'

const roles: { role: Role; label: string }[] = [
  { role: 'viewer', label: 'viewer: reads everything' },
  { role: 'analyst', label: 'analyst: also handles alerts' },
  { role: 'admin', label: 'admin: also manages rules, agents and users' },
]

export function UsersPage() {
  const me = useSession()
  const { data, error, reload } = useData<{ users: User[] }>('/api/users')
  const { busy, error: failed, run } = useAction()
  const [password, setPassword] = useState<{ name: string; password: string }>()
  const send = (name: string, action: string, body?: unknown) => {
    void run(async () => {
      const answer = await post<{ password?: string } | null>(`/api/users/${encodeURIComponent(name)}/${action}`, body)
      setPassword(answer?.password ? { name, password: answer.password } : undefined)
      reload()
    })
  }
  return (
    <Page title="Users">
      <Failure error={failed} />
      {password && (
        <div className="notice">
          <p>
            Give this password to <strong>{password.name}</strong> in a safe way. It is shown only now, and has to be changed at the first login.
          </p>
          <Secret label="Password" value={password.password} />
        </div>
      )}
      {data ? (
        <div className="scroll">
          <Failure error={error} />
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Role</th>
                <th>State</th>
                <th>One-time codes</th>
                <th>Last seen</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {data.users.map((u) => (
                <tr key={u.name}>
                  <td className="wide">
                    {u.name} {u.name === me.name && <span className="quiet">(you)</span>}
                  </td>
                  <td>
                    <select
                      aria-label={`Role of ${u.name}`}
                      value={u.role}
                      disabled={busy || u.name === me.name}
                      onChange={(e) => send(u.name, 'role', { role: e.target.value })}
                    >
                      {roles.map((r) => (
                        <option key={r.role}>{r.role}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <UserState user={u} />
                  </td>
                  <td>{u.has_codes ? 'yes' : 'no'}</td>
                  <td className="time">
                    <Time at={u.last_seen_at} short />
                  </td>
                  <td>
                    {u.name !== me.name && (
                      <span className="row">
                        {u.disabled ? (
                          <button type="button" disabled={busy} onClick={() => send(u.name, 'enable')}>
                            Enable
                          </button>
                        ) : (
                          <Confirm label="Disable" question="End all sessions and refuse new ones?" busy={busy} action={() => send(u.name, 'disable')} />
                        )}
                        <Confirm label="Reset" question="Set a new password and remove the codes?" busy={busy} action={() => send(u.name, 'reset')} />
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Loading error={error} />
      )}
      <NewUser
        created={(name, first) => {
          setPassword({ name, password: first })
          reload()
        }}
      />
    </Page>
  )
}

function UserState({ user }: { user: User }) {
  if (user.disabled) return <State state="disabled" />
  return user.ready ? <State state="active" tone="good" /> : <State state="first login pending" />
}

function NewUser({ created }: { created: (name: string, password: string) => void }) {
  const [name, setName] = useState('')
  const [role, setRole] = useState<string>('viewer')
  const { busy, error, run } = useAction()
  const submit = onSubmit(() => {
    void run(async () => {
      const answer = await post<{ password: string }>('/api/users', { name, role })
      created(name, answer.password)
      setName('')
    })
  })
  return (
    <details className="card">
      <summary>Add a user</summary>
      <form onSubmit={submit}>
        <Field label="Name" hint="Lower-case letters, digits, dots, hyphens and underscores.">
          <input value={name} onChange={(e) => setName(e.target.value)} required autoComplete="off" />
        </Field>
        <Field label="Role">
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            {roles.map((r) => (
              <option key={r.role} value={r.role}>
                {r.label}
              </option>
            ))}
          </select>
        </Field>
        <Failure error={error} />
        <button type="submit" className="primary" disabled={busy}>
          Add user
        </button>
      </form>
    </details>
  )
}
