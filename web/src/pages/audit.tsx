import { useState } from 'react'
import type { AuditEntry } from '../api'
import { Link, navigate, withParams } from '../router'
import { Failure, Loading, Page, State, Text, Time, onSubmit, useData } from '../ui'

export function AuditPage({ location }: { location: URL }) {
  const params = location.searchParams
  const { data, error } = useData<{ entries: AuditEntry[]; next?: number }>(`/api/audit?${params.toString()}`)
  const [actor, setActor] = useState(params.get('actor') ?? '')
  const [action, setAction] = useState(params.get('action') ?? '')
  return (
    <Page title="Audit log">
      <form className="toolbar" onSubmit={onSubmit(() => navigate(withParams(location, { actor: actor.trim(), action: action.trim(), before: '' })))}>
        <label>
          User <input value={actor} onChange={(e) => setActor(e.target.value)} placeholder="everyone" />
        </label>
        <label>
          Action <input value={action} onChange={(e) => setAction(e.target.value)} placeholder="everything" />
        </label>
        <button type="submit">Show</button>
      </form>
      {data ? (
        <div className="scroll">
          <Failure error={error} />
          {data.entries.length === 0 && <p className="empty">No entry matches.</p>}
          {data.entries.length > 0 && (
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>User</th>
                  <th>From</th>
                  <th>Action</th>
                  <th>What</th>
                  <th>Result</th>
                </tr>
              </thead>
              <tbody>
                {data.entries.map((e) => (
                  <tr key={e.id}>
                    <td className="time">
                      <Time at={e.at} />
                    </td>
                    <td>{e.actor ? <Text>{e.actor}</Text> : <span className="quiet">unknown</span>}</td>
                    <td className="mono">{e.address}</td>
                    <td>{e.action}</td>
                    <td className="wide wrap">
                      <Text>{[e.target, e.detail].filter(Boolean).join(' · ')}</Text>
                    </td>
                    <td className="wrap">{e.result === 'done' ? 'done' : <State state={e.result} tone="bad" />}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="pages">
            {params.get('before') && <Link to={withParams(location, { before: '' })}>Back to the start</Link>}
            {data.next && <Link to={withParams(location, { before: String(data.next) })}>Older entries</Link>}
          </div>
        </div>
      ) : (
        <Loading error={error} />
      )}
    </Page>
  )
}
