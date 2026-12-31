import { useMemo, useState } from 'react'
import type { AuditEntry, AuditPage as Answer, RuleInList } from '../api'
import { AuditSentence, commandLine } from '../audit'
import { Volume } from '../charts'
import { Link, navigate, withParams } from '../router'
import { clockTime, day, fullTime, longDay, now } from '../time'
import { Failure, Loading, Page, Panel, Pill, Text, count, many, onSubmit, useData } from '../ui'

export function AuditPage({ location }: { location: URL }) {
  const params = location.searchParams
  const { data, error } = useData<Answer>(`/api/audit?${params.toString()}`)
  const { data: rules } = useData<{ rules: RuleInList[] }>('/api/rules')
  const titles = useMemo(() => new Map(rules?.rules.map((r) => [r.id, r.title])), [rules])
  const [actor, setActor] = useState(params.get('actor') ?? '')
  const [action, setAction] = useState(params.get('action') ?? '')
  const today = data?.today
  const things = today?.hours.reduce((a, b) => a + b, 0) ?? 0
  // The hours that aren't over yet are left out.
  const hours = today?.hours.slice(0, Number(clockTime(now(), 2)) + 1) ?? []
  return (
    <Page
      title="Audit log"
      statement={today && (things === 0 ? 'Nothing happened today.' : `${count(today.people)} ${today.people === 1 ? 'person' : 'people'} did ${many(things, 'thing')} today.`)}
      actions={
        <form className="actions" onSubmit={onSubmit(() => navigate(withParams(location, { actor: actor.trim(), action: action.trim(), before: '' })))}>
          <label>
            Who <input value={actor} onChange={(e) => setActor(e.target.value)} placeholder="Everyone" />
          </label>
          <label>
            Action <input value={action} onChange={(e) => setAction(e.target.value)} placeholder="Everything" />
          </label>
          <button type="submit" className="button">
            Show
          </button>
        </form>
      }
    >
      <Failure error={data && error} />
      {data ? (
        <div className="grid">
          {today && (
            <Panel className="s12" title="Actions by hour">
              <Volume zero steps={{ from: new Date(Math.floor(now() / day) * day).toISOString(), step: 3600 }} counts={hours} what="action" label="Actions in each hour of today" />
            </Panel>
          )}
          {data.entries.length === 0 && (
            <Panel className="s12">
              <p className="empty">No entry matches.</p>
            </Panel>
          )}
          {byDay(data.entries).map(([name, entries]) => (
            <Panel key={name} className="s12 flush" title={name}>
              <Entries entries={entries} rules={titles} />
            </Panel>
          ))}
          <div className="pages s12">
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

function byDay(entries: AuditEntry[]): [string, AuditEntry[]][] {
  const days = new Map<string, AuditEntry[]>()
  for (const e of entries) {
    const name = longDay(e.at)
    days.set(name, [...(days.get(name) ?? []), e])
  }
  return [...days]
}

function Entries({ entries, rules }: { entries: AuditEntry[]; rules: ReadonlyMap<string, string> }) {
  return (
    <div className="scroll">
      <table className="audit">
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">What</th>
            <th scope="col">Action</th>
            <th scope="col">From</th>
            <th scope="col">Result</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.id}>
              <td data-label="Time">
                <time title={`${fullTime(e.at)} UTC`}>{clockTime(e.at, 8)}</time>
              </td>
              <td data-label="What">
                <AuditSentence entry={e} rules={rules} />
              </td>
              <td data-label="Action">
                <code>{e.action}</code>
              </td>
              <td data-label="From">{e.address ? <code>{e.address}</code> : e.actor.startsWith(commandLine) ? 'Command line' : ''}</td>
              <td data-label="Result">
                <Result result={e.result} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Result({ result }: { result: string }) {
  if (result === 'done') return <Pill tone="ok">Done</Pill>
  // The server writes the entry first, so this one never ended.
  if (result === 'started') return <Pill tone="medium">No result</Pill>
  return (
    <Pill tone="high">
      <Text>{result.startsWith('failed') ? 'Failed' : result}</Text>
    </Pill>
  )
}
