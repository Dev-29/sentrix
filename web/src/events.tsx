// The table of events, in search results and as the evidence of an alert.
import { Fragment, useState } from 'react'
import type { Evidence, LogEvent } from './api'
import { everythingWith } from './query'
import { Link } from './router'
import { Loading, State, Text, duration, formatTime, useData } from './ui'

const pageSize = 200

// The order in the details. Fields that aren't listed come after these.
const order = [
  'host.name',
  'source_type',
  'event.category',
  'event.action',
  'event.outcome',
  'event.count',
  'user.name',
  'source.ip',
  'source.port',
  'source.geo.country',
  'source.asn',
  'destination.ip',
  'destination.port',
  'process.name',
  'process.pid',
  'process.executable',
  'process.command_line',
  'process.parent.name',
  'asset.criticality',
  'threat.match',
]
const last = ['parse_status', 'timestamp_suspect', 'truncated', 'collected_at', 'received_at', 'ingested_at', 'agent.id', 'event.id']
const times = ['@timestamp', 'collected_at', 'received_at', 'ingested_at']
// Values that say nothing. The search still finds them.
const usual: Record<string, string> = { 'event.count': '1', 'threat.match': 'false', timestamp_suspect: 'false', truncated: 'false' }

function rank(name: string): number {
  if (order.includes(name)) return order.indexOf(name)
  return last.includes(name) ? 200 + last.indexOf(name) : 100
}

interface Props {
  items: Evidence[]
  since?: string // the start of an alert, to show how much later each event was
  empty: string
}

export function EventTable({ items, since, empty }: Props) {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const [shown, setShown] = useState(pageSize)
  if (items.length === 0) return <p className="empty">{empty}</p>
  const toggle = (id: string) => {
    setOpen((old) => {
      const changed = new Set(old)
      if (!changed.delete(id)) changed.add(id)
      return changed
    })
  }
  const steps = items.some((i) => i.step)
  const columns = steps ? 7 : 6
  return (
    <div className="scroll">
      <table className={since ? 'events timeline' : 'events'}>
        <thead>
          <tr>
            <th>Time</th>
            {steps && <th>Step</th>}
            <th>Host</th>
            <th>Event</th>
            <th>User</th>
            <th>Source IP</th>
            <th>Line</th>
          </tr>
        </thead>
        <tbody>
          {items.slice(0, shown).map((item) => {
            const isOpen = open.has(item.event_id)
            const f = item.event?.fields ?? {}
            return (
              <Fragment key={item.event_id}>
                <tr className={isOpen ? 'open' : undefined}>
                  <td className="time">
                    <button type="button" className="expand" aria-expanded={isOpen} onClick={() => toggle(item.event_id)}>
                      {formatTime(item.time)}
                    </button>
                    {since && <span className="later">{later(since, item.time)}</span>}
                  </td>
                  {steps && <td>{item.step && <State state={item.step} />}</td>}
                  <td>
                    <Text>{f['host.name'] ?? ''}</Text>
                  </td>
                  <td>
                    <Text>{f['event.action'] || f['source_type'] || ''}</Text>
                    {f['event.outcome'] && <span className={`outcome outcome-${f['event.outcome'] === 'failure' ? 'failure' : 'other'}`}> {f['event.outcome']}</span>}
                    {Number(f['event.count'] ?? 1) > 1 && <span className="quiet"> ×{f['event.count']}</span>}
                  </td>
                  <td>
                    <Text>{f['user.name'] ?? ''}</Text>
                  </td>
                  <td className="mono">{f['source.ip'] ?? ''}</td>
                  <td className="line">
                    {item.event ? <Text>{f['raw'] ?? ''}</Text> : <span className="quiet">This event is no longer stored.</span>}
                  </td>
                </tr>
                {isOpen && item.event && (
                  <tr className="details">
                    <td colSpan={columns}>
                      <Details event={item.event} />
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
      {items.length > shown && (
        <button type="button" onClick={() => setShown(shown + pageSize)}>
          Show more of the {items.length} events
        </button>
      )}
    </div>
  )
}

function later(since: string, at: string): string {
  const [n, unit] = duration(Math.max(0, Math.round((Date.parse(at) - Date.parse(since)) / 1000)))
  return `+${n} ${unit}`
}

// Details shows every value of an event. A list has long values only in part, so
// they are loaded first.
function Details({ event }: { event: LogEvent }) {
  if (event.shortened) return <FullDetails event={event} />
  return <Values event={event} />
}

function FullDetails({ event }: { event: LogEvent }) {
  const { data, error } = useData<LogEvent>(`/api/events/${encodeURIComponent(event.id)}?${new URLSearchParams({ time: event.time }).toString()}`)
  return data ? <Values event={data} /> : <Loading error={error} />
}

function Values({ event }: { event: LogEvent }) {
  const values = Object.entries(event.fields)
    .filter(([name, value]) => name !== 'raw' && name !== '@timestamp' && usual[name] !== value)
    .toSorted(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b))
  const attributes = Object.entries(event.attributes ?? {})
    .map(([key, value]): [string, string] => [`attributes.${key}`, value])
    .toSorted(([a], [b]) => a.localeCompare(b))
  const middle = values.findIndex(([name]) => rank(name) >= 200)
  const all = middle < 0 ? [...values, ...attributes] : [...values.slice(0, middle), ...attributes, ...values.slice(middle)]
  return (
    <>
      <pre className="raw">
        <Text>{event.fields['raw'] ?? ''}</Text>
      </pre>
      <dl className="values">
        {all.map(([name, value]) => (
          <div key={name}>
            <dt>
              <Text>{name}</Text>
            </dt>
            <dd>
              {/* A search for more than 1,000 bytes isn't allowed. */}
              {times.includes(name) || value.length > 300 ? (
                <Text>{value}</Text>
              ) : (
                <Link to={everythingWith(name, value)} title="Find all events with this value">
                  <Text>{value}</Text>
                </Link>
              )}
            </dd>
          </div>
        ))}
      </dl>
    </>
  )
}
