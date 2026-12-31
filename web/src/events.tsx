// Events, as the evidence of an alert and as the results of a search.
import { Fragment, useState } from 'react'
import type { Evidence, LogEvent } from './api'
import { oneLine, valueOf, who } from './story'
import { clockTime, fullTime, shortSpan, shortTime } from './time'
import { Loading, Pill, Pivot, Text, capital, useData } from './ui'

const pageSize = 200

// The groups in the details, with a short name for each value. The search takes the
// attributes with a prefix, so those are the names here.
const sections: { title: string; values: [string, string][] }[] = [
  {
    title: 'Process',
    values: [
      ['Command', 'process.command_line'],
      ['Name', 'process.name'],
      ['PID', 'process.pid'],
      ['Program', 'process.executable'],
      ['Parent', 'process.parent.name'],
      ['Directory', 'attributes.process.working_directory'],
      ['File', 'attributes.file.path'],
      ['Outcome', 'event.outcome'],
    ],
  },
  {
    title: 'User',
    values: [
      ['Name', 'user.name'],
      ['Ran as', 'attributes.user.target.name'],
      ['Logged in as', 'attributes.user.audit.name'],
      ['Domain', 'attributes.user.domain'],
      ['UID', 'attributes.journald.uid'],
      ['Terminal', 'attributes.process.tty'],
    ],
  },
  {
    title: 'Network',
    values: [
      ['From', 'source.ip'],
      ['Port', 'source.port'],
      ['Country', 'source.geo.country'],
      ['Network', 'source.asn'],
      ['To', 'destination.ip'],
      ['To port', 'destination.port'],
    ],
  },
  {
    title: 'Request',
    values: [
      ['Method', 'attributes.http.request.method'],
      ['Path', 'attributes.url.path'],
      ['Query', 'attributes.url.query'],
      ['Status', 'attributes.http.response.status_code'],
    ],
  },
  {
    title: 'Source',
    values: [
      ['Host', 'host.name'],
      ['Type', 'source_type'],
      ['Unit', 'attributes.systemd.unit'],
      ['Facility', 'attributes.log.syslog.facility.name'],
      ['Channel', 'attributes.winlog.channel'],
      ['Agent', 'agent.id'],
    ],
  },
]
const timing: [string, string][] = [
  ['Collected', 'collected_at'],
  ['Received', 'received_at'],
  ['Stored', 'ingested_at'],
]
const elsewhere = new Set(['raw', '@timestamp', ...timing.map(([, name]) => name), ...sections.flatMap((s) => s.values.map(([, name]) => name))])
// Values that say nothing. The search still finds them.
const usual: Record<string, string> = { 'event.count': '1', 'threat.match': 'false', timestamp_suspect: 'false', truncated: 'false', parse_status: 'ok' }

// EventBody shows every value of an event. A list has long values only in part, so
// they are loaded first.
function EventBody({ event }: { event: LogEvent }) {
  return <div className="eventbody">{event.shortened ? <FullEvent event={event} /> : <Values event={event} />}</div>
}

function FullEvent({ event }: { event: LogEvent }) {
  const { data, error } = useData<LogEvent>(`/api/events/${encodeURIComponent(event.id)}?${new URLSearchParams({ time: event.time }).toString()}`)
  return data ? <Values event={data} /> : <Loading error={error} />
}

function Values({ event }: { event: LogEvent }) {
  const rest = [...Object.entries(event.fields), ...Object.entries(event.attributes ?? {}).map(([key, value]): [string, string] => [`attributes.${key}`, value])]
    .filter(([name, value]) => !elsewhere.has(name) && usual[name] !== value)
    .toSorted(([a], [b]) => Number(a.startsWith('attributes.')) - Number(b.startsWith('attributes.')) || a.localeCompare(b))
  return (
    <>
      <div className="fieldset">
        {sections.map(({ title, values }) => {
          const present = values.flatMap(([label, name]) => (valueOf(event, name) ? [{ label, name, value: valueOf(event, name) }] : []))
          if (present.length === 0) return null
          return (
            <section key={title}>
              <h3>{title}</h3>
              <dl>
                {present.map(({ label, name, value }) => (
                  <div key={name}>
                    <dt title={name}>{label}</dt>
                    <dd>
                      <Pivot field={name} value={value} />
                    </dd>
                  </div>
                ))}
              </dl>
            </section>
          )
        })}
        <section>
          <h3>Timing</h3>
          <dl>
            <div>
              <dt>Event</dt>
              <dd>
                <code>{fullTime(event.time)}</code>
              </dd>
            </div>
            {timing.map(([label, name]) => (
              <div key={name}>
                <dt>{label}</dt>
                <dd>
                  <code title={event.fields[name]}>{clockTime(event.fields[name] ?? '', 12)}</code>
                </dd>
              </div>
            ))}
          </dl>
        </section>
      </div>
      {rest.length > 0 && (
        <section className="rest">
          <h3>Other values</h3>
          <dl>
            {rest.map(([name, value]) => (
              <div key={name}>
                <dt>
                  <Text>{name}</Text>
                </dt>
                <dd>
                  <Pivot field={name} value={value} />
                </dd>
              </div>
            ))}
          </dl>
        </section>
      )}
      <details className="raw" open>
        <summary>Raw line</summary>
        <pre>
          <Text>{event.fields['raw'] ?? ''}</Text>
        </pre>
      </details>
    </>
  )
}

function useOpen(first?: string) {
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set(first === undefined ? [] : [first]))
  const toggle = (id: string) => {
    setOpen((old) => {
      const changed = new Set(old)
      if (!changed.delete(id)) changed.add(id)
      return changed
    })
  }
  return { open, toggle }
}

export function More({ total, shown, what = 'events', more }: { total: number; shown: number; what?: string; more: () => void }) {
  if (total <= shown) return null
  return (
    <button type="button" className="button more" onClick={more}>
      Show more of the {total} {what}
    </button>
  )
}

// EvidenceList shows the events of an alert and how much later than the first each was.
export function EvidenceList({ items, since }: { items: Evidence[]; since: string }) {
  const { open, toggle } = useOpen(items[0]?.event_id)
  const [shown, setShown] = useState(pageSize)
  return (
    <>
      <div className="events">
        {items.slice(0, shown).map((item) => {
          const isOpen = open.has(item.event_id)
          return (
            <div className={isOpen ? 'event open' : 'event'} key={item.event_id}>
              <button type="button" className="summary" aria-expanded={isOpen} disabled={!item.event} onClick={() => toggle(item.event_id)}>
                <time title={`${fullTime(item.time)} UTC`}>{clockTime(item.time, 8)}</time>
                <span className="off">+{shortSpan(Math.max(0, Date.parse(item.time) - Date.parse(since)))}</span>
                <code>{item.event ? <Text>{oneLine(item.event)}</Text> : 'This event is no longer stored.'}</code>
                <span className="who">
                  {item.step && (
                    <Pill>
                      <Text>{item.step}</Text>
                    </Pill>
                  )}
                  {item.event && (
                    <span>
                      <Text>{who(item.event)}</Text>
                    </span>
                  )}
                </span>
              </button>
              {isOpen && item.event && <EventBody event={item.event} />}
            </div>
          )
        })}
      </div>
      <More total={items.length} shown={shown} more={() => setShown(shown + pageSize)} />
    </>
  )
}

function Outcome({ outcome }: { outcome: string }) {
  if (!outcome) return null
  return (
    <Pill tone={outcome === 'success' ? 'ok' : outcome === 'failure' ? 'high' : ''}>
      <Text>{capital(outcome)}</Text>
    </Pill>
  )
}

// ResultTable shows events that a search has found. It has only the columns in which
// these events differ or say something.
export function ResultTable({ events }: { events: LogEvent[] }) {
  const { open, toggle } = useOpen()
  const [shown, setShown] = useState(pageSize)
  const some = (name: string) => events.some((e) => valueOf(e, name))
  const columns = [
    { name: 'host.name', title: 'Host', show: new Set(events.map((e) => valueOf(e, 'host.name'))).size > 1 },
    { name: 'user.name', title: 'User', show: some('user.name') },
    { name: 'source.ip', title: 'From', show: some('source.ip') },
  ].filter((c) => c.show)
  const hasOutcome = some('event.outcome')
  const isCommands = events.every((e) => valueOf(e, 'event.action') === 'sudo_command')
  return (
    <div className="scroll">
      <table className="results">
        <thead>
          <tr>
            <th scope="col">Time</th>
            {columns.map((c) => (
              <th scope="col" key={c.name}>
                {c.title}
              </th>
            ))}
            <th scope="col">{isCommands ? 'Command' : 'Event'}</th>
            {hasOutcome && <th scope="col">Outcome</th>}
          </tr>
        </thead>
        <tbody>
          {events.slice(0, shown).map((event) => {
            const isOpen = open.has(event.id)
            return (
              <Fragment key={event.id}>
                <tr className={isOpen ? 'open' : undefined}>
                  <td data-label="Time">
                    <button type="button" className="expand" aria-expanded={isOpen} title={`${fullTime(event.time)} UTC`} onClick={() => toggle(event.id)}>
                      {shortTime(event.time, 8)}
                    </button>
                  </td>
                  {columns.map((c) => (
                    <td data-label={c.title} key={c.name}>
                      {valueOf(event, c.name) && <Pivot field={c.name} value={valueOf(event, c.name)} />}
                    </td>
                  ))}
                  <td data-label={isCommands ? 'Command' : 'Event'} className="line mono">
                    <Text>{isCommands ? valueOf(event, 'process.command_line') : oneLine(event)}</Text>
                  </td>
                  {hasOutcome && (
                    <td data-label="Outcome">
                      <Outcome outcome={valueOf(event, 'event.outcome')} />
                    </td>
                  )}
                </tr>
                {isOpen && (
                  <tr className="details">
                    <td colSpan={columns.length + (hasOutcome ? 3 : 2)}>
                      <EventBody event={event} />
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
      <More total={events.length} shown={shown} more={() => setShown(shown + pageSize)} />
    </div>
  )
}
