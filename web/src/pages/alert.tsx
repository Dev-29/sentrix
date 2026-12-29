import { useMemo, useState } from 'react'
import { type AlertDetail, type Evidence, post } from '../api'
import { EventTable } from '../events'
import { everythingWith } from '../query'
import { Link } from '../router'
import { Failure, Field, Level, Loading, Page, RuleLink, Text, Time, formatTime, onSubmit, useAction, useData, useMay } from '../ui'
import { AlertStatus } from './alerts'

// The fields that are worth following to other events.
const pivots: Record<string, string> = {
  'source.ip': 'from',
  'user.name': 'by user',
  'host.name': 'on host',
  'destination.ip': 'to',
  'process.name': 'of process',
}
const maxPivots = 5 // different values of a field that isn't the same in all events

export function AlertPage({ id }: { id: string }) {
  const { data: alert, error, reload } = useData<AlertDetail>(`/api/alerts/${id}`, 30_000)
  const evidence = useData<{ events: Evidence[] }>(`/api/alerts/${id}/events`)
  const mayChange = useMay('analyst')
  const events = evidence.data?.events
  if (!alert) {
    return (
      <Page title={`Alert ${id}`}>
        <Loading error={error} />
      </Page>
    )
  }
  return (
    <Page
      title={alert.title}
      actions={
        <span className="facts">
          <span className="quiet">Alert {alert.id}</span> <Level level={alert.level} /> <span className="risk">Risk {alert.risk_score}</span>{' '}
          <AlertStatus alert={alert} />
        </span>
      }
    >
      <Failure error={error} />
      <dl className="summary">
        {alert.group.map((g) => (
          <div key={g.field}>
            <dt>{g.field}</dt>
            <dd>{g.value ? <Text>{g.value}</Text> : '(none)'}</dd>
          </div>
        ))}
        {alert.detail && (
          <div>
            <dt>What happened</dt>
            <dd>
              <Text>{alert.detail}</Text>
            </dd>
          </div>
        )}
        <div>
          <dt>First event</dt>
          <dd>
            <Time at={alert.first_event_at} />
          </dd>
        </div>
        <div>
          <dt>Last event</dt>
          <dd>
            <Time at={alert.last_event_at} />
          </dd>
        </div>
        {alert.asset_criticality && (
          <div>
            <dt>Host is rated</dt>
            <dd>{alert.asset_criticality}</dd>
          </div>
        )}
        {alert.threat_match && (
          <div>
            <dt>Threat list</dt>
            <dd>an address is on it</dd>
          </div>
        )}
        {alert.suppression_id && (
          <div>
            <dt>Held back by</dt>
            <dd>suppression {alert.suppression_id}</dd>
          </div>
        )}
        <div>
          <dt>Rule</dt>
          <dd>
            <RuleLink id={alert.rule_id} title={alert.title} />
          </dd>
        </div>
      </dl>
      <Pivots alert={alert} events={events} />
      <section>
        <h2>Evidence</h2>
        {events ? (
          <>
            {alert.more_events && (
              <p className="quiet">There were more events than an alert keeps. Follow a link above to see all of them.</p>
            )}
            <EventTable
              items={events}
              since={alert.first_event_at}
              empty="This alert is about the SIEM itself and has no events."
            />
          </>
        ) : (
          <Loading error={evidence.error} />
        )}
      </section>
      <div className="columns">
        <section>
          <h2>History</h2>
          <ol className="notes">
            {alert.notes.map((n) => (
              <li key={`${n.at}${n.text}`}>
                <span className="quiet">
                  {formatTime(n.at)} · <Text>{n.author}</Text>
                </span>
                <p>
                  <Text>{n.text}</Text>
                </p>
              </li>
            ))}
            {alert.notifications.map((n) => (
              <li key={n.channel}>
                <span className="quiet">{n.sent_at ? formatTime(n.sent_at) : 'Not sent yet'} · notification</span>
                <p>
                  {n.sent_at ? `sent to ${n.channel}` : `waiting for ${n.channel}, ${n.failed_attempts} failed attempts`}
                  {!n.sent_at && n.last_error && (
                    <>
                      : <Text>{n.last_error}</Text>
                    </>
                  )}
                </p>
              </li>
            ))}
          </ol>
          {alert.notes.length + alert.notifications.length === 0 && <p className="quiet">Nothing has happened yet.</p>}
        </section>
        {mayChange && alert.status !== 'suppressed' && <Work alert={alert} changed={reload} />}
      </div>
    </Page>
  )
}

function Pivots({ alert, events }: { alert: AlertDetail; events: Evidence[] | undefined }) {
  const links = useMemo(
    () =>
      Object.keys(pivots).flatMap((field) => {
        const same = alert.group.find((g) => g.field === field)
        const values = same ? [same.value] : [...new Set((events ?? []).map((e) => e.event?.fields[field] ?? ''))].slice(0, maxPivots)
        return values.filter(Boolean).map((value) => ({ field, value }))
      }),
    [alert.group, events],
  )
  if (links.length === 0) return null
  return (
    <p className="pivots">
      <span className="quiet">All activity in the last 30 days</span>
      {links.map(({ field, value }) => (
        <Link key={field + value} to={everythingWith(field, value)}>
          {pivots[field]} <Text>{value}</Text>
        </Link>
      ))}
    </p>
  )
}

function Work({ alert, changed }: { alert: AlertDetail; changed: () => void }) {
  const [reason, setReason] = useState('')
  const [text, setText] = useState('')
  const { busy, error, run } = useAction()
  const send = (action: string, body?: unknown) => {
    void run(async () => {
      await post(`/api/alerts/${alert.id}/${action}`, body)
      // Not what was typed while the investigation started.
      if (body) setText('')
      changed()
    })
  }
  return (
    <section>
      <h2>Work on it</h2>
      {alert.status === 'new' && (
        <button type="button" className="primary" disabled={busy} onClick={() => send('investigate')}>
          Start to investigate
        </button>
      )}
      <form onSubmit={onSubmit(() => send(reason ? 'close' : 'notes', reason ? { reason, comment: text } : { text }))}>
        <Field label="Note">
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={3} required={!reason} />
        </Field>
        {alert.status === 'investigating' && (
          <Field label="Result">
            <select value={reason} onChange={(e) => setReason(e.target.value)}>
              <option value="">Still open: only add the note</option>
              <option value="true_positive">Close: a real attack</option>
              <option value="false_positive">Close: a false alarm</option>
              <option value="benign">Close: real, but harmless</option>
            </select>
          </Field>
        )}
        <button type="submit" disabled={busy}>
          {reason ? 'Close the alert' : 'Add note'}
        </button>
      </form>
      <Failure error={error} />
    </section>
  )
}
