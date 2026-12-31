import { Bell, BellOff, Check, MessageSquare, Server, ShieldCheck, Siren, Terminal, UserRound, Globe, type LucideIcon } from 'lucide-react'
import { type ReactNode, useMemo, useState } from 'react'
import { type Alert, type AlertDetail, type Evidence, type RuleDetail, post } from '../api'
import { stages, stagesOf, techniquesOf } from '../attack'
import { EventMarks } from '../charts'
import { EvidenceList } from '../events'
import { everythingWith } from '../query'
import { AlertStatus, Queue, reasons } from '../queue'
import { Link } from '../router'
import { Chain, tellStory, valueOf } from '../story'
import { dayTime, fullTime, shortTime } from '../time'
import { Failure, Icon, LevelPill, Loading, Page, Panel, Pill, Ring, RuleLink, Text, Tile, capital, levelClass, many, onSubmit, useAction, useData, useMay, useTitle } from '../ui'
import { Work } from './alerts'

export function AlertPage({ id }: { id: string }) {
  const { data: alert, error, reload } = useData<AlertDetail>(`/api/alerts/${id}`, 30_000)
  const evidence = useData<{ events: Evidence[] }>(`/api/alerts/${id}/events`)
  const rule = useData<RuleDetail>(alert && `/api/rules/${encodeURIComponent(alert.rule_id)}`).data
  useTitle(alert ? alert.title : `Alert ${id}`)
  if (!alert) {
    return (
      <Page title={`Alert ${id}`}>
        <Loading error={error} />
      </Page>
    )
  }
  const events = evidence.data?.events
  const host = common(alert, events, 'host.name')
  const user = common(alert, events, 'user.name')
  return (
    <main>
      <header className="page">
        <div className="row titled">
          <Ring big risk={alert.risk_score} level={alert.level} />
          <div>
            <Link className="back" to="/alerts">
              Alerts
            </Link>
            <h1>
              <Text>{alert.title}</Text>
            </h1>
            <p className="chips">
              <LevelPill level={alert.level} />
              <Pill>
                <AlertStatus alert={alert} />
              </Pill>
              {stagesOf(rule?.tags ?? []).map((s) => (
                <Pill key={s} icon={ShieldCheck}>
                  {stages[s]}
                </Pill>
              ))}
              {host && (
                <Pill icon={Server}>
                  <Text>{host}</Text>
                </Pill>
              )}
              {user && (
                <Pill icon={UserRound}>
                  <Text>{user}</Text>
                </Pill>
              )}
            </p>
          </div>
        </div>
        <Work alert={alert} changed={reload} />
      </header>
      <Failure error={error} />
      <div className="grid">
        {events ? <Summary alert={alert} events={events} /> : null}
        <div className="s8">
          {events ? (
            <Panel className="flush" title="Evidence" side={<Pill>{many(alert.events, 'event')}</Pill>}>
              {alert.more_events && <p className="note">There were more events than an alert keeps. Look wider to see all of them.</p>}
              {events.length === 0 ? (
                <p className="empty">This alert is about Sentrix itself and has no events.</p>
              ) : (
                <EvidenceList items={events} since={alert.first_event_at} />
              )}
            </Panel>
          ) : (
            <Panel title="Evidence">
              <Loading error={evidence.error} />
            </Panel>
          )}
        </div>
        <div className="s4 stack">
          <Facts alert={alert} rule={rule} />
          <History alert={alert} changed={reload} />
          {host && <Others alert={alert} host={host} />}
          <Wider alert={alert} events={events} />
        </div>
      </div>
    </main>
  )
}

// common returns the value of a field if all events have the same.
function common(alert: Alert, events: Evidence[] | undefined, field: string): string {
  const grouped = alert.group.find((g) => g.field === field)?.value
  if (grouped) return grouped
  const values = new Set((events ?? []).flatMap((e) => (e.event ? [valueOf(e.event, field)] : [])))
  return values.size === 1 ? ([...values][0] ?? '') : ''
}

function Summary({ alert, events }: { alert: AlertDetail; events: Evidence[] }) {
  const story = tellStory(alert, events)
  return (
    <Panel className="s12 story" title={story.sentence}>
      {story.steps.length > 1 && <Chain steps={story.steps} level={alert.level} />}
      {events.length > 0 && (
        <figure className="timeline">
          <figcaption>One mark for each event</figcaption>
          <EventMarks times={events.map((e) => e.time)} level={alert.level} />
        </figure>
      )}
    </Panel>
  )
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </div>
  )
}

function Facts({ alert, rule }: { alert: AlertDetail; rule: RuleDetail | undefined }) {
  const techniques = techniquesOf(rule?.tags ?? [])
  return (
    <Panel title="Details">
      <dl className="kv">
        <Fact name="Alert">{alert.id}</Fact>
        <Fact name="First event">{dayTime(alert.first_event_at)}</Fact>
        <Fact name="Last event">{dayTime(alert.last_event_at)}</Fact>
        <Fact name="Rule">
          <RuleLink id={alert.rule_id} title={alert.title} />
        </Fact>
        {alert.events > 0 && alert.detail && (
          <Fact name="Source">
            <Text>{capital(alert.detail)}</Text>
          </Fact>
        )}
        {techniques.length > 0 && (
          <Fact name="Technique">
            {techniques.map((t) => (
              <div key={t}>{t}</div>
            ))}
          </Fact>
        )}
        {alert.asset_criticality && <Fact name="Host is">{alert.asset_criticality}</Fact>}
        {alert.threat_match && <Fact name="Threat list">an address is on it</Fact>}
        {alert.suppression_id && <Fact name="Held back">by suppression {alert.suppression_id}</Fact>}
      </dl>
    </Panel>
  )
}

interface Entry {
  at: string
  icon: LucideIcon
  tone: string
  text: ReactNode
  comment?: string
}

// The server writes these notes when the status of an alert changes.
const started = 'started to investigate'
const closed = /^closed as (benign|false positive|true positive)(?:: ([^]*))?$/

function History({ alert, changed }: { alert: AlertDetail; changed: () => void }) {
  const mayChange = useMay('analyst')
  const entries: Entry[] = [
    { at: alert.created_at, icon: Siren, tone: levelClass(alert.level), text: alert.events > 0 ? `Alert raised, ${many(alert.events, 'event')} added` : 'Alert raised' },
    ...alert.notes.map((n): Entry => {
      const author = (
        <b>
          <Text>{n.author}</Text>
        </b>
      )
      const end = closed.exec(n.text)
      if (n.text === started) return { at: n.at, icon: UserRound, tone: 'accent', text: <>{author} started investigating</> }
      if (end) {
        const reason = reasons[(end[1] ?? '').replace(' ', '_')] ?? ''
        return { at: n.at, icon: Check, tone: 'ok', text: <>{author} closed it as {reason}</>, comment: end[2] ?? '' }
      }
      return { at: n.at, icon: MessageSquare, tone: '', text: <>{author} wrote</>, comment: n.text }
    }),
    ...alert.notifications.flatMap((n): Entry[] => (n.sent_at ? [{ at: n.sent_at, icon: Bell, tone: '', text: `Sent to ${n.channel}` }] : [])),
  ]
  const waiting = alert.notifications.filter((n) => !n.sent_at)
  return (
    <Panel title="Investigation">
      <ul className="rail notes">
        {waiting.map((n) => (
          <li key={n.channel}>
            <Tile icon={BellOff} tone={n.failed_attempts > 0 ? 'high' : ''} />
            <div>
              <p>
                Waiting to be sent to {n.channel}
                {n.failed_attempts > 0 && `, failed ${many(n.failed_attempts, 'time')}`}
              </p>
              {n.last_error && (
                <small>
                  <Text>{n.last_error}</Text>
                </small>
              )}
            </div>
          </li>
        ))}
        {entries
          .map((e, i) => ({ ...e, i }))
          .toSorted((a, b) => Date.parse(b.at) - Date.parse(a.at) || b.i - a.i)
          .map((e) => (
            <li key={e.i}>
              <Tile icon={e.icon} tone={e.tone} />
              <div>
                <p>{e.text}</p>
                {e.comment && (
                  <p className="comment-text">
                    <Text>{e.comment}</Text>
                  </p>
                )}
              </div>
              <time title={`${fullTime(e.at)} UTC`}>{shortTime(e.at, 8)}</time>
            </li>
          ))}
      </ul>
      {mayChange && <AddNote id={alert.id} changed={changed} />}
    </Panel>
  )
}

function AddNote({ id, changed }: { id: number; changed: () => void }) {
  const [text, setText] = useState('')
  const { busy, error, run } = useAction()
  const submit = onSubmit(() => {
    void run(async () => {
      await post(`/api/alerts/${id}/notes`, { text })
      setText('')
      changed()
    })
  })
  return (
    <form className="stackform foot" onSubmit={submit}>
      <textarea aria-label="Note" placeholder="Write a note" rows={2} value={text} onChange={(e) => setText(e.target.value)} required />
      <Failure error={error} />
      <button type="submit" className="button" disabled={busy}>
        Add note
      </button>
    </form>
  )
}

function Others({ alert, host }: { alert: Alert; host: string }) {
  const { data } = useData<{ alerts: Alert[] }>(`/api/alerts?${new URLSearchParams({ status: 'new,investigating', sort: 'risk', host }).toString()}`)
  const others = data?.alerts.filter((a) => a.id !== alert.id) ?? []
  if (others.length === 0) return null
  return (
    <Panel
      title={
        <>
          Other open alerts on <Text>{host}</Text>
        </>
      }
    >
      <Queue alerts={others.slice(0, 4)} />
      {others.length > 4 && <Link to={`/alerts?${new URLSearchParams({ host }).toString()}`}>See all</Link>}
    </Panel>
  )
}

// The fields that are worth following to other events.
const pivots: { field: string; label: string; icon: LucideIcon }[] = [
  { field: 'source.ip', label: 'From', icon: Globe },
  { field: 'user.name', label: 'By user', icon: UserRound },
  { field: 'host.name', label: 'On host', icon: Server },
  { field: 'destination.ip', label: 'To', icon: Globe },
  { field: 'process.name', label: 'Of process', icon: Terminal },
]
const maxPivots = 5 // different values of a field that isn't the same in all events

function Wider({ alert, events }: { alert: Alert; events: Evidence[] | undefined }) {
  const links = useMemo(
    () =>
      pivots.flatMap(({ field, label, icon }) => {
        const same = alert.group.find((g) => g.field === field)
        const values = same ? [same.value] : [...new Set((events ?? []).map((e) => e.event?.fields[field] ?? ''))].slice(0, maxPivots)
        return values.filter((v) => v && v.length <= 300).map((value) => ({ field, label, icon, value }))
      }),
    [alert.group, events],
  )
  if (links.length === 0) return null
  return (
    <Panel title="Look wider">
      <p className="note">All activity in the last 30 days</p>
      <div className="chips wider">
        {links.map(({ field, label, icon, value }) => (
          <Link className="button" key={field + value} to={everythingWith(field, value)}>
            <Icon of={icon} />
            <span className="clip">
              {label} <Text>{value}</Text>
            </span>
          </Link>
        ))}
      </div>
    </Panel>
  )
}
