// A list of alerts, the same on every page.
import type { MouseEvent } from 'react'
import type { Alert } from './api'
import { Link } from './router'
import { Age, LevelPill, Ring, Text, capital } from './ui'

const names: Record<string, string> = { 'user.name': 'user', 'host.name': 'host', 'source.ip': 'from', source_type: 'source', 'file.path': 'file' }
const order = Object.keys(names)

// facts returns what all events of an alert have in common, the most useful first.
export function facts(alert: Alert): { field: string; name: string; value: string }[] {
  const rank = (field: string) => (order.includes(field) ? order.indexOf(field) : order.length)
  return alert.group
    .filter((g) => g.value && g.field !== 'agent.id')
    .toSorted((a, b) => rank(a.field) - rank(b.field))
    .map((g) => ({ ...g, name: names[g.field] ?? g.field }))
}

export const reasons: Record<string, string> = { benign: 'benign', false_positive: 'a false positive', true_positive: 'a real incident' }

export function AlertStatus({ alert }: { alert: Alert }) {
  const reason = alert.close_reason?.replace('true_positive', 'real incident').replace('_', ' ')
  return <span className={alert.status === 'new' ? 'state new' : 'state'}>{reason ? `${capital(alert.status)}, ${reason}` : capital(alert.status)}</span>
}

interface Props {
  alerts: Alert[]
  selected?: number | undefined
  onSelect?: (id: number) => void // instead of opening the alert
}

export function Queue({ alerts, selected, onSelect }: Props) {
  return (
    <div className="queue">
      {alerts.map((a) => {
        const intercept = (event: MouseEvent) => {
          if (!onSelect || a.id === selected || event.metaKey || event.ctrlKey || event.shiftKey) return
          event.preventDefault()
          onSelect(a.id)
        }
        return (
          <Link key={a.id} to={`/alerts/${a.id}`} aria-current={a.id === selected ? 'true' : undefined} onClickCapture={intercept}>
            <Ring risk={a.risk_score} level={a.level} />
            <div>
              <div className="title-line">
                <strong>
                  <Text>{a.title}</Text>
                </strong>
                <LevelPill level={a.level} />
              </div>
              <div className="facts">
                {facts(a).map((f) => (
                  <span key={f.field}>
                    <span className="k">{f.name}</span>{' '}
                    <code>
                      <Text>{f.value}</Text>
                    </code>
                  </span>
                ))}
                {a.events === 0 && a.detail && (
                  <span className="k">
                    <Text>{a.detail}</Text>
                  </span>
                )}
              </div>
            </div>
            <div className="end">
              <AlertStatus alert={a} />
              <Age at={a.created_at} />
            </div>
          </Link>
        )
      })}
    </div>
  )
}
