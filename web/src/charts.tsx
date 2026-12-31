// The charts. They are drawn with percentages, so they fit any width.
import type { RaisedAlert, Steps } from './api'
import { Link } from './router'
import { age, clockTime, day, dayName, hour, minute, now, second, shortLength, shortSpan } from './time'
import { count, levelClass, many, visible } from './ui'

const percent = (n: number) => `${n.toFixed(2)}%`

function startOf(steps: Steps, i: number): number {
  return Date.parse(steps.from) + i * steps.step * second
}

function stepName(steps: Steps, i: number): string {
  const at = startOf(steps, i)
  if (steps.step * second >= day) return dayName(at)
  return steps.step * second >= 2 * hour ? `${dayName(at)}, ${clockTime(at)}` : clockTime(at)
}

// labels returns which steps have their time below them. More than eight would touch.
function labels(steps: Steps, n: number): { i: number; text: string }[] {
  const all = Array.from({ length: n }, (_, i) => i)
  if (steps.step * second < day && n * steps.step * second > 2 * day) {
    const midnights = all.filter((i) => startOf(steps, i) % day === 0)
    const every = Math.ceil(midnights.length / 8)
    return midnights.filter((_, i) => i % every === 0).map((i) => ({ i, text: dayName(startOf(steps, i)) }))
  }
  const every = [1, 2, 3, 4, 5, 6, 10, 12, 15, 20, 30].find((k) => n / k <= 8) ?? n
  return all.filter((i) => i % every === 0).map((i) => ({ i, text: stepName(steps, i) }))
}

// scale returns the lines of an axis from zero to at least max.
function scale(max: number): number[] {
  const size = 10 ** Math.floor(Math.log10(Math.max(max / 4, 1)))
  const step = [1, 2, 2.5, 5, 10].map((n) => n * size).find((s) => Number.isInteger(s) && s * 4 >= max) ?? 10 * size
  return [0, 1, 2, 3, 4].map((n) => n * step)
}

function short(n: number): string {
  if (n >= 1_000_000) return `${n / 1_000_000}M`
  return n >= 1000 ? `${n / 1000}k` : String(n)
}

export interface Series {
  name: string
  counts: number[]
}

export const seriesClasses = ['one', 'two', 'three']

// byHost sums the sources up for the two busiest hosts and all others.
export function byHost(sources: { host_name: string; events: number[] }[]): Series[] {
  const hosts = new Map<string, number[]>()
  for (const s of sources) {
    const sum = hosts.get(s.host_name)
    hosts.set(s.host_name, sum ? sum.map((n, i) => n + (s.events[i] ?? 0)) : s.events)
  }
  const total = (counts: number[]) => counts.reduce((a, b) => a + b, 0)
  const all = [...hosts].map(([name, counts]) => ({ name, counts })).toSorted((a, b) => total(b.counts) - total(a.counts))
  const others = all.slice(2)
  if (others.length < 2) return all
  return [...all.slice(0, 2), { name: `${others.length} others`, counts: others[0]?.counts.map((_, i) => others.reduce((sum, o) => sum + (o.counts[i] ?? 0), 0)) ?? [] }]
}

export function Key({ series, alerts = false }: { series: Series[]; alerts?: boolean }) {
  return (
    <div className="key">
      {series.map((s, i) => (
        <span key={s.name} className={seriesClasses[i]}>
          {visible(s.name)}
        </span>
      ))}
      {alerts && <span className="alarm">Alert raised</span>}
    </div>
  )
}

const plotHeight = 220

// Columns shows how many events there were, and above them the alerts of that time.
export function Columns({ steps, series, alerts = [], label }: { steps: Steps; series: Series[]; alerts?: RaisedAlert[]; label: string }) {
  const n = series[0]?.counts.length ?? 0
  const all = Array.from({ length: n }, (_, i) => i)
  const totals = all.map((i) => series.reduce((sum, s) => sum + (s.counts[i] ?? 0), 0))
  const lines = scale(Math.max(...totals, 1))
  const top = lines.at(-1) ?? 1
  const y = (value: number) => plotHeight * (1 - value / top)
  const pins = new Map<number, RaisedAlert[]>()
  for (const a of alerts) {
    const i = Math.floor((Date.parse(a.created_at) - Date.parse(steps.from)) / (steps.step * second))
    if (i >= 0 && i < n) pins.set(i, [...(pins.get(i) ?? []), a])
  }
  return (
    <div className="plot">
      <svg className="chart" width="36" height="244" aria-hidden="true">
        {lines.map((value) => (
          <text key={value} x="28" y={y(value) + 4} textAnchor="end">
            {short(value)}
          </text>
        ))}
      </svg>
      <svg className="chart" width="100%" height="244" role="img" aria-label={label}>
        {lines.map((value) => (
          <line key={value} className="grid-line" x1="0" x2="100%" y1={y(value)} y2={y(value)} />
        ))}
        {all.map((i) => {
          let below = 0
          return (
            <g className="col" key={i}>
              <title>{[stepName(steps, i), ...series.map((s) => `${visible(s.name)} ${count(s.counts[i] ?? 0)}`)].join(', ')}</title>
              {series.map((s, k) => {
                const value = s.counts[i] ?? 0
                if (value === 0) return null
                const bottom = y(below) - (below > 0 ? 2 : 0)
                below += value
                const height = Math.max(bottom - y(below), 1)
                return <rect key={s.name} className={seriesClasses[k]} x={percent(((i + 0.14) * 100) / n)} width={percent(72 / n)} y={bottom - height} height={height} rx={Math.min(2, height / 2)} />
              })}
            </g>
          )
        })}
        {labels(steps, n).map(({ i, text }) => (
          <text key={i} className="when" x={percent(((i + 0.5) * 100) / n)} y="240" textAnchor="middle">
            {text}
          </text>
        ))}
        {[...pins].map(([i, raised]) => (
          <Pin key={i} raised={raised} x={percent(((i + 0.5) * 100) / n)} y={Math.max(y(totals[i] ?? 0) - 12, 7)} />
        ))}
      </svg>
    </div>
  )
}

function Pin({ raised, x, y }: { raised: RaisedAlert[]; x: string; y: number }) {
  const worst = raised.reduce((a, b) => (b.risk_score > a.risk_score ? b : a))
  const name = raised
    .slice(0, 5)
    .map((a) => `${visible(a.title)}, risk ${a.risk_score}`)
    .join('\n')
  return (
    <Link to={`/alerts/${worst.id}`} aria-label={name}>
      <circle className={`pin ${levelClass(worst.level)}`} cx={x} cy={y} r="6">
        <title>{raised.length > 5 ? `${name}\nand ${raised.length - 5} more` : name}</title>
      </circle>
    </Link>
  )
}

// Volume shows one number for each step.
export function Volume({ steps, counts, what, label, zero = false }: { steps: Steps; counts: number[]; what: string; label: string; zero?: boolean }) {
  const n = counts.length
  const max = Math.max(...counts, 1)
  return (
    <svg className="chart volume" width="100%" height="80" role="img" aria-label={label}>
      <line className="base" x1="0" x2="100%" y1="56" y2="56" />
      {counts.map((value, i) => {
        // Few events look like few, also if there are no more than that.
        const height = value > 0 ? Math.max((54 * value) / Math.max(max, 6), 2) : 1
        if (value === 0 && !zero) return null
        return (
          // oxlint-disable-next-line react/no-array-index-key -- the step is what it is about
          <rect key={i} x={percent(((i + 0.05) * 100) / n)} width={percent(90 / n)} y={56 - height} height={height} rx={Math.min(2, height / 2)}>
            <title>{`${stepName(steps, i)}, ${many(value, what)}`}</title>
          </rect>
        )
      })}
      {labels(steps, n)
        // There is no room for the text below the last of many.
        .filter(({ i }) => i < n - 1 || n <= 8)
        .map(({ i, text }) => (
          <text key={i} className="when" x={percent(((i + 0.05) * 100) / n)} y="76">
            {text}
          </text>
        ))}
    </svg>
  )
}

const silence = 10 // minutes without an event that are worth showing

// Pulse shows the events of each minute in the last hour, and when they stopped.
export function Pulse({ name, counts, lastAt, height }: { name: string; counts: number[]; lastAt: string | undefined; height: number }) {
  const n = counts.length
  const max = Math.max(...counts, 1)
  const total = counts.reduce((a, b) => a + b, 0)
  const last = counts.findLastIndex((c) => c > 0)
  const quiet = n - 1 - last
  const isSilent = quiet >= silence
  const text = lastAt ? `Silent for ${shortLength(now() - Date.parse(lastAt))}` : 'Nothing yet'
  return (
    <svg className="pulse" width="100%" height={height} role="img" aria-label={`${visible(name)}: ${many(total, 'event')} in the last hour${isSilent ? `. ${text}` : ''}`}>
      {counts.map((value, i) => {
        const h = value > 0 ? Math.max((height * value) / max, 2) : 0
        return value > 0 ? (
          // oxlint-disable-next-line react/no-array-index-key -- the minute is what it is about
          <rect key={i} x={percent((i * 100) / n)} width={percent(66 / n)} y={height - h} height={h}>
            <title>{`${many(value, 'event')}, ${i === n - 1 ? 'now' : `${n - 1 - i} min ago`}`}</title>
          </rect>
        ) : null
      })}
      {isSilent && (
        <>
          <line className="gap" x1={percent(((last + 1) * 100) / n)} x2="100%" y1={height - 1} y2={height - 1} />
          <text className="gaptext" x="100%" y={height - 9} textAnchor="end">
            {text}
          </text>
        </>
      )}
    </svg>
  )
}

export function Spark({ days }: { days: number[] }) {
  const total = days.reduce((a, b) => a + b, 0)
  const max = Math.max(...days, 3)
  return (
    <svg className="spark" role="img" aria-label={`${many(total, 'alert')} in ${days.length} days`}>
      <title>{`${many(total, 'alert')} in ${days.length} days, ${days.at(-1) ?? 0} today`}</title>
      {days.map((value, i) => {
        const height = value > 0 ? 3 + (15 * value) / max : 3
        // oxlint-disable-next-line react/no-array-index-key -- the day is what it is about
        return <rect key={i} className={value > 0 ? undefined : 'z'} x={14 * i} width="10" y={20 - height} height={height} rx="1.5" />
      })}
    </svg>
  )
}

export function Bar({ share, level = '' }: { share: number; level?: string }) {
  return (
    <svg className={`bar ${level}`} aria-hidden="true">
      <rect className="track" width="100%" height="100%" rx="4" />
      {share > 0 && <rect className="fill" width={percent(Math.max(100 * share, 2))} height="100%" rx="4" />}
    </svg>
  )
}

// AlertTimeline has a mark for each alert of the last 24 hours.
export function AlertTimeline({ alerts }: { alerts: RaisedAlert[] }) {
  const end = now()
  const start = end - day
  const x = (at: number) => percent(2 + (96 * (at - start)) / day)
  const ticks = Array.from({ length: 6 }, (_, i) => Math.ceil(start / (4 * hour)) * 4 * hour + i * 4 * hour)
  return (
    // oxlint-disable-next-line jsx-a11y/prefer-tag-over-role -- a picture with links in it
    <svg width="100%" height="108" role="group" aria-label="Open alerts by time and risk">
      <line className="base" x1="0" x2="100%" y1="84" y2="84" />
      {ticks.map((at) => (
        <g key={at}>
          <text x={x(at)} y="104" textAnchor="middle">
            {clockTime(at)}
          </text>
          <line className="tick" x1={x(at)} x2={x(at)} y1="84" y2="88" />
        </g>
      ))}
      {alerts.map((a) => {
        const at = x(Date.parse(a.created_at))
        const y = 84 - 0.74 * a.risk_score
        return (
          <Link key={a.id} to={`/alerts/${a.id}`} className={`mark ${levelClass(a.level)}`} aria-label={`${visible(a.title)}, risk ${a.risk_score}`}>
            <title>{`${visible(a.title)}\nRisk ${a.risk_score}, ${age(a.created_at)}`}</title>
            <rect className="hit" x={at} y="0" width="24" height="84" transform="translate(-12)" />
            <line x1={at} x2={at} y1="84" y2={y} />
            <circle cx={at} cy={y} r="5" />
          </Link>
        )
      })}
    </svg>
  )
}

const markSteps = [1, 2, 5, 10, 20, 30].flatMap((n) => [n * second, n * minute]).concat([1, 2, 3, 6, 12, 24].map((n) => n * hour), [2, 7, 30, 365].map((n) => n * day))

// EventMarks has a mark for each event of an alert.
export function EventMarks({ times, level }: { times: string[]; level: string }) {
  const at = times.map((t) => Date.parse(t))
  const start = Math.min(...at)
  const length = Math.max(...at) - start
  const step = markSteps.toSorted((a, b) => a - b).find((s) => length / s <= 4) ?? 365 * day
  const n = Math.max(Math.ceil(length / step), 1)
  const x = (ms: number) => percent(1 + (98 * ms) / (n * step))
  const text = (i: number) => `+${shortSpan(i * step)}`
  return (
    <svg width="100%" height="52" className={levelClass(level)} role="img" aria-label={`${many(at.length, 'event')} in ${shortSpan(length)}`}>
      <line className="base" x1="0" x2="100%" y1="28" y2="28" />
      {at.map((time, i) => (
        // oxlint-disable-next-line react/no-array-index-key -- more than one event can have the same time
        <rect key={i} className="hitmark" x={x(time - start)} y="0" width="3" height="28" rx="1.5">
          <title>{clockTime(time, 8)}</title>
        </rect>
      ))}
      {Array.from({ length: n }, (_, i) => (
        <g key={i}>
          <text x={x(i * step)} y="48">
            {i === 0 ? clockTime(start, 8) : text(i)}
          </text>
          <line className="tick" x1={x(i * step)} x2={x(i * step)} y1="28" y2="32" />
        </g>
      ))}
    </svg>
  )
}
