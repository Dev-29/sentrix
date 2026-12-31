// What the events of an alert say, in a sentence and as a chain of steps. Everything
// here comes from the events. If they don't fit a known pattern, it says less.
import {
  Command,
  Cpu,
  Eraser,
  FileLock,
  Globe,
  KeyRound,
  type LucideIcon,
  MessageSquareReply,
  Server,
  ShieldX,
  Terminal,
  UserRound,
} from 'lucide-react'
import type { ReactNode } from 'react'
import type { Alert, Evidence, LogEvent } from './api'
import { everythingWith } from './query'
import { Link } from './router'
import { longSpan } from './time'
import { Text, Tile, levelClass, many } from './ui'

// valueOf returns a field or an attribute of an event.
export function valueOf(event: LogEvent, name: string): string {
  return event.fields[name] ?? event.attributes?.[name.replace(/^attributes\./, '')] ?? ''
}

function valuesOf(events: LogEvent[], name: string): string[] {
  return [...new Set(events.map((e) => valueOf(e, name)).filter(Boolean))]
}

const readers = ['cat', 'less', 'more', 'head', 'tail', 'grep', 'cp', 'strings', 'xxd', 'od', 'base64', 'awk', 'sed', 'vi', 'vim', 'nano', 'unshadow']
const secrets = ['/etc/shadow', '/etc/gshadow', '/etc/shadow-', '/etc/gshadow-']

const baseName = (path: string) => path.split('/').at(-1) ?? path

function parseCommand(line: string): { program: string; file: string; reads: boolean } {
  const [program = '', ...args] = line.split(/\s+/)
  return { program, file: args.findLast((a) => a.startsWith('/')) ?? '', reads: readers.includes(baseName(program)) }
}

const fileVerbs: Record<string, string> = {
  file_open: 'open',
  file_write: 'write',
  file_create: 'create',
  file_delete: 'delete',
  file_rename: 'rename',
  file_change: 'change',
}

// recorded says what auditd recorded. Its raw text is hard to read.
function recorded(v: (name: string) => string): string {
  const action = v('event.action')
  if (action === 'process_start') return v('process.command_line')
  const verb = fileVerbs[action]
  if (!verb) return [action.replaceAll('_', ' '), v('service.name') || v('user.target.name') || v('process.command_line')].filter(Boolean).join(': ')
  let end = ''
  if (v('event.outcome') === 'failure') end = ['-1', '-13'].includes(v('audit.exit')) ? ' (refused)' : ' (failed)'
  return `${v('process.name')}: ${verb} ${v('file.path')}${end}`
}

// oneLine says in a few words what an event is about.
export function oneLine(event: LogEvent): string {
  const v = (name: string) => valueOf(event, name)
  const action = v('event.action')
  if (action === 'sudo_command' && v('process.command_line')) {
    const line = v('process.command_line')
    const [program = ''] = line.split(' ', 1)
    return baseName(program) + line.slice(program.length)
  }
  if (v('http.request.method')) return [v('http.request.method'), v('url.path') + (v('url.query') ? `?${v('url.query')}` : ''), v('http.response.status_code')].join(' ')
  if (action === 'log_cleared' && v('winlog.cleared_channel')) return `Log ${v('winlog.cleared_channel')} cleared`
  if (v('audit.type')) return recorded(v) || v('raw')
  return v('message') || v('raw')
}

// who says who an event is about.
export function who(event: LogEvent): string {
  const user = valueOf(event, 'user.name')
  const target = valueOf(event, 'user.target.name')
  if (user && target && target !== user) return `${user} as ${target}`
  return user || valueOf(event, 'source.ip')
}

export interface Step {
  label: string
  value: string
  icon: LucideIcon
  field?: string // to search for all events with the value
}

export interface Story {
  sentence: ReactNode
  steps: Step[] // the last one is what the attacker reached
}

function Name({ children }: { children: string }) {
  return (
    <b>
      <Text>{children.length > 120 ? `${children.slice(0, 120)}…` : children}</Text>
    </b>
  )
}

// howOften ends a sentence.
function howOften(n: number, ms: number): string {
  if (n < 2) return ''
  return ms >= 1000 ? `, ${n} times in ${longSpan(ms)}` : `, ${n} times`
}

export function tellStory(alert: Alert, evidence: Evidence[]): Story {
  const events = evidence.flatMap((e) => (e.event ? [e.event] : []))
  const group = (field: string) => alert.group.find((g) => g.field === field)?.value ?? ''
  const all = (field: string) => (group(field) ? [group(field)] : valuesOf(events, field))
  // The value if there is only one, or how many there are.
  const oneOf = (field: string, noun: string): ReactNode => {
    const values = all(field)
    return values.length === 1 ? <Name>{values[0] ?? ''}</Name> : many(values.length, noun)
  }
  const step = (label: string, field: string, icon: LucideIcon, noun: string, search = field): Step[] => {
    const values = all(field)
    if (values.length === 0) return []
    return [values.length === 1 ? { label, value: values[0] ?? '', icon, field: search } : { label, value: many(values.length, noun), icon }]
  }
  const host = step('On host', 'host.name', Server, 'host')
  const onHost = all('host.name').length > 0 ? <> on {oneOf('host.name', 'host')}</> : null
  const n = alert.events
  const often = howOften(n, Date.parse(alert.last_event_at) - Date.parse(alert.first_event_at))
  const actions = valuesOf(events, 'event.action')
  const failures = events.filter((e) => valueOf(e, 'event.outcome') === 'failure').length

  if (n === 0) {
    const detail = alert.detail ? `${alert.detail.charAt(0).toUpperCase()}${alert.detail.slice(1)}.` : ''
    return { sentence: <Text>{detail || alert.title}</Text>, steps: [...step('Log', 'source_type', Terminal, 'log'), ...host] }
  }
  if (events.length > 0 && actions.length === 1 && actions[0] === 'sudo_command') {
    const lines = valuesOf(events, 'process.command_line')
    const { program, file, reads } = parseCommand(lines[0] ?? '')
    const refused = failures === events.length
    const target = all('user.target.name')
    const ran = lines.length === 1 ? <Name>{oneLine(events[0] as LogEvent)}</Name> : many(lines.length, 'command')
    const isHashes = lines.length === 1 && reads && secrets.includes(file)
    const verb = refused ? 'tried to' : ''
    return {
      sentence: (
        <>
          {oneOf('user.name', 'user')} {verb} {isHashes ? <>read the password hashes</> : <>{refused ? 'run' : 'ran'} {ran}</>}
          {onHost}
          {target.length === 1 && <> as {target[0] === 'root' ? 'root' : <Name>{target[0] ?? ''}</Name>}</>}
          {often}
        </>
      ),
      steps: [
        ...step('User', 'user.name', UserRound, 'user'),
        ...step('Terminal', 'process.tty', Terminal, 'terminal', 'attributes.process.tty'),
        { label: refused ? 'Was refused by' : `Became ${target.length === 1 ? target[0] : 'another user'} with`, value: 'sudo', icon: refused ? ShieldX : KeyRound, field: 'process.name' },
        ...(lines.length === 1
          ? [
              { label: refused ? 'Tried to run' : 'Ran', value: program, icon: Command, field: 'process.executable' },
              ...(file ? [{ label: reads ? 'Read' : 'With', value: file, icon: FileLock }] : []),
            ]
          : [{ label: 'Ran', value: many(lines.length, 'command'), icon: Command }, ...host]),
      ],
    }
  }
  if (actions.length === 1 && actions[0] === 'log_cleared') {
    return {
      sentence: (
        <>
          {all('user.name').length > 0 ? oneOf('user.name', 'user') : 'Someone'} deleted the events of the log {oneOf('winlog.cleared_channel', 'log')}
          {onHost}
          {often}
        </>
      ),
      steps: [...step('User', 'user.name', UserRound, 'user'), ...host, ...step('Cleared the log', 'winlog.cleared_channel', Eraser, 'log', 'attributes.winlog.cleared_channel')],
    }
  }
  if (events.some((e) => valueOf(e, 'http.request.method'))) {
    return {
      sentence: (
        <>
          {oneOf('source.ip', 'address')} requested {oneOf('url.path', 'path')}
          {onHost}
          {often}
        </>
      ),
      steps: [
        ...step('From', 'source.ip', Globe, 'address'),
        ...step('Asked for', 'url.path', Command, 'path', 'attributes.url.path'),
        ...step('Got the status', 'http.response.status_code', MessageSquareReply, 'different one', 'attributes.http.response.status_code'),
        ...host,
      ],
    }
  }
  if (events.length > 0 && events.every((e) => valueOf(e, 'event.category') === 'authentication')) {
    const from = all('source.ip')
    const successes = events.filter((e) => valueOf(e, 'event.outcome') === 'success')
    const got = valuesOf(successes, 'user.name')
    const programs = valuesOf(events, 'process.name')
    const as = <>as {oneOf('user.name', 'different user')}</>
    let sentence: ReactNode
    if (from.length === 0) {
      sentence = (
        <>
          {oneOf('user.name', 'user')} {failures > 0 ? `entered ${failures === 1 ? 'a wrong password' : `${failures} wrong passwords`}` : 'logged in'}
          {programs.length === 1 && <> for <Name>{programs[0] ?? ''}</Name></>}
          {onHost}
          {failures > 0 && successes.length > 0 && ' and then the right one'}
          {failures === 0 && often}
        </>
      )
    } else if (successes.length === 0) {
      sentence = (
        <>
          {oneOf('source.ip', 'address')} tried to log in to {oneOf('host.name', 'host')} {as} and failed{often}
        </>
      )
    } else {
      sentence = (
        <>
          {got.length === 1 ? <Name>{got[0] ?? ''}</Name> : 'Someone'} logged in to {oneOf('host.name', 'host')} from{' '}
          {alert.threat_match ? <>an address on a threat list</> : oneOf('source.ip', 'address')}
          {failures > 0 ? `, after ${many(failures, 'failure')}` : often}
        </>
      )
    }
    return {
      sentence,
      steps: [
        ...step('From', 'source.ip', Globe, 'address'),
        ...step(from.length > 0 ? 'As user' : 'User', 'user.name', UserRound, 'user'),
        ...step('With', 'process.name', Cpu, 'program'),
        ...(failures > 0 ? [{ label: 'Failed', value: many(failures, 'time'), icon: ShieldX }] : []),
        ...step(successes.length > 0 ? 'Logged in to' : 'Tried to log in to', 'host.name', Server, 'host'),
      ],
    }
  }
  return {
    sentence: (
      <>
        {many(n, 'event')}
        {alert.more_events && ' or more'}
        {all('user.name').length > 0 && <> of {oneOf('user.name', 'user')}</>}
        {all('source.ip').length > 0 && <> from {oneOf('source.ip', 'address')}</>}
        {onHost}
        {n > 1 && Date.parse(alert.last_event_at) - Date.parse(alert.first_event_at) >= 1000 && ` in ${longSpan(Date.parse(alert.last_event_at) - Date.parse(alert.first_event_at))}`}
      </>
    ),
    steps: [
      ...step('From', 'source.ip', Globe, 'address'),
      ...step('User', 'user.name', UserRound, 'user'),
      ...step('Process', 'process.name', Cpu, 'process', 'process.name'),
      ...host,
    ],
  }
}

export function Chain({ steps, level }: { steps: Step[]; level: string }) {
  return (
    <ul className={`chain ${levelClass(level)}`}>
      {steps.map((s, i) => {
        const isTarget = i === steps.length - 1
        const inside = (
          <>
            <Tile icon={s.icon} tone={isTarget ? levelClass(level) : ''} />
            <span>
              <small>{s.label}</small>
              <b>
                <Text>{s.value.length > 120 ? `${s.value.slice(0, 120)}…` : s.value}</Text>
              </b>
            </span>
          </>
        )
        return (
          <li key={s.label} className={isTarget ? 'target' : undefined}>
            {s.field && s.value.length <= 300 ? <Link to={everythingWith(s.field, s.value)}>{inside}</Link> : <div>{inside}</div>}
          </li>
        )
      })}
    </ul>
  )
}
