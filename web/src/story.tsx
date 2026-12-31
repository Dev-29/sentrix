// What the events of an alert say, in a sentence and as a chain of steps. Everything
// here comes from the events. If they don't fit a known pattern, it says less.
import {
  Bug,
  Cog,
  Command,
  Cpu,
  Eraser,
  FileLock,
  FileWarning,
  Globe,
  KeyRound,
  type LucideIcon,
  MessageSquareReply,
  Server,
  ShieldX,
  Terminal,
  UserPlus,
  UserRound,
  UsersRound,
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

// What a program did, as Sysmon records it: the verb, and the field with the thing it did it to.
const deeds: Record<string, { verb: string; field: string; noun: string; icon: LucideIcon }> = {
  network_connection: { verb: 'connected to', field: 'destination.ip', noun: 'address', icon: Globe },
  dns_query: { verb: 'asked for the address of', field: 'dns.question.name', noun: 'name', icon: Globe },
  file_create: { verb: 'created', field: 'file.path', noun: 'file', icon: FileWarning },
  file_delete: { verb: 'deleted', field: 'file.path', noun: 'file', icon: FileWarning },
  file_time_change: { verb: 'changed the time of', field: 'file.path', noun: 'file', icon: FileWarning },
  file_stream_create: { verb: 'attached data to', field: 'file.path', noun: 'file', icon: FileWarning },
  registry_create: { verb: 'created the registry key', field: 'registry.path', noun: 'key', icon: Cog },
  registry_delete: { verb: 'deleted from the registry', field: 'registry.path', noun: 'key', icon: Cog },
  registry_rename: { verb: 'renamed in the registry', field: 'registry.path', noun: 'key', icon: Cog },
  registry_set: { verb: 'changed the registry value', field: 'registry.path', noun: 'value', icon: Cog },
  process_access: { verb: 'opened the running program', field: 'process.target.executable', noun: 'program', icon: Cpu },
  remote_thread: { verb: 'started code inside', field: 'process.target.executable', noun: 'program', icon: Cpu },
  pipe_create: { verb: 'opened the pipe', field: 'winlog.event_data.PipeName', noun: 'pipe', icon: Terminal },
  pipe_connect: { verb: 'connected to the pipe', field: 'winlog.event_data.PipeName', noun: 'pipe', icon: Terminal },
}

// inWindows says what an event of Windows is about. Its raw text is XML.
function inWindows(v: (name: string) => string): string {
  const program = v('process.name') || v('process.executable') || 'A program'
  const refused = v('event.outcome') === 'failure'
  const malware = [v('malware.name') || 'malware', v('file.path') && `in ${v('file.path')}`].filter(Boolean).join(' ')
  const deed = deeds[v('event.action')]
  if (deed && v(deed.field)) {
    const port = v('destination.port') && `, port ${v('destination.port')}`
    if (v('network.direction') === 'inbound') return `${v('source.ip')} connected to ${program}${port}`
    return `${program} ${deed.verb} ${v(deed.field)}${port}${v('registry.data') && ` to ${v('registry.data')}`}${refused ? ', without success' : ''}`
  }
  switch (v('event.action')) {
    case 'process_start':
      return v('process.command_line') || v('process.executable')
    case 'windows_logon':
      return `${refused ? 'Failed login' : 'Login'} as ${v('user.name')}${v('source.ip') && ` from ${v('source.ip')}`}`
    case 'service_installed':
      return `Service ${v('service.name')} installed: ${v('service.command_line')}`
    case 'account_created':
      return `Account ${v('user.target.name')} created`
    case 'group_member_added':
      return `${v('user.target.name')} added to the group ${v('user.target.group.name')}`
    case 'group_members_listed':
      return `${program} asked who is in the group ${v('user.target.group.name')}`
    case 'audit_policy_changed':
      return 'Changed what Windows records'
    case 'wmi_subscription_change':
      return `Changed what WMI runs by itself: ${v('winlog.event_data.Destination') || v('winlog.event_data.Query') || v('winlog.event_data.Consumer')}`
    case 'driver_load':
      return `Loaded the driver ${v('file.path')}`
    case 'process_tampering':
      return `The running program ${program} was changed: ${v('winlog.event_data.Type')}`
    case 'sysmon_state_change':
      return `Sysmon: ${v('winlog.event_data.State')}`
    case 'sysmon_config_change':
      return `Sysmon has other settings: ${v('winlog.event_data.Configuration')}`
    case 'sysmon_error':
      return `Sysmon reports an error: ${v('winlog.event_data.Description')}`
    case 'powershell_script':
      return v('winlog.event_data.ScriptBlockText').trim()
    case 'malware_found':
      return `Found ${malware}`
    case 'malware_handled':
      return `${refused ? 'Couldn’t remove or block' : 'Removed or blocked'} ${malware}`
    case 'antivirus_disabled':
      return 'A part of Microsoft Defender was turned off'
    case 'antivirus_setting_changed':
      if (refused) return `Defender refused a change: ${v('winlog.event_data.Value')}`
      return `Setting of Defender ${v('winlog.event_data.New Value') ? `changed: ${v('winlog.event_data.New Value')}` : `removed: ${v('winlog.event_data.Old Value')}`}`
  }
  return ''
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
  if (v('winlog.event_id')) return inWindows(v) || v('message') || v('raw')
  return v('message') || v('raw')
}

// who says who an event is about.
export function who(event: LogEvent): string {
  const user = valueOf(event, 'user.name')
  // Elsewhere, the target is an account that the user changed.
  const target = valueOf(event, 'event.category') === 'configuration' ? '' : valueOf(event, 'user.target.name')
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
  const windows = events.length > 0 && events.every((e) => valueOf(e, 'winlog.event_id'))
  const someone = all('user.name').length > 0 ? oneOf('user.name', 'user') : 'Someone'
  const user = step('User', 'user.name', UserRound, 'user')
  const attribute = (label: string, name: string, icon: LucideIcon, noun: string) => step(label, name, icon, noun, `attributes.${name}`)
  if (windows && actions.length === 1 && actions[0] === 'process_start') {
    const lines = all('process.command_line')
    return {
      sentence: (
        <>
          {someone} ran {lines.length > 0 ? oneOf('process.command_line', 'command') : oneOf('process.executable', 'program')}
          {onHost}
          {often}
        </>
      ),
      steps: [
        ...user,
        ...step('Started by', 'process.parent.name', Cpu, 'program'),
        ...step('Program', 'process.name', Terminal, 'program'),
        ...host,
        ...step('Command', 'process.command_line', Command, 'command'),
      ],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'group_members_listed') {
    return {
      sentence: (
        <>
          {oneOf('process.name', 'program')} asked who is in {oneOf('user.target.group.name', 'different group')}
          {onHost}
          {all('user.name').length > 0 && <> as {oneOf('user.name', 'user')}</>}
          {often}
        </>
      ),
      steps: [...user, ...step('With', 'process.name', Cpu, 'program'), ...host, ...attribute('Looked at', 'user.target.group.name', UsersRound, 'group')],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'account_created') {
    return {
      sentence: (
        <>
          {someone} created {all('user.target.name').length === 1 && 'the account '}
          {oneOf('user.target.name', 'account')}
          {onHost}
        </>
      ),
      steps: [...user, ...host, ...attribute('Created', 'user.target.name', UserPlus, 'account')],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'group_member_added') {
    return {
      sentence: (
        <>
          {someone} added {oneOf('user.target.name', 'account')} to {all('user.target.group.name').length === 1 && 'the group '}
          {oneOf('user.target.group.name', 'group')}
          {onHost}
        </>
      ),
      steps: [...user, ...host, ...attribute('Added', 'user.target.name', UserPlus, 'account'), ...attribute('To the group', 'user.target.group.name', UsersRound, 'group')],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'service_installed') {
    return {
      sentence: (
        <>
          {someone} installed {all('service.name').length === 1 && 'the service '}
          {oneOf('service.name', 'service')}
          {onHost}
          {all('service.command_line').length === 1 && <>, which starts {oneOf('service.command_line', 'command')}</>}
        </>
      ),
      steps: [...user, ...host, ...attribute('New service', 'service.name', Cog, 'service'), ...attribute('Starts', 'service.command_line', Command, 'command')],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'audit_policy_changed') {
    return {
      sentence: (
        <>
          {someone} changed what Windows records{onHost}
          {often}
        </>
      ),
      steps: [...user, ...host, { label: 'Changed', value: 'What Windows records', icon: Eraser }],
    }
  }
  const deed = actions.length === 1 ? deeds[actions[0] ?? ''] : undefined
  if (windows && deed) {
    const from = events.every((e) => valueOf(e, 'network.direction') === 'inbound')
    const target = from ? step('From', 'source.ip', Globe, 'address') : step('To', deed.field, deed.icon, deed.noun, deed.field === 'destination.ip' ? deed.field : `attributes.${deed.field}`)
    const program = all('process.name').length > 0 ? oneOf('process.name', 'program') : 'A program'
    return {
      sentence: from ? (
        <>
          {oneOf('source.ip', 'address')} connected to {program}
          {onHost}
          {often}
        </>
      ) : (
        <>
          {program} {deed.verb} {oneOf(deed.field, deed.noun)}
          {all('registry.data').length === 1 && all(deed.field).length === 1 && <> to {oneOf('registry.data', 'value')}</>}
          {onHost}
          {all('user.name').length > 0 && <> as {oneOf('user.name', 'user')}</>}
          {often}
        </>
      ),
      steps: [...(from ? target : user), ...step('Program', 'process.name', Cpu, 'program'), ...host, ...(from ? [] : target)],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'wmi_subscription_change') {
    return {
      sentence: (
        <>
          {someone} changed what WMI runs by itself{onHost}
          {often}
        </>
      ),
      steps: [...user, ...host, ...attribute('Runs', 'winlog.event_data.Destination', Command, 'command')],
    }
  }
  if (windows && actions.every((a) => a.startsWith('sysmon_'))) {
    return {
      sentence: (
        <>
          Sysmon was stopped, has other settings or doesn’t work{onHost}
          {often}
        </>
      ),
      steps: [...host, { label: 'Changed', value: 'What Sysmon records', icon: Eraser }],
    }
  }
  if (windows && actions.length === 1 && actions[0] === 'powershell_script') {
    return {
      sentence: (
        <>
          PowerShell ran {n === 1 ? 'a part of a script that matches' : `${many(n, 'part')} of scripts that match`} the rule{onHost}
        </>
      ),
      steps: [...attribute('Script', 'file.path', Terminal, 'file'), ...step('With', 'winlog.provider_name', Cpu, 'program', 'attributes.winlog.provider_name'), ...host],
    }
  }
  if (windows && events.every((e) => valueOf(e, 'event.category') === 'malware')) {
    const handled = events.filter((e) => valueOf(e, 'event.action') === 'malware_handled')
    const failed = handled.filter((e) => valueOf(e, 'event.outcome') === 'failure').length
    return {
      sentence: (
        <>
          Microsoft Defender found {all('malware.name').length > 0 ? oneOf('malware.name', 'kind') : 'malware'}
          {onHost}
          {failed > 0 ? ' and couldn’t remove or block it every time' : handled.length > 0 && ' and removed or blocked it'}
        </>
      ),
      steps: [...user, ...attribute('In', 'file.path', FileWarning, 'file'), ...host, ...attribute('Found', 'malware.name', Bug, 'kind')],
    }
  }
  if (windows && actions.every((a) => a.startsWith('antivirus_'))) {
    const refused = failures === events.length
    return {
      sentence: (
        <>
          {refused ? 'Someone tried to weaken Microsoft Defender' : 'Microsoft Defender was turned off or weakened'}
          {onHost}
          {refused && ', and it refused'}
          {often}
        </>
      ),
      steps: [...host, { label: refused ? 'Tried to weaken' : 'Weakened', value: 'Microsoft Defender', icon: ShieldX }],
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
