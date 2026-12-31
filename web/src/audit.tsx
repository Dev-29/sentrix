// What people did, in sentences.
import {
  Check,
  Download,
  KeyRound,
  Lock,
  LogOut,
  type LucideIcon,
  NotebookPen,
  Package,
  ScrollText,
  Search,
  Server,
  ShieldCheck,
  Siren,
  Smartphone,
  UserRound,
  Users,
} from 'lucide-react'
import { type ReactNode, useMemo } from 'react'
import type { AuditEntry, Rule } from './api'
import { reasons } from './queue'
import { Link } from './router'
import { longLength, minute, shortTime } from './time'
import { Text, Tile, capital, useData } from './ui'

interface Deed {
  icon: LucideIcon
  tone?: string
  did: string // such as "closed"
  tried: string // such as "close"
  what?: ReactNode
}

function Code({ children }: { children: string }) {
  return (
    <code>
      <Text>{children}</Text>
    </code>
  )
}

function AlertLink({ id }: { id: string }) {
  return /^\d+$/.test(id) ? <Link to={`/alerts/${id}`}>alert {id}</Link> : <>an alert</>
}

// How long a Go duration such as 1h30m0s is.
function goDuration(text: string): string {
  const [, h = '0', m = '0', s = '0'] = /^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(text) ?? []
  const ms = (Number(h) * 3600 + Number(m) * 60 + Number(s)) * 1000
  return ms > 0 ? longLength(ms) : text
}

// The record of a search has its times first and then its filters.
function searched(e: AuditEntry): ReactNode {
  const [times = '', ...filters] = e.detail.split('; ')
  const [from = '', to = ''] = times.split(' to ')
  // A search for recent events also takes those whose clock is ahead.
  const ms = Math.min(Date.parse(to), Date.parse(e.at)) - Date.parse(from)
  // The two clocks can differ a little.
  const about = longLength(ms + minute)
  return (
    <>
      {ms > 0 ? about : 'the events'}
      {filters.length > 0 && (
        <>
          {' for '}
          <Code>{filters.join('; ')}</Code>
        </>
      )}
    </>
  )
}

function deed(e: AuditEntry, rules: ReadonlyMap<string, string>): Deed {
  const target = <Code>{e.target}</Code>
  const rule = /^[\da-f-]{36}$/.test(e.target) ? (
    <>
      the rule <Link to={`/rules/${e.target}`}>{rules.get(e.target) ? <Text>{rules.get(e.target) ?? ''}</Text> : e.target.slice(0, 8)}</Link>
    </>
  ) : (
    'a rule'
  )
  const role = e.detail === 'admin' || e.detail === 'analyst' ? `an ${e.detail}` : `a ${e.detail}`
  switch (e.action) {
    case 'login':
      return { icon: UserRound, did: 'logged in', tried: 'log in' }
    case 'logout':
      return { icon: LogOut, did: 'logged out', tried: 'log out' }
    case 'account.password':
      return { icon: Lock, tone: 'accent', did: 'changed their password', tried: 'change their password' }
    case 'account.codes.start':
      return { icon: Smartphone, did: 'started to set up one-time codes', tried: 'start to set up one-time codes' }
    case 'account.codes.confirm':
      return { icon: Smartphone, tone: 'accent', did: 'set up one-time codes', tried: 'set up one-time codes' }
    case 'alert.investigate':
      return { icon: Siren, tone: 'accent', did: 'started investigating', tried: 'start investigating', what: <AlertLink id={e.target} /> }
    case 'alert.close':
      return {
        icon: Check,
        tone: 'ok',
        did: 'closed',
        tried: 'close',
        what: (
          <>
            <AlertLink id={e.target} /> as {reasons[e.detail] ?? <Code>{e.detail}</Code>}
          </>
        ),
      }
    case 'alert.note':
      return { icon: NotebookPen, did: 'wrote a note on', tried: 'write a note on', what: <AlertLink id={e.target} /> }
    case 'search':
      return { icon: Search, did: 'searched', tried: 'search', what: searched(e) }
    case 'search.export':
      return { icon: Download, did: 'exported', tried: 'export', what: searched(e) }
    case 'rule.save':
      return { icon: ShieldCheck, tone: 'accent', did: 'saved', tried: 'save', what: rule }
    case 'rule.enable':
      return { icon: ShieldCheck, tone: 'ok', did: 'turned on', tried: 'turn on', what: rule }
    case 'rule.disable':
      return { icon: ShieldCheck, tone: 'high', did: 'turned off', tried: 'turn off', what: rule }
    case 'suppression.add':
      return {
        icon: ShieldCheck,
        tone: 'medium',
        did: 'suppressed alerts of',
        tried: 'suppress alerts of',
        what: (
          <>
            {rule}: <Code>{e.detail}</Code>
          </>
        ),
      }
    case 'suppression.end':
      return { icon: ShieldCheck, did: 'ended', tried: 'end', what: <>suppression {target}</> }
    case 'agent.token':
      return { icon: KeyRound, tone: 'accent', did: 'created an agent token', tried: 'create an agent token', what: e.detail && <>valid for {goDuration(e.detail)}</> }
    case 'agent.package':
      return { icon: Package, tone: 'accent', did: 'downloaded', tried: 'download', what: <>the agent package {target}</> }
    case 'agent.revoke':
      return { icon: Server, tone: 'high', did: 'revoked', tried: 'revoke', what: <>the agent {target}</> }
    case 'user.create':
      return {
        icon: Users,
        tone: 'accent',
        did: 'added',
        tried: 'add',
        what: (
          <>
            {target} as {role}
          </>
        ),
      }
    case 'user.role':
      return {
        icon: Users,
        tone: 'accent',
        did: 'made',
        tried: 'make',
        what: (
          <>
            {target} {role}
          </>
        ),
      }
    case 'user.disable':
      return { icon: Users, tone: 'high', did: 'disabled the user', tried: 'disable the user', what: target }
    case 'user.enable':
      return { icon: Users, tone: 'ok', did: 'enabled the user', tried: 'enable the user', what: target }
    case 'user.reset':
      return { icon: Users, tone: 'medium', did: 'reset the password of', tried: 'reset the password of', what: target }
    default:
      return { icon: ScrollText, did: 'did', tried: 'do', what: <Code>{[e.action, e.target, e.detail].filter(Boolean).join(' · ')}</Code> }
  }
}

export const commandLine = 'cli:'

export function personOf(e: AuditEntry): string {
  return e.actor.startsWith(commandLine) ? e.actor.slice(commandLine.length) : e.actor
}

// Sentence says what an entry of the audit log is about, with or without who it was.
function Sentence({ entry, deed: d, withName }: { entry: AuditEntry; deed: Deed; withName: boolean }) {
  const failed = entry.result !== 'done'
  const verb = failed ? `tried to ${d.tried}` : d.did
  const comma = entry.action === 'agent.token' && d.what ? ',' : ''
  return (
    <>
      {withName && <b>{entry.actor ? <Text>{personOf(entry)}</Text> : 'Someone'}</b>} {withName ? verb : capital(verb)}
      {comma}
      {d.what && <> {d.what}</>}
      {!withName && entry.action === 'login' && entry.address && (
        <>
          {' from '}
          <code>{entry.address}</code>
        </>
      )}
      {entry.result.startsWith('failed: ') && (
        <span className="k">
          : <Text>{entry.result.slice('failed: '.length)}</Text>
        </span>
      )}
    </>
  )
}

function toneOf(e: AuditEntry, d: Deed) {
  return e.result.startsWith('failed') ? 'high' : e.result === 'done' ? d.tone : undefined
}

export function AuditSentence({ entry, rules }: { entry: AuditEntry; rules: ReadonlyMap<string, string> }) {
  const d = deed(entry, rules)
  return (
    <div className="row nowrap">
      <Tile icon={d.icon} tone={toneOf(entry, d)} />
      <span className="sentence">
        <Sentence entry={entry} deed={d} withName />
      </span>
    </div>
  )
}

// AuditRail shows what one person did.
export function AuditRail({ entries }: { entries: AuditEntry[] }) {
  const hasRules = entries.some((e) => e.action.startsWith('rule.') || e.action === 'suppression.add')
  const { data } = useData<{ rules: Rule[] }>(hasRules ? '/api/rules' : undefined)
  const rules = useMemo(() => new Map(data?.rules.map((r) => [r.id, r.title])), [data])
  return (
    <ul className="rail">
      {entries.map((e) => {
        const d = deed(e, rules)
        return (
          <li key={e.id}>
            <Tile icon={d.icon} tone={toneOf(e, d)} />
            <div>
              <p>
                <Sentence entry={e} deed={d} withName={false} />
              </p>
            </div>
            <time>{shortTime(e.at)}</time>
          </li>
        )
      })}
    </ul>
  )
}
