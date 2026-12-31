// The types of the API and the only place that sends requests.

export type Role = 'viewer' | 'analyst' | 'admin'

export interface Session {
  name: string
  role: Role
  must_change_password: boolean
  has_codes: boolean
  ready: boolean
}

export interface GroupValue {
  field: string
  value: string
}

export interface Alert {
  id: number
  rule_id: string
  title: string
  level: string
  status: string
  close_reason?: string
  risk_score: number
  group: GroupValue[]
  detail?: string
  first_event_at: string
  last_event_at: string
  created_at: string
  asset_criticality?: string
  threat_match: boolean
  suppression_id?: number
  events: number
  more_events: boolean
}

export interface AlertDetail extends Alert {
  notes: { author: string; text: string; at: string }[]
  notifications: { channel: string; sent_at?: string; failed_attempts: number; last_error?: string }[]
}

export interface LogEvent {
  id: string
  time: string
  fields: Record<string, string>
  attributes?: Record<string, string>
  shortened: boolean
}

export interface Evidence {
  event_id: string
  time: string
  step?: string
  event: LogEvent | null
}

export interface Filter {
  field: string
  op: string
  value: string
  not: boolean
}

export interface SearchRequest {
  from: string
  to: string
  filters: Filter[]
  after?: string
  summary?: boolean
}

// Steps says what time a list of counts is about.
export interface Steps {
  from: string
  step: number // seconds
}

export interface Summary extends Steps {
  error?: string
  total: number
  counts: number[]
  fields: { name: string; values: { value: string; events: number }[] }[]
}

export interface SearchPage {
  events: LogEvent[]
  next?: string
  searched_to?: string
  summary?: Summary
}

export interface FieldInfo {
  name: string
  type: string
}

export interface Rule {
  id: string
  format: string
  title: string
  level: string
  enabled: boolean
  last_run_at?: string
  last_error?: string
  description?: string
  tags: string[]
}

export interface RuleInList extends Rule {
  days: number[] // alerts on each of the last days, today last
}

export interface Suppression {
  id: number
  condition: string
  owner: string
  reason: string
  created_at: string
  expires_at: string
  active: boolean
  alerts: number
}

export interface RuleDetail extends Rule {
  source: string
  suppressions: Suppression[]
}

export interface Agent {
  id: string
  host_name: string
  version: string
  state: 'working' | 'enrolled' | 'stopped' | 'revoked'
  buffer_bytes: number
  buffer_max_bytes: number
  created_at: string
  last_seen_at?: string
  last_event_at?: string
}

export interface AgentList {
  agents: Agent[]
  addresses: string[] // that a package can be for
  only_here: boolean // other computers can't reach the gateway
}

export type System = 'linux' | 'windows'

export interface Token {
  token: string
  fingerprint: string
  expires_at: string
}

export interface Health {
  queue_error?: string
  pending: number
  events_error?: string
  sources: { agent_id: string; host_name: string; source_type: string; events: number; failed: number; last_at: string }[]
  failing_rules: Rule[]
  last_run_at?: string
  notifications: { waiting: number; failing: number; since?: string }
}

export interface User extends Session {
  created_at: string
  last_seen_at?: string
  disabled: boolean
}

export interface AuditEntry {
  id: number
  at: string
  actor: string
  address?: string
  action: string
  target: string
  detail: string
  result: string
}

export interface AuditPage {
  entries: AuditEntry[]
  next?: number
  today?: { people: number; hours: number[] }
}

export interface Status {
  open: number
  new: number
  stopped_agents: number
  failing_rules: number
  last_run_at?: string
  now: string
}

export interface Risk {
  name: string
  risk_score: number
  level: string
  title: string
  alerts: number
  last_event_at: string
}

export interface RaisedAlert {
  id: number
  title: string
  level: string
  risk_score: number
  open: boolean
  created_at: string
}

export interface Overview extends Steps {
  open: { rule_id: string; level: string; alerts: number }[]
  hosts: Risk[]
  users: Risk[]
  raised: RaisedAlert[] // oldest first
}

export interface Activity extends Steps {
  sources: { agent_id: string; host_name: string; source_type: string; events: number[] }[]
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, message: string, code = '') {
    super(message)
    this.status = status
    this.code = code
  }
}

// Called if the session has ended, or if the user has to do something first.
let sessionChanged = () => {}

export function onSessionChange(f: () => void) {
  sessionChanged = f
}

async function send(method: string, path: string, body: unknown, signal: AbortSignal | undefined): Promise<Response> {
  const init: RequestInit = { method, signal: signal ?? null, credentials: 'same-origin' }
  if (method !== 'GET') {
    init.headers = { 'Content-Type': 'application/json' }
    init.body = JSON.stringify(body ?? {})
  }
  let response: Response
  try {
    response = await fetch(path, init)
  } catch (error) {
    if (signal?.aborted) throw error
    throw new ApiError(0, "The server doesn't answer. Check that it is running and that you are connected.")
  }
  if (response.ok) return response
  const answer: unknown = await response.json().catch(() => null)
  const { error = `The server answered with status ${response.status}.`, code = '' } = (answer ?? {}) as { error?: string; code?: string }
  if (code) sessionChanged()
  throw new ApiError(response.status, sentence(error), code)
}

function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? '' : '.')
}

export async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await send('GET', path, undefined, signal)
  return (await response.json()) as T
}

export async function post<T = null>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await send('POST', path, body, signal)
  return (await response.json()) as T
}

// download saves the matching events as a file. It returns whether all fit in.
export async function download(request: SearchRequest): Promise<boolean> {
  const response = await save('/api/search/csv', request)
  return response.headers.get('Export-Complete') === 'true'
}

// downloadPackage saves the file that installs the agent on another computer.
export async function downloadPackage(system: System, address: string): Promise<void> {
  await save('/api/agents/package', { system, address })
}

// save sends a request and saves the answer as a file.
async function save(path: string, body: unknown): Promise<Response> {
  const response = await send('POST', path, body, undefined)
  const name = /filename=([\w.-]+)/.exec(response.headers.get('Content-Disposition') ?? '')?.[1] ?? 'download'
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  URL.revokeObjectURL(url)
  return response
}
