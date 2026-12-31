// The frame around every page: the navigation, the quick search and the clock.
import { Activity, Clock, LayoutDashboard, LogOut, type LucideIcon, ScrollText, Search, Server, ShieldCheck, Siren, Users } from 'lucide-react'
import { type KeyboardEvent, type ReactNode, useEffect, useRef, useState } from 'react'
import { type Filter, post } from './api'
import { guesses, searchPath } from './query'
import { Link, navigate } from './router'
import { age, clockTime, minute, now } from './time'
import { Avatar, Icon, Text, capital, many, useMay, useSession, useSite } from './ui'

function NavLink({ to, path, icon, label, children }: { to: `/${string}`; path: string; icon: LucideIcon; label: string; children?: ReactNode }) {
  const here = path === to || path.startsWith(`${to}/`)
  return (
    <li>
      <Link to={to} aria-current={here ? 'page' : undefined}>
        <Icon of={icon} />
        <span>{label}</span>
        {children}
      </Link>
    </li>
  )
}

function Count({ n, what, warn = false }: { n: number | undefined; what: string; warn?: boolean }) {
  return n ? (
    <b className={warn ? 'count warn' : 'count'} title={`${n} ${what}`}>
      {n > 999 ? '999+' : n}
    </b>
  ) : null
}

export function Sidebar({ path, logout }: { path: string; logout: () => void }) {
  const session = useSession()
  const { status } = useSite()
  const isAdmin = useMay('admin')
  const nav = useRef<HTMLElement>(null)
  useEffect(() => {
    // On a phone the links are in one row that doesn't fit.
    nav.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [path])
  return (
    <nav className="sidenav" aria-label="Main" ref={nav}>
      <Link className="wordmark" to="/overview">
        Sentrix
      </Link>
      <ul>
        <NavLink to="/overview" path={path} icon={LayoutDashboard} label="Overview" />
        <NavLink to="/alerts" path={path} icon={Siren} label="Alerts">
          <Count n={status?.open} what="open" />
        </NavLink>
        <NavLink to="/search" path={path} icon={Search} label="Search" />
        <NavLink to="/rules" path={path} icon={ShieldCheck} label="Rules" />
      </ul>
      <ul>
        <NavLink to="/agents" path={path} icon={Server} label="Agents">
          <Count n={status?.stopped_agents} what="stopped" warn />
        </NavLink>
        <NavLink to="/health" path={path} icon={Activity} label="Health" />
      </ul>
      {isAdmin && (
        <ul>
          <NavLink to="/users" path={path} icon={Users} label="Users" />
          <NavLink to="/audit" path={path} icon={ScrollText} label="Audit log" />
        </ul>
      )}
      <div className="session">
        <Link className="person" to="/account" aria-current={path === '/account' ? 'page' : undefined} title="Your account">
          <Avatar name={session.name} />
          <span>
            <b>{session.name}</b>
            <small>{capital(session.role)}</small>
          </span>
        </Link>
        <button type="button" aria-label="Log out" title="Log out" onClick={() => void post('/api/logout').finally(logout)}>
          <Icon of={LogOut} />
        </button>
      </div>
    </nav>
  )
}

const meanings: Record<string, string> = {
  raw: 'Lines that contain',
  'host.name': 'On host',
  'user.name': 'By user',
  'source.ip': 'From',
  'destination.ip': 'To',
}

function meaning(f: Filter): string {
  return meanings[f.field] ?? `${f.field} ${f.not ? 'is not' : f.op}`
}

// QuickSearch offers what the typed text can mean. The first is what Enter does.
function QuickSearch() {
  const { fields } = useSite()
  const [text, setText] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const input = useRef<HTMLInputElement>(null)
  useEffect(() => {
    const focus = (event: globalThis.KeyboardEvent) => {
      const isTyping = event.target instanceof HTMLElement && event.target.closest('input, textarea, select')
      if (event.key !== '/' || isTyping || event.ctrlKey || event.metaKey || event.altKey) return
      event.preventDefault()
      input.current?.focus()
    }
    document.addEventListener('keydown', focus)
    return () => document.removeEventListener('keydown', focus)
  }, [])
  const options = guesses(text, fields)
  const isOpen = open && options.length > 0
  const go = (filter: Filter | undefined) => {
    if (!filter) return
    setText('')
    setOpen(false)
    input.current?.blur()
    navigate(searchPath([filter], '24h'))
  }
  const onKey = (event: KeyboardEvent) => {
    if (event.key === 'Enter') go(options[active])
    else if (event.key === 'Escape') input.current?.blur()
    else if (event.key === 'ArrowDown') setActive((active + 1) % Math.max(options.length, 1))
    else if (event.key === 'ArrowUp') setActive((active + options.length - 1) % Math.max(options.length, 1))
    else return
    event.preventDefault()
  }
  return (
    <div className="quick">
      <Icon of={Search} />
      <input
        ref={input}
        role="combobox"
        aria-label="Search all events"
        aria-expanded={isOpen}
        aria-controls="guesses"
        aria-activedescendant={isOpen ? `guess-${active}` : undefined}
        autoComplete="off"
        spellCheck={false}
        placeholder="Search events, hosts, users or addresses"
        value={text}
        onChange={(e) => {
          setText(e.target.value)
          setActive(0)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onKeyDown={onKey}
      />
      <kbd>/</kbd>
      {/* No element of HTML is a list of suggestions with this content. */}
      {isOpen && (
        // oxlint-disable-next-line jsx-a11y/prefer-tag-over-role
        <div className="guesses" role="listbox" id="guesses" aria-label="What to search for">
          {options.map((f, i) => (
            <button
              type="button"
              // oxlint-disable-next-line jsx-a11y/prefer-tag-over-role
              role="option"
              tabIndex={-1}
              id={`guess-${i}`}
              key={f.field}
              aria-selected={i === active}
              // The input would lose the focus, and the list would be gone before the click.
              onMouseDown={(e) => e.preventDefault()}
              onMouseEnter={() => setActive(i)}
              onClick={() => go(f)}
            >
              <span className="k">{meaning(f)}</span>{' '}
              <code>
                <Text>{f.value}</Text>
              </code>
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

const late = 3 * minute // the rules run every minute

// Live says whether the rules are running, and has the clock. Both change every second.
function Live() {
  const { status } = useSite()
  const [, setTurn] = useState(0)
  useEffect(() => {
    const timer = setInterval(() => setTurn((n) => n + 1), 1000)
    return () => clearInterval(timer)
  }, [])
  let rules: ReactNode = null
  if (status?.failing_rules) rules = <span className="state stopped">{many(status.failing_rules, 'rule is', 'rules are')} failing</span>
  else if (status?.last_run_at) {
    const isLate = now() - Date.parse(status.last_run_at) > late
    rules = <span className={isLate ? 'state stopped' : 'state ok'}>Rules ran {age(status.last_run_at)}</span>
  } else if (status) rules = <span className="state">No rule has run yet</span>
  return (
    <>
      <Link className="live" to="/health">
        {rules}
      </Link>
      <span className="clock">
        <Icon of={Clock} />
        <time>{clockTime(now(), 8)}</time> UTC
      </span>
    </>
  )
}

export function TopBar() {
  return (
    <div className="topbar">
      <QuickSearch />
      <span className="push" />
      <Live />
    </div>
  )
}
