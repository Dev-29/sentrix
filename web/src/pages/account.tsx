import { Check, LogOut, ShieldCheck, Smartphone } from 'lucide-react'
import { QRCodeSVG } from 'qrcode.react'
import { useState } from 'react'
import { type AuditPage, post } from '../api'
import { AuditRail } from '../audit'
import { type Theme, choose, savedTheme } from '../theme'
import { Avatar, Failure, Field, Icon, Loading, Panel, Pill, Tile, capital, onSubmit, useAction, useData, useSession, useTitle } from '../ui'

const shownEntries = 6

export function AccountPage({ changed, logout }: { changed: () => void; logout: () => void }) {
  const session = useSession()
  const { data, error, reload } = useData<AuditPage>('/api/account/activity')
  const [done, setDone] = useState('')
  useTitle('Your account')
  return (
    <main>
      <header className="page">
        <div className="row titled">
          <Avatar name={session.name} large />
          <div>
            <h1>{session.name}</h1>
            <p className="chips">
              <Pill icon={ShieldCheck}>{capital(session.role)}</Pill>
              {session.has_codes ? (
                <Pill tone="ok" icon={Check}>
                  One-time codes set up
                </Pill>
              ) : (
                <Pill tone="medium">No one-time codes</Pill>
              )}
            </p>
          </div>
        </div>
        <button type="button" className="button" onClick={() => void post('/api/logout').finally(logout)}>
          <Icon of={LogOut} />
          Log out
        </button>
      </header>
      {done && <output className="success">{done}</output>}
      <div className="grid">
        <div className="s6 stack">
          <Panel title="Change your password">
            <PasswordForm
              done={() => {
                setDone('Your password is changed. Your other sessions have ended.')
                reload()
              }}
            />
          </Panel>
          <Appearance />
        </div>
        <div className="s6 stack">
          <Panel title="One-time codes">
            <div className="row nowrap top">
              <Tile icon={Smartphone} tone={session.has_codes ? 'ok' : 'medium'} />
              <p className="note">
                {session.has_codes
                  ? 'You need a code to log in. If you set up codes again, the old ones stop working.'
                  : 'With a code from your phone, a stolen password isn’t enough to log in.'}
              </p>
            </div>
            <CodesForm
              again={session.has_codes}
              done={() => {
                setDone('Codes are set up. You need one the next time you log in.')
                changed()
                reload()
              }}
            />
          </Panel>
          <Panel title="Your latest activity">{data ? <AuditRail entries={data.entries.slice(0, shownEntries)} /> : <Loading error={error} />}</Panel>
        </div>
      </div>
    </main>
  )
}

const themes: { theme: Theme; label: string }[] = [
  { theme: 'dark', label: 'Dark' },
  { theme: 'light', label: 'Light' },
]

function Appearance() {
  const [theme, setTheme] = useState(savedTheme)
  return (
    <Panel title="Appearance">
      <p className="note">Only for this browser.</p>
      <div className="choices" role="radiogroup" aria-label="Theme">
        {themes.map((t) => (
          <label key={t.theme} className="choice">
            <input
              type="radio"
              name="theme"
              checked={theme === t.theme}
              onChange={() => {
                setTheme(t.theme)
                choose(t.theme)
              }}
            />
            {t.label}
          </label>
        ))}
      </div>
    </Panel>
  )
}

const shortest = 15 // characters; the server checks it too

// Strength shows how much of the required length is there. It can't know if a password
// is easy to guess.
function Strength({ length }: { length: number }) {
  const on = Math.min(4, Math.floor((4 * length) / shortest))
  return (
    <div className="strength">
      {[1, 2, 3, 4].map((n) => (
        <i key={n} className={n <= on ? 'on' : undefined} />
      ))}
      <span className="sr">{length >= shortest ? 'Long enough' : `${length} of at least ${shortest} characters`}</span>
    </div>
  )
}

export function PasswordForm({ done }: { done: () => void }) {
  const [current, setCurrent] = useState('')
  const [first, setFirst] = useState('')
  const [second, setSecond] = useState('')
  const { busy, error, run } = useAction()
  const differ = second !== '' && first !== second
  const submit = onSubmit(() => {
    void run(async () => {
      await post('/api/account/password', { current, new: first })
      setCurrent('')
      setFirst('')
      setSecond('')
      done()
    })
  })
  return (
    <form className="stackform" onSubmit={submit}>
      <Field label="Current password">
        <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
      </Field>
      <div>
        <Field label="New password">
          <input type="password" value={first} onChange={(e) => setFirst(e.target.value)} autoComplete="new-password" minLength={shortest} required />
        </Field>
        <Strength length={first.length} />
      </div>
      <Field label="New password again" hint="At least 15 characters. A few random words are easy to remember.">
        <input type="password" value={second} onChange={(e) => setSecond(e.target.value)} autoComplete="new-password" required />
      </Field>
      {differ && <p className="failure">The new passwords differ.</p>}
      <Failure error={error} />
      <button type="submit" className="button primary" disabled={busy || differ}>
        Change password
      </button>
    </form>
  )
}

export function CodesForm({ done, again = false }: { done: () => void; again?: boolean }) {
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [secret, setSecret] = useState<{ secret: string; url: string }>()
  const { busy, error, run } = useAction()
  if (!secret) {
    const start = onSubmit(() => {
      void run(async () => {
        setSecret(await post<{ secret: string; url: string }>('/api/account/codes', { password }))
        setPassword('')
      })
    })
    return (
      <form className="stackform later" onSubmit={start}>
        <Field label="Your password">
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Failure error={error} />
        <button type="submit" className={again ? 'button' : 'button primary'} disabled={busy}>
          {again ? 'Set up codes again' : 'Set up codes'}
        </button>
      </form>
    )
  }
  const confirm = onSubmit(() => {
    void run(async () => {
      await post('/api/account/codes/confirm', { code: code.replaceAll(' ', '') })
      setSecret(undefined)
      setCode('')
      done()
    })
  })
  return (
    <form className="stackform later" onSubmit={confirm}>
      <p>Scan this with your app, or type in the key.</p>
      <div className="qr">
        <QRCodeSVG value={secret.url} size={184} marginSize={2} title="QR code with the key" />
      </div>
      <p>
        <code className="secret-key">{secret.secret.match(/.{1,4}/g)?.join(' ')}</code>
      </p>
      <Field label="Code that the app shows">
        <input className="mono codebox" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" required />
      </Field>
      <Failure error={error} />
      <button type="submit" className="button primary" disabled={busy}>
        Confirm
      </button>
    </form>
  )
}
