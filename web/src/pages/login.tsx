import { type ReactNode, useState } from 'react'
import { type Session, post } from '../api'
import { Failure, Field, onSubmit, useAction, useSession, useTitle } from '../ui'
import { CodesForm, PasswordForm } from './account'

const gap = 36
const dots = Array.from({ length: 41 * 26 }, (_, i) => {
  const x = (i % 41) * gap
  const y = Math.floor(i / 41) * gap
  // Rings around the middle of the picture.
  const distance = Math.hypot(x - 720, y - 450)
  const r = 1.2 + 2.2 * Math.max(0, Math.cos((2 * Math.PI * (distance - 172)) / 389))
  return { x, y, r, tone: r > 3.35 ? 'a2' : r > 2.3 ? 'a1' : undefined }
})

function Door({ title, about, children }: { title: string; about?: string; children: ReactNode }) {
  useTitle(title)
  return (
    <main className="login">
      <svg className="art" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
        {dots.map((d) => (
          <circle key={`${d.x} ${d.y}`} className={d.tone} cx={d.x} cy={d.y} r={d.r.toFixed(1)} />
        ))}
      </svg>
      <div className="door">
        <p className="wordmark">Sentrix</p>
        {about && <p>{about}</p>}
        {children}
      </div>
    </main>
  )
}

export function Login({ done }: { done: (session: Session) => void }) {
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const { busy, error, run } = useAction()
  const submit = onSubmit(() => {
    void run(async () => done(await post<Session>('/api/login', { name: name.trim(), password, code: code.replaceAll(' ', '') })))
  })
  return (
    <Door title="Log in" about="Log in to see what your hosts are doing.">
      <form className="stackform" onSubmit={submit}>
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value)} autoComplete="username" required />
        </Field>
        <Field label="Password">
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Field label="One-time code" hint="6 digits from your authenticator app, if you use one">
          <input className="mono codebox" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" placeholder="000000" />
        </Field>
        <Failure error={error} />
        <button type="submit" className="button primary" disabled={busy}>
          {busy ? 'Checking…' : 'Log in'}
        </button>
      </form>
    </Door>
  )
}

// Setup is what a new user sees until everything is done that the server requires.
export function Setup({ changed, logout }: { changed: () => void; logout: () => void }) {
  const session = useSession()
  const title = session.must_change_password ? 'Choose your password' : 'Set up one-time codes'
  return (
    <Door title={title}>
      <h1>{title}</h1>
      {session.must_change_password ? (
        <>
          <p>Someone else knows the password that you logged in with. Choose one that only you know.</p>
          <PasswordForm done={changed} />
        </>
      ) : (
        <>
          <p>Admins need a second factor. Use an authenticator app on your phone, or a password manager that supports one-time codes.</p>
          <CodesForm done={changed} />
        </>
      )}
      <button type="button" className="button quiet" onClick={() => void post('/api/logout').finally(logout)}>
        Log out
      </button>
    </Door>
  )
}
