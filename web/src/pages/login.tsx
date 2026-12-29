import { type ReactNode, useState } from 'react'
import { type Session, post } from '../api'
import { Failure, Field, onSubmit, useAction, useSession, useTitle } from '../ui'
import { CodesForm, PasswordForm } from './account'

function Door({ title, children }: { title: string; children: ReactNode }) {
  useTitle(title)
  return (
    <main className="door">
      <p className="brand">Sentrix</p>
      <h1>{title}</h1>
      {children}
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
    <Door title="Log in">
      <form onSubmit={submit}>
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value)} autoComplete="username" required />
        </Field>
        <Field label="Password">
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Field label="Code from your authenticator app" hint="Leave this empty if you haven't set one up.">
          <input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" />
        </Field>
        <Failure error={error} />
        <button type="submit" className="primary" disabled={busy}>
          {busy ? 'Checking…' : 'Log in'}
        </button>
      </form>
    </Door>
  )
}

// Setup is what a new user sees until everything is done that the server requires.
export function Setup({ changed, logout }: { changed: () => void; logout: () => void }) {
  const session = useSession()
  return (
    <Door title={session.must_change_password ? 'Choose your password' : 'Set up one-time codes'}>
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
      <button type="button" className="plain" onClick={() => void post('/api/logout').finally(logout)}>
        Log out
      </button>
    </Door>
  )
}
