import { QRCodeSVG } from 'qrcode.react'
import { useState } from 'react'
import { post } from '../api'
import { Failure, Field, Page, onSubmit, useAction, useSession } from '../ui'

export function AccountPage({ changed }: { changed: () => void }) {
  const session = useSession()
  const [done, setDone] = useState('')
  return (
    <Page title="Your account">
      <p>
        You are logged in as <strong>{session.name}</strong>, with the role {session.role}.
      </p>
      {done && <p className="success">{done}</p>}
      <div className="columns">
        <section>
          <h2>Change your password</h2>
          <PasswordForm done={() => setDone('Your password is changed. Your other sessions have ended.')} />
        </section>
        <section>
          <h2>One-time codes</h2>
          <p>
            {session.has_codes
              ? 'You need a code to log in. If you set up codes again, the old ones stop working.'
              : 'With a code from your phone, a stolen password isn’t enough to log in.'}
          </p>
          <CodesForm
            done={() => {
              setDone('Codes are set up. You need one the next time you log in.')
              changed()
            }}
          />
        </section>
      </div>
    </Page>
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
    <form onSubmit={submit}>
      <Field label="Current password">
        <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
      </Field>
      <Field label="New password" hint="At least 15 characters. A few random words are easy to remember.">
        <input type="password" value={first} onChange={(e) => setFirst(e.target.value)} autoComplete="new-password" minLength={15} required />
      </Field>
      <Field label="New password again">
        <input type="password" value={second} onChange={(e) => setSecond(e.target.value)} autoComplete="new-password" required />
      </Field>
      {differ && <p className="failure">The new passwords differ.</p>}
      <Failure error={error} />
      <button type="submit" className="primary" disabled={busy || differ}>
        Change password
      </button>
    </form>
  )
}

export function CodesForm({ done }: { done: () => void }) {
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
      <form onSubmit={start}>
        <Field label="Your password">
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
        </Field>
        <Failure error={error} />
        <button type="submit" className="primary" disabled={busy}>
          Set up codes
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
    <form onSubmit={confirm}>
      <p>Scan this with your app, or type in the key.</p>
      <div className="qr">
        <QRCodeSVG value={secret.url} size={184} marginSize={2} title="QR code with the key" />
      </div>
      <p>
        <code className="key">{secret.secret.match(/.{1,4}/g)?.join(' ')}</code>
      </p>
      <Field label="Code that the app shows">
        <input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" inputMode="numeric" required />
      </Field>
      <Failure error={error} />
      <button type="submit" className="primary" disabled={busy}>
        Confirm
      </button>
    </form>
  )
}
