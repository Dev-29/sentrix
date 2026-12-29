import { useState } from 'react'
import { type Rule, type RuleDetail, post } from '../api'
import { Link, navigate } from '../router'
import { Confirm, Failure, Field, Level, Loading, Page, RuleLink, State, Text, Time, formatTime, onSubmit, useAction, useData, useMay } from '../ui'

export function RulesPage() {
  const { data, error } = useData<{ rules: Rule[] }>('/api/rules', 30_000)
  const isAdmin = useMay('admin')
  return (
    <Page title="Rules">
      {data ? (
        <div className="scroll">
          <Failure error={error} />
          <table>
            <thead>
              <tr>
                <th>Level</th>
                <th>Rule</th>
                <th>Kind</th>
                <th>State</th>
                <th>Last run</th>
              </tr>
            </thead>
            <tbody>
              {data.rules.map((r) => (
                <tr key={r.id}>
                  <td>
                    <Level level={r.level} />
                  </td>
                  <td className="wide">
                    <RuleLink id={r.id} title={r.title} />
                    {r.last_error && (
                      <div className="failure">
                        <Text>{r.last_error}</Text>
                      </div>
                    )}
                  </td>
                  <td>{r.format === 'health' ? 'built in' : r.format}</td>
                  <td>
                    <RuleState rule={r} />
                  </td>
                  <td className="time">{r.format === 'health' ? '' : <Time at={r.last_run_at} short />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Loading error={error} />
      )}
      {isAdmin && <SaveRule />}
    </Page>
  )
}

export function RuleState({ rule }: { rule: Rule }) {
  if (!rule.enabled) return <State state="off" />
  return rule.last_error ? <State state="failing" tone="bad" /> : <State state="on" tone="good" />
}

function SaveRule({ start = '', label = 'Add a rule', saved }: { start?: string; label?: string; saved?: () => void }) {
  const [source, setSource] = useState(start)
  const { busy, error, run } = useAction()
  const submit = onSubmit(() => {
    void run(async () => {
      const { id } = await post<{ id: string }>('/api/rules', { source })
      saved?.() // the address stays the same if the ID does
      navigate(`/rules/${encodeURIComponent(id)}`)
    })
  })
  return (
    <details className="card">
      <summary>{label}</summary>
      <form onSubmit={submit}>
        <Field label="Rule in YAML" hint="A native rule or a Sigma rule. A rule with the same id is replaced and keeps its state.">
          <textarea className="mono" rows={18} value={source} onChange={(e) => setSource(e.target.value)} spellCheck={false} required />
        </Field>
        <Failure error={error} />
        <button type="submit" className="primary" disabled={busy}>
          Save rule
        </button>
      </form>
    </details>
  )
}

export function RulePage({ id }: { id: string }) {
  const { data: rule, error, reload } = useData<RuleDetail>(`/api/rules/${encodeURIComponent(id)}`, 30_000)
  const isAdmin = useMay('admin')
  const mayChange = useMay('analyst')
  const { busy, error: failed, run } = useAction()
  const send = (path: string, body?: unknown) => {
    void run(async () => {
      await post(path, body)
      reload()
    })
  }
  if (!rule) {
    return (
      <Page title="Rule">
        <Loading error={error} />
      </Page>
    )
  }
  const isBuiltIn = rule.format === 'health'
  return (
    <Page
      title={rule.title}
      actions={
        <span className="facts">
          <Level level={rule.level} /> <RuleState rule={rule} />
        </span>
      }
    >
      <Failure error={error ?? failed} />
      <p>
        <Link to={`/alerts?rule=${encodeURIComponent(rule.id)}`}>Open alerts of this rule</Link>
        {!isBuiltIn && (
          <span className="quiet">
            {' '}
            · last run <Time at={rule.last_run_at} short />
          </span>
        )}
      </p>
      {rule.last_error && (
        <p className="failure">
          The last run failed: <Text>{rule.last_error}</Text>
        </p>
      )}
      {isAdmin && (
        <p>
          <button type="button" disabled={busy} onClick={() => send(`/api/rules/${rule.id}/${rule.enabled ? 'disable' : 'enable'}`)}>
            {rule.enabled ? 'Turn off' : 'Turn on'}
          </button>
        </p>
      )}
      {isBuiltIn ? (
        <p>This check of the SIEM itself is built in. It can be turned off, but not changed.</p>
      ) : (
        <>
          <section>
            <h2>Suppressions</h2>
            <p className="quiet">A suppression holds back an alert if all of its events fit the condition.</p>
            {rule.suppressions.length > 0 && (
              <div className="scroll">
                <table>
                  <thead>
                    <tr>
                      <th>Condition</th>
                      <th>Reason</th>
                      <th>Owner</th>
                      <th>Ends</th>
                      <th className="number">Held back</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {rule.suppressions.map((s) => (
                      <tr key={s.id} className={s.active ? undefined : 'quiet'}>
                        <td className="wide mono">
                          <Text>{s.condition}</Text>
                        </td>
                        <td>
                          <Text>{s.reason}</Text>
                        </td>
                        <td>
                          <Text>{s.owner}</Text>
                        </td>
                        <td className="time">{s.active ? <Time at={s.expires_at} short /> : `ended ${formatTime(s.expires_at)}`}</td>
                        <td className="number">{s.alerts}</td>
                        <td>{s.active && mayChange && <Confirm label="End" question="End it now?" busy={busy} action={() => send(`/api/suppressions/${s.id}/end`)} />}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {mayChange && <AddSuppression rule={rule} changed={reload} />}
          </section>
          <section>
            <h2>Source</h2>
            <pre className="raw">{rule.source}</pre>
            {isAdmin && <SaveRule key={rule.source} start={rule.source} label="Change this rule" saved={reload} />}
          </section>
        </>
      )}
    </Page>
  )
}

function AddSuppression({ rule, changed }: { rule: RuleDetail; changed: () => void }) {
  const [condition, setCondition] = useState('')
  const [reason, setReason] = useState('')
  const [days, setDays] = useState('30')
  const { busy, error, run } = useAction()
  const submit = onSubmit(() => {
    void run(async () => {
      await post('/api/suppressions', { rule_id: rule.id, condition, reason, days: Number(days) })
      setCondition('')
      setReason('')
      changed()
    })
  })
  return (
    <details className="card">
      <summary>Add a suppression</summary>
      <form onSubmit={submit}>
        <Field label="Condition" hint="As in a rule, such as source.ip: 10.0.0.5">
          <textarea className="mono" rows={2} value={condition} onChange={(e) => setCondition(e.target.value)} spellCheck={false} required />
        </Field>
        <Field label="Reason">
          <input value={reason} onChange={(e) => setReason(e.target.value)} required />
        </Field>
        <Field label="Days">
          <input type="number" min={1} max={365} value={days} onChange={(e) => setDays(e.target.value)} required />
        </Field>
        <Failure error={error} />
        <button type="submit" className="primary" disabled={busy}>
          Add suppression
        </button>
      </form>
    </details>
  )
}
