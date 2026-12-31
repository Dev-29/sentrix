import { Plus, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { type Rule, type RuleDetail, type RuleInList, post } from '../api'
import { stages, stagesOf, techniquesOf } from '../attack'
import { Spark } from '../charts'
import { Coverage, covered } from '../coverage'
import { More } from '../events'
import { Link, navigate } from '../router'
import { fullTime } from '../time'
import {
  Age,
  Confirm,
  Failure,
  Field,
  Icon,
  LevelPill,
  Loading,
  Page,
  Panel,
  Pill,
  RuleLink,
  Severity,
  Text,
  capital,
  levelClass,
  levels,
  many,
  onSubmit,
  useAction,
  useData,
  useMay,
  useSite,
  useTitle,
} from '../ui'

const pageSize = 25

export function RulesPage() {
  const { data, error, reload } = useData<{ rules: RuleInList[] }>('/api/rules', 30_000)
  const isAdmin = useMay('admin')
  const [adding, setAdding] = useState(false)
  const [wanted, setWanted] = useState('')
  const [shown, setShown] = useState(pageSize)
  const rules = data?.rules.toSorted((a, b) => levels.indexOf(levelClass(a.level)) - levels.indexOf(levelClass(b.level)))
  const own = rules?.filter((r) => r.format !== 'health') ?? []
  const found = own.filter((r) => r.title.toLowerCase().includes(wanted.trim().toLowerCase()))
  const health = rules?.filter((r) => r.format === 'health') ?? []
  return (
    <Page
      title="Rules"
      statement={rules && <Statement rules={rules} />}
      actions={
        isAdmin && (
          <button type="button" className="button primary" aria-expanded={adding} onClick={() => setAdding(!adding)}>
            <Icon of={Plus} />
            Add a rule
          </button>
        )
      }
    >
      <Failure error={data && error} />
      {rules ? (
        <div className="grid">
          {adding && (
            <Panel className="s12" title="Add a rule">
              <SaveRule />
            </Panel>
          )}
          <Panel className="s12" title="Coverage by attack stage" side={<div className="key"><span>Has a rule</span></div>}>
            <Coverage rules={rules} />
          </Panel>
          <Panel
            className="s8 flush"
            title="What happens on your hosts"
            side={
              <>
                <input type="search" aria-label="Find a rule" placeholder="Find a rule" value={wanted} onChange={(e) => setWanted(e.target.value)} />
                <Pill>{found.length}</Pill>
              </>
            }
          >
            {own.length > 0 && found.length === 0 ? (
              <p className="empty">No rule has this in its title.</p>
            ) : (
              <RuleTable rules={found.slice(0, shown)} what="Rule" changed={reload} />
            )}
            <More total={found.length} shown={shown} what="rules" more={() => setShown(shown + pageSize)} />
          </Panel>
          <div className="s4">
            <Panel className="flush" title="Whether Sentrix is working" side={<Pill>{health.length}</Pill>}>
              <RuleTable rules={health} what="Check" changed={reload} />
            </Panel>
          </div>
        </div>
      ) : (
        <Loading error={error} />
      )}
    </Page>
  )
}

function Statement({ rules }: { rules: Rule[] }) {
  const on = rules.filter((r) => r.enabled).length
  const n = covered(rules)
  return (
    <>
      {on === rules.length ? `All ${on} are on.` : `${on} of ${rules.length} are on.`} {n} of the {Object.keys(stages).length} attack stages {n === 1 ? 'has' : 'have'} a rule.
    </>
  )
}

function RuleTable({ rules, what, changed }: { rules: RuleInList[]; what: 'Rule' | 'Check'; changed: () => void }) {
  if (rules.length === 0) return <p className="empty">There is none yet.</p>
  const isFull = what === 'Rule'
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            <th scope="col">Level</th>
            <th scope="col">{what}</th>
            {isFull && (
              <>
                <th scope="col">Stage</th>
                <th scope="col">Kind</th>
                <th scope="col">Alerts, 7 days</th>
              </>
            )}
            <th scope="col">On</th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <tr key={r.id}>
              <td data-label="Level">
                <Severity level={r.level} />
              </td>
              <td data-label={what}>
                <RuleLink id={r.id} title={r.title} />
                {r.enabled && r.last_error && (
                  <p className="failure">
                    <Text>{r.last_error}</Text>
                  </p>
                )}
              </td>
              {isFull && (
                <>
                  <td data-label="Stage">
                    <span className="stages">
                      {stagesOf(r.tags).map((s) => (
                        <Pill key={s}>{stages[s]}</Pill>
                      ))}
                    </span>
                  </td>
                  <td data-label="Kind">{capital(r.format)}</td>
                  <td data-label="Alerts, 7 days">
                    <Spark days={r.days} />
                  </td>
                </>
              )}
              <td data-label="On">
                <Switch rule={r} changed={changed} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// Switch turns a rule on or off, or only shows it to those who may not.
function Switch({ rule, changed }: { rule: Rule; changed: () => void }) {
  const isAdmin = useMay('admin')
  const { reload } = useSite()
  const { busy, error, run } = useAction()
  const name = rule.enabled ? 'On' : 'Off'
  if (!isAdmin) {
    return (
      <span className={rule.enabled ? 'switch' : 'switch off'} title={name}>
        <span className="sr">{name}</span>
      </span>
    )
  }
  return (
    <>
      <button
        type="button"
        role="switch"
        className={rule.enabled ? 'switch' : 'switch off'}
        aria-checked={rule.enabled}
        aria-label={rule.title}
        title={rule.enabled ? 'On. Click to turn it off.' : 'Off. Click to turn it on.'}
        disabled={busy}
        onClick={() =>
          void run(async () => {
            await post(`/api/rules/${rule.id}/${rule.enabled ? 'disable' : 'enable'}`)
            changed()
            reload()
          })
        }
      />
      <Failure error={error} />
    </>
  )
}

function SaveRule({ start = '', saved }: { start?: string; saved?: () => void }) {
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
    <form className="stackform" onSubmit={submit}>
      <Field label="Rule in YAML" hint="A native rule or a Sigma rule. A rule with the same id is replaced and keeps its state.">
        <textarea className="mono" rows={18} value={source} onChange={(e) => setSource(e.target.value)} spellCheck={false} required />
      </Field>
      <Failure error={error} />
      <button type="submit" className="button primary" disabled={busy}>
        Save rule
      </button>
    </form>
  )
}

export function RulePage({ id }: { id: string }) {
  const { data: rule, error, reload } = useData<RuleDetail>(`/api/rules/${encodeURIComponent(id)}`, 30_000)
  const isAdmin = useMay('admin')
  const { busy, error: failed, run } = useAction()
  const [changing, setChanging] = useState(false)
  useTitle(rule?.title ?? 'Rule')
  if (!rule) {
    return (
      <Page title="Rule">
        <Loading error={error} />
      </Page>
    )
  }
  const isBuiltIn = rule.format === 'health'
  const techniques = techniquesOf(rule.tags)
  return (
    <main>
      <header className="page">
        <div>
          <Link className="back" to="/rules">
            Rules
          </Link>
          <h1>
            <Text>{rule.title}</Text>
          </h1>
          <p className="chips">
            <LevelPill level={rule.level} />
            <Pill tone={rule.enabled ? 'ok' : ''}>{rule.enabled ? 'On' : 'Off'}</Pill>
            {stagesOf(rule.tags).map((s) => (
              <Pill key={s} icon={ShieldCheck}>
                {stages[s]}
              </Pill>
            ))}
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            className="button"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                await post(`/api/rules/${rule.id}/${rule.enabled ? 'disable' : 'enable'}`)
                reload()
              })
            }
          >
            {rule.enabled ? 'Turn off' : 'Turn on'}
          </button>
        )}
      </header>
      <Failure error={error ?? failed} />
      <div className="grid">
        <div className="s8 stack">
          <Panel title="What it finds">
            {rule.description && (
              <p className="note">
                <Text>{rule.description}</Text>
              </p>
            )}
            {isBuiltIn && <p className="note">This check of Sentrix itself is built in. It can be turned off, but not changed.</p>}
            {!isBuiltIn && !rule.description && <p className="note">The rule has no description.</p>}
            {rule.last_error && (
              <p className="failure">
                The last run failed: <Text>{rule.last_error}</Text>
              </p>
            )}
          </Panel>
          {!isBuiltIn && <Suppressions rule={rule} changed={reload} />}
        </div>
        <Panel className="s4" title="Details">
          <dl className="kv">
            <div>
              <dt>Kind</dt>
              <dd>{isBuiltIn ? 'Built in' : capital(rule.format)}</dd>
            </div>
            {!isBuiltIn && (
              <div>
                <dt>Last run</dt>
                <dd>
                  <Age at={rule.last_run_at} />
                </dd>
              </div>
            )}
            {techniques.length > 0 && (
              <div>
                <dt>Technique</dt>
                <dd>
                  {techniques.map((t) => (
                    <div key={t}>{t}</div>
                  ))}
                </dd>
              </div>
            )}
            <div>
              <dt>Alerts</dt>
              <dd>
                <Link to={`/alerts?rule=${encodeURIComponent(rule.id)}`}>Open alerts of this rule</Link>
              </dd>
            </div>
          </dl>
        </Panel>
        {!isBuiltIn && (
          <Panel
            className="s12"
            title="Source"
            side={
              isAdmin && (
                <button type="button" className="button" aria-expanded={changing} onClick={() => setChanging(!changing)}>
                  {changing ? 'Cancel' : 'Change this rule'}
                </button>
              )
            }
          >
            {changing ? (
              <SaveRule
                key={rule.source}
                start={rule.source}
                saved={() => {
                  setChanging(false)
                  reload()
                }}
              />
            ) : (
              <pre className="well source">{rule.source}</pre>
            )}
          </Panel>
        )}
      </div>
    </main>
  )
}

function Suppressions({ rule, changed }: { rule: RuleDetail; changed: () => void }) {
  const mayChange = useMay('analyst')
  const [adding, setAdding] = useState(false)
  const { busy, error, run } = useAction()
  return (
    <Panel
      title="Suppressions"
      side={
        mayChange && (
          <button type="button" className="button" aria-expanded={adding} onClick={() => setAdding(!adding)}>
            {adding ? 'Cancel' : 'Add a suppression'}
          </button>
        )
      }
    >
      <p className="note">A suppression holds back an alert if all of its events fit the condition.</p>
      <Failure error={error} />
      {adding && (
        <AddSuppression
          rule={rule}
          changed={() => {
            setAdding(false)
            changed()
          }}
        />
      )}
      {rule.suppressions.length > 0 && (
        <div className="scroll">
          <table>
            <thead>
              <tr>
                <th scope="col">Condition</th>
                <th scope="col">Reason</th>
                <th scope="col">Owner</th>
                <th scope="col">Ends</th>
                <th scope="col" className="num">
                  Held back
                </th>
                {mayChange && <th aria-label="Actions" />}
              </tr>
            </thead>
            <tbody>
              {rule.suppressions.map((s) => (
                <tr key={s.id} className={s.active ? undefined : 'over'}>
                  <td data-label="Condition" className="mono">
                    <Text>{s.condition}</Text>
                  </td>
                  <td data-label="Reason">
                    <Text>{s.reason}</Text>
                  </td>
                  <td data-label="Owner">
                    <Text>{s.owner}</Text>
                  </td>
                  <td data-label="Ends">{s.active ? <Age at={s.expires_at} /> : `ended ${fullTime(s.expires_at)}`}</td>
                  <td data-label="Held back" className="num">
                    {many(s.alerts, 'alert')}
                  </td>
                  {mayChange && (
                    <td className="num">
                      {s.active && (
                        <Confirm
                          label="End"
                          question="End it now?"
                          busy={busy}
                          action={() =>
                            void run(async () => {
                              await post(`/api/suppressions/${s.id}/end`)
                              changed()
                            })
                          }
                        />
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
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
      changed()
    })
  })
  return (
    <form className="stackform well" onSubmit={submit}>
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
      <button type="submit" className="button primary" disabled={busy}>
        Add suppression
      </button>
    </form>
  )
}
