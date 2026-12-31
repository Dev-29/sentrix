import { X } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, type Filter, type LogEvent, type SearchPage as Answer, type SearchRequest, type Summary, download, post } from '../api'
import { Bar, Volume } from '../charts'
import { ResultTable } from '../events'
import { defaultRange, guesses, isField, ops, parseFilters, ranges, searchPath, timeRange } from '../query'
import { Link, navigate } from '../router'
import { fullTime, now } from '../time'
import { Failure, Icon, Page, Panel, Text, count, many, onSubmit, useAction, useSite, visible } from '../ui'

const customRange = 'custom'

// SearchPage runs the search that its address describes. It starts afresh for each
// address.
export function SearchPage({ location }: { location: URL }) {
  const params = location.searchParams
  // Fixed when the page opens, so that later pages belong to the same search.
  const [request] = useState<SearchRequest>(() => ({ ...timeRange(params, now()), filters: parseFilters(params) }))
  const time = params.has('from') ? { from: request.from, to: request.to } : (params.get('range') ?? defaultRange)
  return (
    <Page title="Search">
      <div className="grid">
        <Query params={params} request={request} />
        <Results request={request} narrowed={(filter) => searchPath([...request.filters, filter], time)} />
      </div>
    </Page>
  )
}

function Results({ request, narrowed }: { request: SearchRequest; narrowed: (filter: Filter) => `/${string}` }) {
  const [events, setEvents] = useState<LogEvent[]>([])
  const [summary, setSummary] = useState<Summary>()
  const [place, setPlace] = useState<{ next: string; searchedTo: string }>()
  const [error, setError] = useState<ApiError>()
  const [busy, setBusy] = useState(true)
  const running = useRef<AbortController>(undefined)

  const search = useCallback(
    (after: string) => {
      running.current?.abort()
      const controller = new AbortController()
      running.current = controller
      post<Answer>('/api/search', { ...request, after, summary: after === '' }, controller.signal).then(
        (page) => {
          setEvents((old) => {
            const known = new Set(old.map((e) => e.id))
            return after ? [...old, ...page.events.filter((e) => !known.has(e.id))] : page.events
          })
          if (page.summary) setSummary(page.summary)
          setPlace({ next: page.next ?? '', searchedTo: page.searched_to ?? '' })
          setBusy(false)
        },
        (e: unknown) => {
          if (controller.signal.aborted) return
          setError(e instanceof ApiError ? e : new ApiError(0, String(e)))
          setBusy(false)
        },
      )
    },
    [request],
  )
  useEffect(() => {
    search('')
    return () => running.current?.abort()
  }, [search])

  const goOn = () => {
    setBusy(true)
    setError(undefined)
    search(place?.next ?? '')
  }
  if (!place) {
    return <Panel className="s12">{busy ? <p className="note loading">Searching…</p> : <Failure error={error} />}</Panel>
  }
  // The number of events in the list is exact. ClickHouse can count an event twice
  // that has just arrived twice.
  const isComplete = place.next === ''
  const total = isComplete ? events.length : summary && !summary.error ? summary.total : undefined
  const fields = summary?.fields?.filter((f) => f.values.length > 0 && !request.filters.some((x) => x.field === f.name && x.op === 'is' && !x.not)) ?? []
  return (
    <>
      {fields.length > 0 && (
        <Panel className="s3" title="Narrow down">
          {fields.map((f) => (
            <section className="facet" key={f.name}>
              <h3>{f.name}</h3>
              {f.values.map((v) => (
                <Link key={v.value} to={narrowed({ field: f.name, op: 'is', value: v.value, not: false })} title={visible(v.value)}>
                  <b>
                    <Text>{v.value}</Text>
                  </b>
                  <span>{count(v.events)}</span>
                  <Bar share={v.events / (f.values[0]?.events ?? 1)} />
                </Link>
              ))}
            </section>
          ))}
        </Panel>
      )}
      <div className={fields.length > 0 ? 's9 stack' : 's12 stack'}>
        <Panel title={<span aria-live="polite">{total === undefined ? `${many(events.length, 'event')} so far` : many(total, 'event')}</span>} side={<Export request={request} disabled={busy || events.length === 0} />}>
          {summary?.error ? (
            <p className="note">Without a chart: {summary.error}. A shorter time or another filter helps.</p>
          ) : (
            summary &&
            events.length > 0 && (
              <figure className="timeline">
                <figcaption>Events by {stepNames[summary.step] ?? 'time'}</figcaption>
                <Volume steps={summary} counts={summary.counts} what="event" label={`${many(total ?? 0, 'event')} over time`} />
              </figure>
            )
          )}
        </Panel>
        <Panel className="flush">
          {events.length > 0 ? <ResultTable events={events} /> : <p className="empty">{place.searchedTo ? 'Nothing found so far.' : 'No event matches.'}</p>}
          <Failure error={error} />
          {!busy && place.searchedTo && (
            <p className="notice">
              The time for one search ran out. Events before {fullTime(place.searchedTo)} haven't been looked at. Continue, or narrow the search.
            </p>
          )}
          {place.next && (
            <div className="pages">
              <button type="button" className="button" disabled={busy} onClick={goOn}>
                {busy ? 'Searching…' : place.searchedTo ? 'Continue to older events' : 'Show older events'}
              </button>
              {total !== undefined && total > events.length && (
                <span className="note">
                  The newest {count(events.length)} of {count(total)}
                </span>
              )}
            </div>
          )}
        </Panel>
      </div>
    </>
  )
}

const stepNames: Record<number, string> = {
  30: 'half minute', 60: 'minute', 120: 'two minutes', 300: 'five minutes', 600: 'ten minutes', 900: 'quarter of an hour', 1800: 'half hour',
  3600: 'hour', 7200: 'two hours', 10_800: 'three hours', 21_600: 'six hours', 43_200: 'half day', 86_400: 'day', 172_800: 'two days', 604_800: 'week',
}

function Export({ request, disabled }: { request: SearchRequest; disabled: boolean }) {
  const { busy, error, run } = useAction()
  const [isPartial, setIsPartial] = useState(false)
  return (
    <>
      {isPartial && <span className="note">There are more events than one file can hold. It has the newest ones.</span>}
      <Failure error={error} />
      <button type="button" className="button" disabled={disabled || busy} onClick={() => void run(async () => setIsPartial(!(await download(request))))}>
        {busy ? 'Exporting…' : 'Export as CSV'}
      </button>
    </>
  )
}

const noFilter: Filter = { field: '', op: 'is', value: '', not: false }

// Query has a chip for each filter and one field to add another. As soon as that has
// the name of a field, it also asks for the comparison and the value.
function Query({ params, request }: { params: URLSearchParams; request: SearchRequest }) {
  const { fields } = useSite()
  const isCustom = params.has('from')
  const [range, setRange] = useState(isCustom ? customRange : (params.get('range') ?? defaultRange))
  const [from, setFrom] = useState(request.from.slice(0, 19))
  const [to, setTo] = useState(() => (isCustom ? request.to : new Date(now()).toISOString()).slice(0, 19))
  const [filters, setFilters] = useState(request.filters)
  const [draft, setDraft] = useState(noFilter)
  const typed = draft.field.trim()
  const hasField = isField(typed, fields)
  const go = (all: Filter[]) => navigate(searchPath(all, range === customRange ? { from: `${from}Z`, to: `${to}Z` } : range))
  const submit = onSubmit(() => go([...filters, ...(hasField ? [{ ...draft, field: typed }] : guesses(typed, fields).slice(0, 1))]))
  const change = (changes: Partial<Filter>) => setDraft({ ...draft, ...changes })
  return (
    <form className="panel s12 query" onSubmit={submit}>
      <datalist id="fields">
        {fields.map((f) => (
          <option key={f.name} value={f.name}>
            {f.type}
          </option>
        ))}
        <option value="attributes.">any other key, such as attributes.url.path</option>
      </datalist>
      <div className="chips">
        {filters.map((f, i) => (
          // oxlint-disable-next-line react/no-array-index-key -- two filters can be the same
          <span className="chip" key={i}>
            <button
              type="button"
              className="edit"
              title="Change this filter"
              onClick={() => {
                setDraft(f)
                setFilters(filters.filter((_, k) => k !== i))
              }}
            >
              <Text>{f.field}</Text> <i>{f.not ? (f.op === 'is' ? 'is not' : `not ${f.op}`) : f.op}</i> <Text>{f.value}</Text>
            </button>
            <button type="button" className="remove" aria-label="Remove this filter" onClick={() => go(filters.filter((_, k) => k !== i))}>
              <Icon of={X} />
            </button>
          </span>
        ))}
        <input
          className="mono add"
          aria-label="Add a filter"
          list="fields"
          placeholder="Add a filter, such as source.ip"
          value={draft.field}
          onChange={(e) => change({ field: e.target.value })}
          spellCheck={false}
        />
        {hasField && (
          <>
            <select aria-label="Condition" value={draft.not ? 'not' : ''} onChange={(e) => change({ not: e.target.value === 'not' })}>
              <option value="">must</option>
              <option value="not">must not</option>
            </select>
            <select aria-label="Comparison" value={draft.op} onChange={(e) => change({ op: e.target.value })}>
              {Object.values(ops).map((op) => (
                <option key={op} value={op}>
                  {infinitives[op] ?? op}
                </option>
              ))}
            </select>
            <input className="mono value" aria-label="Value" placeholder="value" value={draft.value} onChange={(e) => change({ value: e.target.value })} spellCheck={false} />
          </>
        )}
        <select aria-label="Time" value={range} onChange={(e) => setRange(e.target.value)}>
          {Object.entries(ranges).map(([key, r]) => (
            <option key={key} value={key}>
              {r.label}
            </option>
          ))}
          <option value={customRange}>From … to …</option>
        </select>
        {range === customRange && (
          <>
            <input type="datetime-local" step={1} aria-label="From, in UTC" value={from} onChange={(e) => setFrom(e.target.value)} required />
            <input type="datetime-local" step={1} aria-label="To, in UTC" value={to} onChange={(e) => setTo(e.target.value)} required />
            <span className="k">UTC</span>
          </>
        )}
        <button type="submit" className="button primary">
          Search
        </button>
      </div>
    </form>
  )
}

const infinitives: Record<string, string> = { is: 'be', contains: 'contain', 'starts with': 'start with', 'ends with': 'end with', 'in network': 'be in network' }
