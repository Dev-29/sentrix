import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, type Filter, type LogEvent, type SearchPage as Answer, type SearchRequest, download, post } from '../api'
import { EventTable } from '../events'
import { defaultRange, ops, parseFilters, ranges, searchPath, timeRange } from '../query'
import { navigate } from '../router'
import { Failure, Page, formatTime, onSubmit, useAction, useData } from '../ui'

const customRange = 'custom'

// SearchPage runs the search that its address describes. It starts afresh for each
// address.
export function SearchPage({ location }: { location: URL }) {
  const params = location.searchParams
  const isEmpty = [...params.keys()].length === 0
  // Fixed when the page opens, so that later pages belong to the same search.
  const [request] = useState<SearchRequest>(() => ({ ...timeRange(params, Date.now()), filters: parseFilters(params) }))
  return (
    <Page title="Search">
      <Form params={params} request={request} />
      {isEmpty ? <p className="empty">Choose a time range and filters, then search. Without a filter you see the newest events.</p> : <Results request={request} />}
    </Page>
  )
}

function Results({ request }: { request: SearchRequest }) {
  const [events, setEvents] = useState<LogEvent[]>([])
  const [place, setPlace] = useState<{ next: string; searchedTo: string }>()
  const [error, setError] = useState<ApiError>()
  const [busy, setBusy] = useState(true)
  const running = useRef<AbortController>(undefined)

  const search = useCallback(
    (after: string) => {
      running.current?.abort()
      const controller = new AbortController()
      running.current = controller
      post<Answer>('/api/search', { ...request, after }, controller.signal).then(
        (page) => {
          setEvents((old) => {
            const known = new Set(old.map((e) => e.id))
            return after ? [...old, ...page.events.filter((e) => !known.has(e.id))] : page.events
          })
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
  return (
    <>
      <div className="toolbar">
        <output>
          {busy && 'Searching…'}
          {!busy && place && `${events.length} ${events.length === 1 ? 'event' : 'events'}${place.next ? ' so far, newest first' : ''}`}
        </output>
        <Export request={request} disabled={busy || events.length === 0} />
      </div>
      <Failure error={error} />
      {place && !(busy && events.length === 0) && (
        <EventTable items={events.map((event) => ({ event_id: event.id, time: event.time, event }))} empty={place.searchedTo ? 'Nothing found so far.' : 'No event matches.'} />
      )}
      {!busy && place?.searchedTo && (
        <p className="notice">
          The time for one search ran out. Events before {formatTime(place.searchedTo)} haven't been looked at. Continue, or narrow the search.
        </p>
      )}
      {place?.next && (
        <button type="button" disabled={busy} onClick={goOn}>
          {place.searchedTo ? 'Continue to older events' : 'Show older events'}
        </button>
      )}
    </>
  )
}

function Export({ request, disabled }: { request: SearchRequest; disabled: boolean }) {
  const { busy, error, run } = useAction()
  const [isPartial, setIsPartial] = useState(false)
  return (
    <>
      <button type="button" disabled={disabled || busy} onClick={() => void run(async () => setIsPartial(!(await download(request))))}>
        {busy ? 'Exporting…' : 'Export as CSV'}
      </button>
      {isPartial && <span className="notice">There are more events than one file can hold. It has the newest ones.</span>}
      <Failure error={error} />
    </>
  )
}

const noFilter: Filter = { field: '', op: 'is', value: '', not: false }

function Form({ params, request }: { params: URLSearchParams; request: SearchRequest }) {
  const fields = useData<{ fields: { name: string; type: string }[] }>('/api/fields')
  const isCustom = params.has('from')
  const [range, setRange] = useState(isCustom ? customRange : (params.get('range') ?? defaultRange))
  const [from, setFrom] = useState(request.from.slice(0, 19))
  const [to, setTo] = useState(() => (isCustom ? request.to : new Date().toISOString()).slice(0, 19))
  // Each row needs a key of its own, because rows can be removed.
  const [rows, setRows] = useState(() => (request.filters.length > 0 ? request.filters : [noFilter]).map((filter, key) => ({ key, filter })))
  const nextKey = useRef(rows.length)
  const change = (key: number, changes: Partial<Filter>) => {
    setRows(rows.map((r) => (r.key === key ? { key, filter: { ...r.filter, ...changes } } : r)))
  }
  const submit = onSubmit(() => {
    const filters = rows.map((r) => ({ ...r.filter, field: r.filter.field.trim() })).filter((f) => f.field)
    navigate(searchPath(filters, range === customRange ? { from: `${from}Z`, to: `${to}Z` } : range))
  })
  return (
    <form className="search" onSubmit={submit}>
      <datalist id="fields">
        {fields.data?.fields.map((f) => (
          <option key={f.name} value={f.name}>
            {f.type}
          </option>
        ))}
        <option value="attributes.">any other key, such as attributes.url.path</option>
      </datalist>
      <div className="row">
        <select aria-label="Time range" value={range} onChange={(e) => setRange(e.target.value)}>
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
            <span className="quiet">UTC</span>
          </>
        )}
      </div>
      {rows.map(({ key, filter }) => (
        <div className="row" key={key}>
          <input
            aria-label="Field"
            list="fields"
            placeholder="field, such as source.ip"
            value={filter.field}
            onChange={(e) => change(key, { field: e.target.value })}
            required={filter.value !== ''}
          />
          <select aria-label="Condition" value={filter.not ? 'not' : ''} onChange={(e) => change(key, { not: e.target.value === 'not' })}>
            <option value="">must</option>
            <option value="not">must not</option>
          </select>
          <select aria-label="Comparison" value={filter.op} onChange={(e) => change(key, { op: e.target.value })}>
            {Object.values(ops).map((op) => (
              <option key={op} value={op}>
                {op === 'is' ? 'be' : op.replace('starts', 'start').replace('ends', 'end').replace('contains', 'contain').replace('in network', 'be in network')}
              </option>
            ))}
          </select>
          <input aria-label="Value" className="grow" placeholder="value" value={filter.value} onChange={(e) => change(key, { value: e.target.value })} />
          <button type="button" aria-label="Remove this filter" onClick={() => setRows(rows.filter((r) => r.key !== key))}>
            ×
          </button>
        </div>
      ))}
      <div className="row">
        <button
          type="button"
          onClick={() => {
            setRows([...rows, { key: nextKey.current, filter: noFilter }])
            nextKey.current += 1
          }}
        >
          Add a filter
        </button>
        <button type="submit" className="primary">
          Search
        </button>
      </div>
    </form>
  )
}
