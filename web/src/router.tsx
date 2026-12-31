// A small router: the path decides which page shows, and links change it without
// loading everything again.
import { type AnchorHTMLAttributes, type MouseEvent, useMemo, useSyncExternalStore } from 'react'

const listeners = new Set<() => void>()

function changed() {
  for (const listener of listeners) listener()
}

function subscribe(listener: () => void) {
  if (listeners.size === 0) window.addEventListener('popstate', changed)
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
    if (listeners.size === 0) window.removeEventListener('popstate', changed)
  }
}

export function navigate(to: string) {
  window.history.pushState(null, '', to)
  window.scrollTo(0, 0)
  changed()
}

// replace changes the address without a new entry in the history.
export function replace(to: string) {
  window.history.replaceState(null, '', to)
  changed()
}

export function useLocation(): URL {
  const href = useSyncExternalStore(subscribe, () => window.location.href)
  return useMemo(() => new URL(href), [href])
}

// Link goes to a page of this interface. The path must start with a slash, so that
// nothing from a log can turn it into another address.
export function Link({ to, children, ...rest }: { to: `/${string}` } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href' | 'onClick'>) {
  const follow = (event: MouseEvent) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    navigate(to)
  }
  return (
    <a href={to} onClick={follow} {...rest}>
      {children}
    </a>
  )
}

// withParams returns the current path with other parameters. Empty ones disappear.
export function withParams(location: URL, changes: Record<string, string>): `/${string}` {
  const params = new URLSearchParams(location.search)
  for (const [name, value] of Object.entries(changes)) {
    if (value) params.set(name, value)
    else params.delete(name)
  }
  const query = params.toString()
  return `/${location.pathname.slice(1)}${query ? `?${query}` : ''}`
}
