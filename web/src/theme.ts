// The colours. The dark theme is the normal one, and the choice stays in this browser.
export type Theme = 'dark' | 'light'

const key = 'theme'

export function savedTheme(): Theme {
  try {
    return localStorage.getItem(key) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark' // the browser keeps nothing
  }
}

export function show(theme: Theme) {
  document.documentElement.dataset['theme'] = theme
}

export function choose(theme: Theme) {
  show(theme)
  try {
    localStorage.setItem(key, theme)
  } catch {
    // It lasts until the page is loaded again.
  }
}
