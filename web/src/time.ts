// Times are in UTC, like the logs.

// How far the clock of this computer is behind the server's.
let behind = 0

export function setServerTime(time: string) {
  behind = Date.parse(time) - Date.now()
}

export function now(): number {
  return Date.now() + behind
}

export const second = 1000
export const minute = 60 * second
export const hour = 60 * minute
export const day = 24 * hour

const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const longMonths = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December']

function iso(time: string | number): string | undefined {
  const date = new Date(time)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

// fullTime returns a time such as 2026-01-02 03:04:05.
export function fullTime(time: string): string {
  return iso(time)?.replace('T', ' ').slice(0, 19) ?? time
}

// clockTime returns a time such as 03:04, or 03:04:05 with the length 8.
export function clockTime(time: string | number, length = 5): string {
  return iso(time)?.slice(11, 11 + length) ?? String(time)
}

// dayName returns a day such as 2 Jan.
export function dayName(time: string | number): string {
  const text = iso(time)
  return text ? `${Number(text.slice(8, 10))} ${months[Number(text.slice(5, 7)) - 1]}` : String(time)
}

// longDay returns a day such as 2 January 2026.
export function longDay(time: string): string {
  const text = iso(time)
  return text ? `${Number(text.slice(8, 10))} ${longMonths[Number(text.slice(5, 7)) - 1]} ${text.slice(0, 4)}` : time
}

// dayTime returns a time such as 2 Jan 2026, 03:04:05.
export function dayTime(time: string): string {
  const text = iso(time)
  return text ? `${dayName(time)} ${text.slice(0, 4)}, ${clockTime(time, 8)}` : time
}

function isToday(time: string | number): boolean {
  return Math.floor(new Date(time).getTime() / day) === Math.floor(now() / day)
}

// shortTime returns the time of today, or the day before the time of another day.
export function shortTime(time: string, length = 5): string {
  return isToday(time) ? clockTime(time, length) : `${dayName(time)}, ${clockTime(time, length)}`
}

const units: [number, string, string][] = [
  [day, 'days', 'day'],
  [hour, 'h', 'hour'],
  [minute, 'min', 'minute'],
  [second, 's', 'second'],
]

function largest(ms: number, atLeast: number): [number, string, string] {
  // From two days on, a number of hours says little.
  const [size, short, long] = units.find(([length]) => ms >= (length === day ? 2 : atLeast) * length) ?? [second, 's', 'second']
  return [Math.floor(ms / size), short, long]
}

// shortLength returns a length of time such as 3 h.
export function shortLength(ms: number, atLeast = 1): string {
  const [n, unit] = largest(ms, atLeast)
  return `${n} ${unit}`
}

// longLength returns a length of time such as 3 hours.
export function longLength(ms: number, atLeast = 1): string {
  const [n, , unit] = largest(ms, atLeast)
  return `${n} ${n === 1 ? unit : `${unit}s`}`
}

// Between events, 90 seconds say more than 1 minute.
export const shortSpan = (ms: number) => shortLength(ms, 2)
export const longSpan = (ms: number) => longLength(ms, 2)

export function age(time: string): string {
  const ms = now() - new Date(time).getTime()
  return ms < 0 ? `in ${shortLength(-ms)}` : `${shortLength(ms)} ago`
}
