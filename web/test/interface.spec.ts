import { execFileSync, spawn } from 'node:child_process'
import { createHmac } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { type Browser, type Page, expect, test } from '@playwright/test'

type Role = 'viewer' | 'analyst' | 'admin'

interface Setup {
  url: string
  passwords: Record<Role, string>
  hostile: string
  attacker: string
  rule: string
  agent: string
}

const setup = JSON.parse(process.env['SIEM_UI_TEST'] ?? 'null') as Setup
const newPassword = 'three little words here'
const shots = process.env['SHOTS'] // keep a picture of every page in this folder

test.describe.configure({ mode: 'serial' }) // the tests use the same alert and users

// What the pages did that they must not do.
const problems: string[] = []

async function open(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ baseURL: setup.url, acceptDownloads: true })
  const page = await context.newPage()
  page.on('dialog', (dialog) => {
    problems.push(`${page.url()}: a dialog says ${dialog.message()}`)
    void dialog.dismiss()
  })
  page.on('pageerror', (error) => problems.push(`${page.url()}: ${error.message}`))
  page.on('console', (message) => {
    // The browser reports every status such as 401 as an error too.
    if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) problems.push(`${page.url()}: ${message.text()}`)
  })
  page.on('request', (request) => {
    const url = new URL(request.url())
    if (url.protocol !== 'blob:' && (url.origin !== setup.url || url.pathname.endsWith('/x'))) problems.push(`${page.url()}: requested ${request.url()}`)
  })
  return page
}

function codeFor(secret: string): string {
  const bits = [...secret].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('')
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => Number.parseInt(b, 2)))
  const step = Buffer.alloc(8)
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const sum = createHmac('sha1', key).update(step).digest()
  const start = (sum.at(-1) ?? 0) & 15
  return String((sum.readUInt32BE(start) & 0x7fff_ffff) % 1_000_000).padStart(6, '0')
}

async function login(page: Page, role: Role, password: string) {
  await page.goto('/')
  await page.getByLabel('Name').fill(`test-${role}`)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Log in' }).click()
}

async function firstLogin(page: Page, role: Role) {
  await login(page, role, setup.passwords[role])
  await expect(page.getByRole('heading', { name: 'Choose your password' })).toBeVisible()
  await picture(page, `first-login-${role}`)
  await page.getByLabel('Current password').fill(setup.passwords[role])
  await page.getByLabel('New password', { exact: true }).fill(newPassword)
  await page.getByLabel('New password again').fill(newPassword)
  await page.getByRole('button', { name: 'Change password' }).click()
}

async function picture(page: Page, name: string) {
  if (shots) await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true })
}

// harmless checks that the page shows the attacker's text as text.
async function harmless(page: Page, times: number) {
  const text = page.getByText(setup.hostile).filter({ visible: true }) // charts also have it in titles
  await expect.poll(() => text.count(), `${page.url()} shows the text`).toBeGreaterThanOrEqual(times)
  expect(await page.locator('img, script:not([src]), iframe, object').count(), `${page.url()} has elements that nobody put there`).toBe(0)
}

const pages: Partial<Record<Role, Page>> = {}

function as(role: Role): Page {
  const page = pages[role]
  if (!page) throw new Error(`${role} isn't logged in`)
  return page
}

test.afterAll(async () => {
  await Promise.all(Object.values(pages).map((page) => page.context().close()))
})

// rows are the events that a search has found.
const rows = (page: Page) => page.locator('.results tbody tr:not(.details)')

test('a wrong password says nothing about the reason', async ({ browser }) => {
  const page = await open(browser)
  await login(page, 'viewer', 'wrong')
  await expect(page.getByRole('alert')).toHaveText('The name, the password or the code is wrong.')
  await picture(page, 'login')
  await page.context().close()
})

test('the first login asks for a password, and an admin also for codes', async ({ browser }) => {
  const viewer = await open(browser)
  await firstLogin(viewer, 'viewer')
  await expect(viewer.getByRole('heading', { name: 'Overview' })).toBeVisible()
  expect(await viewer.evaluate(() => document.cookie), 'scripts can see the session').toBe('')

  const analyst = await open(browser)
  await firstLogin(analyst, 'analyst')
  await expect(analyst.getByRole('heading', { name: 'Overview' })).toBeVisible()

  const admin = await open(browser)
  await firstLogin(admin, 'admin')
  await expect(admin.getByRole('heading', { name: 'Set up one-time codes' })).toBeVisible()
  await admin.getByLabel('Your password').fill(newPassword)
  await admin.getByRole('button', { name: 'Set up codes' }).click()
  await expect(admin.getByRole('img', { name: 'QR code with the key' })).toBeVisible()
  const secret = (await admin.locator('.secret-key').innerText()).replaceAll(' ', '')
  await picture(admin, 'codes')
  await admin.getByLabel('Code that the app shows').fill(codeFor(secret))
  await admin.getByRole('button', { name: 'Confirm' }).click()
  await expect(admin.getByRole('heading', { name: 'Overview' })).toBeVisible()
  Object.assign(pages, { viewer, analyst, admin })
})

test('the overview says what to look at first', async () => {
  const page = as('viewer')
  await page.goto('/')
  await expect(page).toHaveURL(/\/overview$/)
  await expect(page.locator('header.page')).toContainText('1 alert is open')
  await expect(page.getByRole('heading', { name: '6 events' })).toBeVisible()
  await expect(page.getByRole('navigation').getByTitle('1 open')).toBeVisible()
  await expect(page.locator('.topbar')).toContainText(/Rules ran \d+ s ago/)
  await page.getByLabel('Time').selectOption('7d')
  await expect(page).toHaveURL(/range=7d/)
  await expect(page.getByRole('heading', { name: '6 events' })).toBeVisible()
  await page.locator('header.page').getByRole('link').click()
  await expect(page.getByRole('heading', { name: 'Evidence' })).toBeVisible()

  // After the installation there is nothing to see yet.
  await page.route('**/api/agents', (route) => route.fulfill({ json: { agents: [], addresses: [], only_here: false } }))
  await page.goto('/overview')
  await page.getByRole('link', { name: 'Add the first one' }).click()
  await expect(page.locator('header.page')).toContainText('No agent is enrolled yet.')
  await page.unrouteAll()
})

test('the light colours are a choice that stays in the browser', async () => {
  const page = as('viewer')
  const colours = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  await page.goto('/account')
  const dark = await colours()
  await page.getByLabel('Light').check()
  await expect.poll(colours).not.toBe(dark)
  await page.goto('/overview')
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  expect(await colours()).not.toBe(dark)
  await picture(page, 'overview-light')
  await page.goto('/account')
  await expect(page.getByLabel('Light')).toBeChecked()
  await page.getByLabel('Dark').check()
  await expect.poll(colours).toBe(dark)
})

test('from an alert to its evidence and to everything from that address in three clicks', async () => {
  const page = as('analyst')
  await page.goto('/alerts')
  let clicks = 0
  const click = async (name: string | RegExp) => {
    clicks += 1
    await page.getByRole('link', { name }).first().click()
  }
  await expect(page.getByRole('heading', { name: 'Alert 1' })).toBeVisible() // next to the list
  await harmless(page, 3)
  await picture(page, 'alerts')
  await click('Open full page')
  await expect(page.locator('.events .event')).toHaveCount(3)
  await harmless(page, 5)
  await picture(page, 'alert')
  await click(`From ${setup.attacker}`)
  // The three events of the alert and the two others from the same address.
  await expect(rows(page)).toHaveCount(5)
  await expect(page.locator('.results')).toContainText('bob')
  await expect(page.locator('.results')).not.toContainText('carol')
  expect(new URL(page.url()).searchParams.get('range')).toBe('30d')
  await picture(page, 'activity')
  expect(clicks).toBeLessThanOrEqual(3)
})

// everyPage visits all pages that have text from the logs, and some without.
async function everyPage(page: Page, look: (path: string, times: number) => Promise<void>) {
  const all: [string, string, number][] = [
    ['/overview', 'Overview', 3],
    ['/alerts', 'Alerts', 3],
    ['/alerts/1', 'Login failed', 12],
    ['/search?range=24h', 'Search', 6],
    [`/search?range=30d&f=${encodeURIComponent(`is:user.name:${setup.hostile}`)}`, 'Search', 4],
    ['/rules', 'Rules', 1],
    [`/rules/${setup.rule}`, 'Login failed', 3],
    ['/agents', 'Agents', 1],
    ['/health', 'System health', 1],
    ['/audit', 'Audit log', 1],
    ['/users', 'Users', 0],
    ['/account', 'test-admin', 0],
    [`/${encodeURIComponent(setup.hostile)}`, 'Not found', 0],
  ]
  for (const [path, title, times] of all) {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1, name: title })).toBeVisible()
    await expect(page.getByText(/^(Loading|Searching)…$/)).toHaveCount(0)
    await look(path, times)
  }
}

test('text from a log is only text on every page', async () => {
  const page = as('admin')
  await everyPage(page, async (path, times) => {
    if (path === '/rules') await page.getByLabel('Find a rule').fill(setup.hostile) // the list shows only the first rules
    if (times > 0) await harmless(page, times)
    await picture(page, path.slice(1).replaceAll(/\W+/g, '-'))
  })
  await page.goto('/alerts/1')
  // Characters that turn text around or that a terminal obeys are visible.
  await expect(page.locator('.eventbody')).toContainText(String.raw`\u{202e}\x1b[31m`)
  await page.getByLabel('Search all events').fill(setup.hostile)
  await expect(page.getByRole('listbox').getByRole('option').first()).toContainText(setup.hostile)
  await harmless(page, 12)
})

test('every page fits on a phone', async () => {
  const page = as('admin')
  await page.setViewportSize({ width: 390, height: 844 })
  await everyPage(page, async (path) => {
    expect(await page.evaluate(() => document.documentElement.scrollWidth), `${path} is too wide`).toBeLessThanOrEqual(390)
    // A long line is short in a list. Only the page of the alert has all of an event.
    if (!path.startsWith('/alerts/')) expect(await page.evaluate(() => document.documentElement.scrollHeight), `${path} is too long`).toBeLessThan(8000)
    await picture(page, `phone-${path.slice(1).replaceAll(/\W+/g, '-')}`)
  })
  await page.goto('/search?range=24h')
  const line = await page.locator('.results .line').first().boundingBox()
  expect(line?.width, 'the line of an event can be read').toBeGreaterThan(250)
  // There is no room for an alert next to the list, so that a click opens it.
  await page.goto('/alerts')
  await page.getByRole('link', { name: /Login failed/ }).last().click()
  await expect(page.getByRole('heading', { name: 'Evidence' })).toBeVisible()
  await page.setViewportSize({ width: 1440, height: 900 })
})

test('a search takes filters, says what is wrong and exports a table', async () => {
  const page = as('viewer')
  await page.goto('/search')
  await page.getByLabel('Add a filter').fill('source.ip')
  await page.getByLabel('Value').fill('nonsense')
  await page.getByRole('button', { name: 'Search' }).click()
  await expect(page.getByRole('alert')).toContainText('IP address')
  await page.getByRole('button', { name: 'source.ip is nonsense' }).click()
  await page.getByLabel('Value').fill(setup.attacker)
  await page.getByRole('button', { name: 'Search' }).click()
  await expect(rows(page)).toHaveCount(5)
  await expect(page.getByRole('heading', { name: '5 events' })).toBeVisible()
  await page.getByLabel('Add a filter').fill('user.name')
  await page.getByLabel('Condition').selectOption('must not')
  await page.getByLabel('Comparison').selectOption('contains')
  await page.getByLabel('Value').fill('IMG')
  await page.getByRole('button', { name: 'Search' }).click()
  await expect(rows(page)).toHaveCount(2)
  await expect(page.getByRole('button', { name: 'user.name not contains IMG' })).toBeVisible()
  const waiting = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export as CSV' }).click()
  const file = await waiting
  expect(file.suggestedFilename()).toMatch(/^events-[\d-]+\.csv$/)
  const text = await readFile(await file.path(), 'utf8')
  expect(text).toContain('eve')
  expect(text).not.toContain('carol')

  // The values that the events have narrow the search down.
  await page.locator('.facet').getByRole('link', { name: /^bob/ }).click()
  await expect(rows(page)).toHaveCount(1)
  await page.getByRole('button', { name: 'Remove this filter' }).last().click()
  await expect(rows(page)).toHaveCount(2)
  for (let i = 0; i < 4; i += 1) await page.goBack()
  await expect(page.getByRole('alert')).toContainText('IP address')
})

test('the search on every page guesses what the text is', async () => {
  const page = as('viewer')
  await page.goto('/overview')
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.keyboard.press('/')
  await expect(page.getByLabel('Search all events')).toBeFocused()
  await page.keyboard.type(setup.attacker)
  await expect(page.getByRole('listbox').getByRole('option')).toHaveText([`From ${setup.attacker}`, `To ${setup.attacker}`, `Lines that contain ${setup.attacker}`])
  await page.keyboard.press('Enter')
  await expect(page.getByRole('button', { name: `source.ip is ${setup.attacker}` })).toBeVisible()
  await expect(rows(page)).toHaveCount(5)
})

test('events of auditd say what happened', async () => {
  const page = as('viewer')
  const event = (id: string, fields: Record<string, string>, attributes: Record<string, string>) => ({
    id,
    time: '2026-01-02T03:04:05Z',
    fields: { raw: 'type=SYSCALL msg=audit(1.000:1): x\ntype=PATH msg=audit(1.000:1): y', 'process.name': 'cat', ...fields },
    attributes: { 'audit.type': 'SYSCALL', ...attributes },
    shortened: false,
  })
  const events = [
    event('a', { 'event.action': 'file_open', 'event.outcome': 'failure' }, { 'file.path': '/etc/shadow', 'audit.exit': '-13' }),
    event('b', { 'event.action': 'file_rename', 'event.outcome': 'failure' }, { 'file.path': setup.hostile, 'audit.exit': '-2' }),
    event('c', { 'event.action': 'process_start', 'process.command_line': '/tmp/x one two' }, {}),
    event('d', { 'event.action': 'service_stop' }, { 'service.name': 'nginx' }),
    event('e', { 'event.action': 'audit_stop', 'process.command_line': 'auditctl -e 0' }, {}),
    event('f', {}, {}),
  ]
  await page.route('**/api/search', (route) => route.fulfill({ status: 200, json: { events } }))
  await page.goto('/search?range=30d')
  const want = ['cat: open /etc/shadow (refused)', `cat: rename ${setup.hostile} (failed)`, '/tmp/x one two', 'service stop: nginx', 'audit stop: auditctl -e 0', 'type=SYSCALL']
  await expect(rows(page)).toHaveCount(want.length)
  for (const [i, text] of want.entries()) await expect(rows(page).nth(i)).toContainText(text)
  await picture(page, 'search-auditd')
  await page.unroute('**/api/search')
})

test('events of Windows and their alerts say what happened', async () => {
  const page = as('viewer')
  const time = '2026-01-02T03:04:05Z'
  const event = (id: string, action: string, fields: Record<string, string>, attributes: Record<string, string>) => ({
    id,
    time,
    fields: { raw: "<Event xmlns='x'/>", 'host.name': 'win11-07', 'event.action': action, ...fields },
    attributes: { 'winlog.event_id': '1', ...attributes },
    shortened: false,
  })
  const alice = { 'user.name': 'alice', 'event.category': 'configuration' }
  const listed = (id: string, group: string) => event(id, 'group_members_listed', { 'user.name': 'alice', 'process.name': 'powershell.exe' }, { 'user.target.group.name': group })
  const malware = { 'event.category': 'malware' }
  const tool = { 'malware.name': 'HackTool:PowerShell/WinPEAS', 'file.path': setup.hostile }
  const value = (name: string, text: string) => ({ [`winlog.event_data.${name}`]: text })
  const byTool = { 'user.name': 'alice', 'process.name': 'tool.exe' }
  // The events of an alert, what each line says, and the sentence about all of them.
  const cases: [ReturnType<typeof event>[], string[], string][] = [
    [
      [listed('a', 'Guests'), listed('b', setup.hostile)],
      ['powershell.exe asked who is in the group Guests', `powershell.exe asked who is in the group ${setup.hostile}`],
      'powershell.exe asked who is in 2 different groups on win11-07 as alice',
    ],
    [
      [event('r', 'process_start', { 'user.name': 'alice', 'process.name': 'whoami.exe', 'process.parent.name': 'cmd.exe', 'process.command_line': `whoami ${setup.hostile}` }, {})],
      [`whoami ${setup.hostile}`],
      `alice ran whoami ${setup.hostile} on win11-07`,
    ],
    [[event('c', 'account_created', alice, { 'user.target.name': setup.hostile })], [`Account ${setup.hostile} created`], `alice created the account ${setup.hostile} on win11-07`],
    [
      [event('d', 'group_member_added', alice, { 'user.target.name': 'S-1-5-21-1', 'user.target.group.name': 'Administrators' })],
      ['S-1-5-21-1 added to the group Administrators'],
      'alice added S-1-5-21-1 to the group Administrators on win11-07',
    ],
    [
      [event('e', 'service_installed', {}, { 'service.name': 'x', 'service.command_line': 'cmd /c a.exe' })],
      ['Service x installed: cmd /c a.exe'],
      'Someone installed the service x on win11-07, which starts cmd /c a.exe',
    ],
    [[event('f', 'audit_policy_changed', alice, {})], ['Changed what Windows records'], 'alice changed what Windows records on win11-07'],
    [[event('g', 'powershell_script', {}, value('ScriptBlockText', '\n  Start-ACLCheck'))], ['Start-ACLCheck'], 'PowerShell ran a part of a script that matches the rule on win11-07'],
    [
      [event('h', 'malware_found', malware, tool), event('i', 'malware_handled', { ...malware, 'event.outcome': 'success' }, tool)],
      [`Found HackTool:PowerShell/WinPEAS in ${setup.hostile}`, `Removed or blocked HackTool:PowerShell/WinPEAS in ${setup.hostile}`],
      'Microsoft Defender found HackTool:PowerShell/WinPEAS on win11-07 and removed or blocked it',
    ],
    [[event('j', 'malware_handled', { ...malware, 'event.outcome': 'failure' }, {})], ['Couldn’t remove or block malware'], 'Microsoft Defender found malware on win11-07 and couldn’t remove or block it every time'],
    [
      [event('k', 'antivirus_disabled', {}, {}), event('l', 'antivirus_setting_changed', {}, value('New Value', 'Exclusions = 1')), event('m', 'antivirus_setting_changed', {}, value('Old Value', 'y = 2'))],
      ['A part of Microsoft Defender was turned off', 'Setting of Defender changed: Exclusions = 1', 'Setting of Defender removed: y = 2'],
      'Microsoft Defender was turned off or weakened on win11-07',
    ],
    [
      [event('n', 'antivirus_setting_changed', { 'event.outcome': 'failure' }, value('Value', 'z = 1'))],
      ['Defender refused a change: z = 1'],
      'Someone tried to weaken Microsoft Defender on win11-07, and it refused',
    ],
    // From here on, events of Sysmon
    [
      [event('s1', 'network_connection', { ...byTool, 'destination.ip': '203.0.113.9', 'destination.port': '443' }, { 'network.direction': 'outbound' })],
      ['tool.exe connected to 203.0.113.9, port 443'],
      'tool.exe connected to 203.0.113.9 on win11-07 as alice',
    ],
    [
      [event('s2', 'network_connection', { ...byTool, 'source.ip': '203.0.113.9', 'destination.ip': '192.0.2.20', 'destination.port': '4444' }, { 'network.direction': 'inbound' })],
      ['203.0.113.9 connected to tool.exe, port 4444'],
      '203.0.113.9 connected to tool.exe on win11-07',
    ],
    [
      [
        event('s3', 'dns_query', { ...byTool, 'event.outcome': 'success' }, { 'dns.question.name': setup.hostile }),
        event('s4', 'dns_query', { ...byTool, 'event.outcome': 'failure' }, { 'dns.question.name': 'b.onion' }),
      ],
      [`tool.exe asked for the address of ${setup.hostile}`, 'tool.exe asked for the address of b.onion, without success'],
      'tool.exe asked for the address of 2 names on win11-07 as alice',
    ],
    [[event('s5', 'file_create', byTool, { 'file.path': setup.hostile })], [`tool.exe created ${setup.hostile}`], `tool.exe created ${setup.hostile} on win11-07 as alice`],
    [
      [event('s6', 'registry_set', byTool, { 'registry.path': String.raw`HKLM\Run\a`, 'registry.data': setup.hostile })],
      [String.raw`tool.exe changed the registry value HKLM\Run\a to ${setup.hostile}`],
      String.raw`tool.exe changed the registry value HKLM\Run\a to ${setup.hostile} on win11-07 as alice`,
    ],
    [
      [event('s7', 'process_access', byTool, { 'process.target.executable': 'lsass.exe' })],
      ['tool.exe opened the running program lsass.exe'],
      'tool.exe opened the running program lsass.exe on win11-07 as alice',
    ],
    [[event('s8', 'remote_thread', byTool, { 'process.target.executable': 'explorer.exe' })], ['tool.exe started code inside explorer.exe'], 'tool.exe started code inside explorer.exe on win11-07 as alice'],
    [[event('s9', 'pipe_create', byTool, value('PipeName', setup.hostile))], [`tool.exe opened the pipe ${setup.hostile}`], `tool.exe opened the pipe ${setup.hostile} on win11-07 as alice`],
    [
      [event('s10', 'wmi_subscription_change', alice, { ...value('Operation', 'Created'), ...value('Destination', setup.hostile) })],
      [`Changed what WMI runs by itself: ${setup.hostile}`],
      'alice changed what WMI runs by itself on win11-07',
    ],
    [
      [event('s11', 'sysmon_state_change', {}, value('State', 'Stopped')), event('s12', 'sysmon_config_change', {}, value('Configuration', setup.hostile)), event('s13', 'sysmon_error', {}, value('Description', 'x'))],
      ['Sysmon: Stopped', `Sysmon has other settings: ${setup.hostile}`, 'Sysmon reports an error: x'],
      'Sysmon was stopped, has other settings or doesn’t work on win11-07',
    ],
  ]
  for (const [i, [events, lines, sentence]] of cases.entries()) {
    const alert = {
      ...{ id: 900 + i, rule_id: setup.rule, title: 'T', detail: `rule by A. Writer ${setup.hostile}`, level: 'high', status: 'open', risk_score: 73, group: [], threat_match: false, more_events: false },
      ...{ first_event_at: time, last_event_at: time, created_at: time, events: events.length, notes: [], notifications: [] },
    }
    await page.route(`**/api/alerts/${alert.id}`, (route) => route.fulfill({ status: 200, json: alert }))
    await page.route(`**/api/alerts/${alert.id}/events`, (route) => route.fulfill({ status: 200, json: { events: events.map((e) => ({ event_id: e.id, time, event: e })) } }))
    await page.goto(`/alerts/${alert.id}`)
    await expect(page.locator('.story h2')).toContainText(sentence)
    await expect(page.locator('.event .summary code')).toHaveText(lines)
    await expect(page.getByText(`Rule by A. Writer ${setup.hostile}`)).toBeVisible()
    await picture(page, `alert-windows-${i}`)
  }

  const others = [
    event('o', 'windows_logon', { 'event.outcome': 'failure', 'user.name': 'alice', 'source.ip': setup.attacker }, {}),
    event('p', 'process_start', { 'process.command_line': 'whoami /all' }, {}),
    event('q', '', {}, {}),
  ]
  await page.route('**/api/search', (route) => route.fulfill({ status: 200, json: { events: others } }))
  await page.goto('/search?range=30d')
  const want = [`Failed login as alice from ${setup.attacker}`, 'whoami /all', '<Event']
  await expect(rows(page)).toHaveCount(want.length)
  for (const [i, text] of want.entries()) await expect(rows(page).nth(i)).toContainText(text)
  await page.unrouteAll()
})

// The server's own tests make real searches run into the limits. Here its answers
// are given, to see what the page does with them.
test('a search that reaches a limit says so and can go on', async () => {
  const page = as('viewer')
  const event = (id: string, line: string) => ({ id, time: '2026-01-02T03:04:05Z', fields: { raw: line }, shortened: false })
  const answers = [
    { status: 200, json: { events: [event('a', 'first line')], next: 'place-1', searched_to: '2026-01-02T00:00:00Z', summary: { error: 'there are too many events to count them all' } } },
    { status: 422, json: { error: 'the search reads too much: choose a shorter time' } },
    { status: 200, json: { events: [event('a', 'first line'), event('b', 'second line')] } },
  ]
  const places: unknown[] = []
  await page.route('**/api/search', async (route) => {
    places.push((route.request().postDataJSON() as { after: string }).after)
    await route.fulfill(answers[places.length - 1] ?? { status: 500 })
  })
  await page.route('**/api/search/csv', (route) =>
    route.fulfill({ status: 200, contentType: 'text/csv', headers: { 'Export-Complete': 'false' }, body: 'time\r\n' }),
  )
  await page.goto('/search?range=30d')
  await expect(page.getByText("Events before 2026-01-02 00:00:00 haven't been looked at.")).toBeVisible()
  await expect(page.getByText('Without a chart: there are too many events to count them all.')).toBeVisible()
  await expect(page.getByRole('heading', { name: '1 event so far' })).toBeVisible()
  await picture(page, 'search-limit')
  const goOn = page.getByRole('button', { name: 'Continue to older events' })
  await goOn.click()
  await expect(page.getByRole('alert')).toHaveText('The search reads too much: choose a shorter time.')
  await expect(rows(page)).toHaveCount(1)
  await goOn.click()
  await expect(rows(page)).toHaveCount(2)
  await expect(goOn).toHaveCount(0)
  expect(places).toEqual(['', 'place-1', 'place-1'])
  await page.getByRole('button', { name: 'Export as CSV' }).click()
  await expect(page.getByText('There are more events than one file can hold.')).toBeVisible()
  await page.unrouteAll()
})

test('each role sees what it can do', async () => {
  const viewer = as('viewer')
  await viewer.goto('/alerts/1')
  await expect(viewer.getByRole('heading', { name: 'Evidence' })).toBeVisible()
  await expect(viewer.getByRole('button', { name: 'Start investigating' })).toHaveCount(0)
  await expect(viewer.getByLabel('Note')).toHaveCount(0)
  await expect(viewer.getByRole('link', { name: 'Users' })).toHaveCount(0)
  await viewer.goto('/users')
  await expect(viewer.getByRole('heading', { name: 'Not found' })).toBeVisible()
  await viewer.goto('/rules')
  await viewer.getByLabel('Find a rule').fill('login failed')
  await expect(viewer.getByRole('link', { name: /^Login failed/ })).toBeVisible()
  await expect(viewer.getByRole('switch')).toHaveCount(0)
  await expect(viewer.getByRole('button', { name: 'Add a rule' })).toHaveCount(0)

  const analyst = as('analyst')
  await analyst.goto('/alerts/1')
  await analyst.getByRole('button', { name: 'Start investigating' }).click()
  await analyst.getByLabel('Note').fill(`look at ${setup.hostile}`)
  await analyst.getByRole('button', { name: 'Add note' }).click()
  await expect(analyst.locator('.notes')).toContainText(`look at ${setup.hostile}`)
  // Without a reason, the browser asks for it and the alert stays open.
  await analyst.getByRole('button', { name: 'Close alert' }).click()
  await expect(analyst.locator('header.page')).toContainText('Investigating')
  await analyst.getByLabel('Close as').selectOption('False positive')
  await analyst.getByLabel('Comment').fill(`asked ${setup.hostile}`)
  await analyst.getByRole('button', { name: 'Close alert' }).click()
  await expect(analyst.locator('.notes')).toContainText('test-analyst closed it as a false positive')
  await expect(analyst.locator('.notes')).toContainText(`asked ${setup.hostile}`)
  await expect(analyst.locator('header.page')).toContainText('Closed, false positive')
  await harmless(analyst, 7)
  await analyst.goto(`/rules/${setup.rule}`)
  await expect(analyst.getByRole('button', { name: 'Turn off' })).toHaveCount(0)
  await analyst.getByRole('button', { name: 'Add a suppression' }).click()
  await analyst.getByLabel('Condition').fill('source.ip: 10.0.0.5')
  await analyst.getByLabel('Reason').fill('a scanner')
  await analyst.getByRole('button', { name: 'Add suppression' }).click()
  await expect(analyst.getByRole('cell', { name: 'a scanner' })).toBeVisible()
})

async function downloadPackage(page: Page): Promise<{ name: string; data: Buffer }> {
  const waiting = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Download package' }).click()
  const download = await waiting
  await expect(page.getByRole('alert')).toHaveCount(0)
  return { name: download.suggestedFilename(), data: await readFile(await download.path()) }
}

// From the button to the first report, with what the page hands out. Only the last step
// differs from a real computer: install-agent.sh would need root rights.
test('an admin adds an agent', async () => {
  const page = as('admin')
  await page.goto('/agents')
  await page.getByRole('button', { name: 'Add an agent' }).click()
  await expect(page.getByText('only from the computer it runs on')).toBeVisible() // the test's gateway is on 127.0.0.1
  await page.getByLabel('System').selectOption('windows')
  await expect(page.getByText('Install.cmd', { exact: true })).toBeVisible()
  const zip = await downloadPackage(page)
  expect(zip.name).toBe('sentrix-agent-windows.zip')
  expect(zip.data.subarray(0, 2).toString()).toBe('PK')
  for (const file of ['Install.cmd', 'Install with more logging.cmd', 'Install with Sysmon.cmd', 'install-agent.ps1', 'sysmon.xml', 'agent.json', 'siem-agent.exe']) expect(zip.data.includes(file), file).toBe(true)
  await page.getByLabel('Collect').selectOption('Also programs and scripts')
  await expect(page.getByText('Install with more logging.cmd', { exact: true })).toBeVisible()
  await expect(page.getByText('Passwords in commands and scripts are recorded too')).toBeVisible()
  await picture(page, 'add-windows')
  await page.getByLabel('Collect').selectOption('Also connections, DNS and the registry')
  await expect(page.getByText('Install with Sysmon.cmd', { exact: true })).toBeVisible()
  await expect(page.getByText('Passwords in commands and scripts are recorded too')).toBeVisible()
  await expect(page.getByText('which websites people visit')).toBeVisible()
  await picture(page, 'add-windows-sysmon')
  // Linux has no Sysmon, so the choice falls back to the most there is.
  await page.getByLabel('System').selectOption('linux')
  await expect(page.getByLabel('Collect').locator('option:checked')).toHaveText('Also files and programs')
  await expect(page.getByLabel('Collect').locator('option')).toHaveCount(2)
  await page.getByLabel('System').selectOption('windows')
  await page.getByLabel('Collect').selectOption('Logins, services and Defender')

  await page.getByLabel('System').selectOption('linux')
  const command = page.locator('.secret').filter({ hasText: 'Command' }).locator('code')
  await expect(command).toHaveText('sudo sh sentrix-agent-linux.sh')
  await page.getByLabel('Collect').selectOption('Also files and programs')
  await expect(command).toHaveText('sudo sh sentrix-agent-linux.sh --audit')
  await page.getByLabel('Also its web server').check()
  await expect(command).toHaveText('sudo sh sentrix-agent-linux.sh --audit --web')
  await expect(page.getByText('private data, such as search words')).toContainText('which programs the web server starts')
  await picture(page, 'add-linux-audit')
  await page.getByLabel('Collect').selectOption('Logins, sudo and services')
  await expect(command).toHaveText('sudo sh sentrix-agent-linux.sh --web')
  await page.getByLabel('Also its web server').uncheck()
  await expect(command).toHaveText('sudo sh sentrix-agent-linux.sh')
  await page.getByLabel('Address of this server').selectOption('127.0.0.1')
  const { name: file, data: packed } = await downloadPackage(page)
  expect(file).toBe('sentrix-agent-linux.sh')
  const dir = test.info().outputPath('computer')
  await mkdir(dir, { recursive: true })
  const end = packed.indexOf('\nexit\n') + '\nexit\n'.length
  await writeFile(`${dir}/files.tar.gz`, packed.subarray(end))
  execFileSync('tar', ['-xzf', 'files.tar.gz'], { cwd: dir })
  const [, server = '', fingerprint = ''] = /install-agent\.sh" '(\S+)' '(\S+)'/.exec(packed.subarray(0, end).toString()) ?? []
  const settings = JSON.parse(await readFile(`${dir}/agent.json`, 'utf8')) as object
  const name = '<b>web77</b>'
  const inputs = [{ path: `${dir}/log`, source_type: 'json', timezone: 'UTC' }]
  await writeFile(`${dir}/mine.json`, JSON.stringify({ ...settings, inputs, host_name: name, state_dir: `${dir}/state`, metrics_addr: '127.0.0.1:0' }))

  await page.getByLabel('Valid for').selectOption('60')
  await page.getByRole('button', { name: 'Create token' }).click()
  await expect(page.getByText('Waiting for the host')).toBeVisible()
  await picture(page, 'add-linux')
  const token = await page.locator('.secret').filter({ hasText: 'Token' }).locator('code').innerText()
  expect(packed.includes(token)).toBe(false)
  const enroll = ['enroll', '--config', 'mine.json', '--server', server, '--ca-fingerprint', fingerprint]
  expect(execFileSync('./siem-agent', enroll, { cwd: dir, input: `wrong\n${token}\n`, encoding: 'utf8' })).toContain('enrolled as')
  await expect(page.getByText('hasn’t reported yet')).toBeVisible()
  const agent = spawn('./siem-agent', ['run', '--config', 'mine.json'], { cwd: dir, stdio: 'ignore' })
  try {
    await expect(page.getByText(`${name} has joined.`)).toBeVisible()
    await expect(page.locator('section.host').filter({ hasText: name })).toContainText('Working')
    await picture(page, 'joined')
  } finally {
    agent.kill()
  }
})

test('an admin manages rules, agents and users', async ({ browser }) => {
  const page = as('admin')
  await page.goto(`/rules/${setup.rule}`)
  await page.getByRole('button', { name: 'Turn off' }).click()
  await expect(page.getByRole('button', { name: 'Turn on' })).toBeVisible()
  await page.getByText('Change this rule').click()
  const source = page.getByLabel('Rule in YAML')
  await source.fill((await source.inputValue()).replace('min_count: 3', 'min_count: 0'))
  await page.getByRole('button', { name: 'Save rule' }).click()
  await expect(page.getByRole('alert')).toContainText('min_count')
  await source.fill((await source.inputValue()).replace('min_count: 0', 'min_count: 4'))
  await page.getByRole('button', { name: 'Save rule' }).click()
  await expect(page.locator('pre')).toContainText('min_count: 4')

  await page.goto('/rules')
  const listed = page.locator('.panel').filter({ hasText: 'What happens on your hosts' }).locator('tbody tr')
  await expect(listed).toHaveCount(25)
  await page.getByRole('button', { name: 'Show more of the 100 rules' }).click()
  await expect(listed).toHaveCount(50)
  await expect(page.locator('header.page')).toContainText('of the 14 attack stages')
  await page.getByLabel('Find a rule').fill('nothing like this')
  await expect(page.getByText('No rule has this in its title.')).toBeVisible()
  await page.getByLabel('Find a rule').fill('login FAILED')
  await expect(listed).toHaveCount(1)
  await picture(page, 'rules-found')
  const isOn = page.getByRole('switch', { name: /^Login failed/ })
  await expect(isOn).not.toBeChecked()
  await isOn.click()
  await expect(isOn).toBeChecked()

  await page.goto('/agents')
  const host = page.locator('section.host').filter({ hasText: setup.agent })
  await host.getByRole('button', { name: 'Revoke' }).click()
  await host.getByRole('button', { name: 'Cancel' }).click()
  await expect(host).toContainText('Working')
  await host.getByRole('button', { name: 'Revoke' }).click()
  await host.getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByRole('row').filter({ hasText: setup.agent })).toBeVisible() // among the revoked
  await expect(host).toHaveCount(0)

  await page.goto('/users')
  await page.getByLabel('Name', { exact: true }).fill('test-new')
  await page.getByRole('button', { name: 'Add user' }).click()
  await expect(page.locator('.secret code')).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: 'test-new' })).toContainText('First login pending')
  await picture(page, 'new-user')
  await page.getByRole('button', { name: 'test-analyst' }).click()
  await expect(page.locator('.rail')).toContainText('Closed alert 1 as a false positive')

  // An open session ends when an admin disables the user. The page notices it without a click.
  const other = await open(browser)
  await login(other, 'viewer', newPassword)
  await expect(other.getByRole('heading', { name: 'Overview' })).toBeVisible()
  const viewer = page.getByRole('row').filter({ hasText: 'test-viewer' })
  await viewer.getByRole('button', { name: 'Disable' }).click()
  await viewer.getByRole('button', { name: 'Disable' }).click()
  await expect(viewer).toContainText('Disabled')
  await expect(other.getByRole('button', { name: 'Log in' })).toBeVisible({ timeout: 20_000 })
  await other.context().close()

  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('button', { name: 'Log in' })).toBeVisible()
  await page.goto('/alerts')
  await expect(page.getByRole('button', { name: 'Log in' })).toBeVisible()
})

test('no page ran a script, loaded something from elsewhere or broke its policy', () => {
  expect(problems).toEqual([])
})
