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

async function open(browser: Browser, colorScheme: 'light' | 'dark' = 'light'): Promise<Page> {
  const context = await browser.newContext({ baseURL: setup.url, colorScheme, acceptDownloads: true })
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
  await expect(page.getByText(setup.hostile).first()).toBeVisible()
  expect(await page.getByText(setup.hostile).count(), `${page.url()} shows the text`).toBeGreaterThanOrEqual(times)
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

test('a wrong password says nothing about the reason', async ({ browser }) => {
  const page = await open(browser, 'dark')
  await login(page, 'viewer', 'wrong')
  await expect(page.getByRole('alert')).toHaveText('The name, the password or the code is wrong.')
  await picture(page, 'login-dark')
  await page.context().close()
})

test('the first login asks for a password, and an admin also for codes', async ({ browser }) => {
  const viewer = await open(browser)
  await firstLogin(viewer, 'viewer')
  await expect(viewer.getByRole('heading', { name: 'Alerts' })).toBeVisible()
  expect(await viewer.evaluate(() => document.cookie), 'scripts can see the session').toBe('')

  const analyst = await open(browser, 'dark')
  await firstLogin(analyst, 'analyst')
  await expect(analyst.getByRole('heading', { name: 'Alerts' })).toBeVisible()

  const admin = await open(browser)
  await firstLogin(admin, 'admin')
  await expect(admin.getByRole('heading', { name: 'Set up one-time codes' })).toBeVisible()
  await admin.getByLabel('Your password').fill(newPassword)
  await admin.getByRole('button', { name: 'Set up codes' }).click()
  await expect(admin.getByRole('img', { name: 'QR code with the key' })).toBeVisible()
  const secret = (await admin.locator('.key').innerText()).replaceAll(' ', '')
  await picture(admin, 'codes')
  await admin.getByLabel('Code that the app shows').fill(codeFor(secret))
  await admin.getByRole('button', { name: 'Confirm' }).click()
  await expect(admin.getByRole('heading', { name: 'Alerts' })).toBeVisible()
  Object.assign(pages, { viewer, analyst, admin })
})

test('from an alert to its evidence and to everything from that address in three clicks', async () => {
  const page = as('analyst')
  await page.goto('/alerts')
  let clicks = 0
  const click = async (name: string | RegExp) => {
    clicks += 1
    await page.getByRole('link', { name }).first().click()
  }
  await harmless(page, 2)
  await picture(page, 'alerts-dark')
  await click(/^Login failed/)
  await expect(page.locator('.timeline tbody tr')).toHaveCount(3)
  await harmless(page, 5)
  await picture(page, 'alert-dark')
  await click(`from ${setup.attacker}`)
  // The three events of the alert and the two others from the same address.
  await expect(page.locator('.events tbody tr')).toHaveCount(5)
  await expect(page.locator('.events')).toContainText('bob')
  await expect(page.locator('.events')).not.toContainText('carol')
  expect(new URL(page.url()).searchParams.get('range')).toBe('30d')
  await picture(page, 'activity-dark')
  expect(clicks).toBeLessThanOrEqual(3)
})

test('text from a log is only text on every page', async () => {
  const page = as('admin')
  const visit = async (path: string, title: string, times: number) => {
    await page.goto(path)
    await expect(page.getByRole('heading', { level: 1, name: title })).toBeVisible()
    await expect(page.getByText('Loading…')).toHaveCount(0)
    if (times > 0) await harmless(page, times)
    await picture(page, path.slice(1).replaceAll(/\W+/g, '-'))
  }
  await visit('/alerts', 'Alerts', 2)
  await visit('/alerts/1', 'Login failed', 5)
  await page.locator('.expand').first().click()
  await expect(page.locator('.details .values')).toBeVisible()
  await harmless(page, 12)
  // Characters that turn text around or that a terminal obeys are visible.
  await expect(page.locator('.details')).toContainText(String.raw`\u{202e}\x1b[31m`)
  await picture(page, 'event')
  await visit('/search?range=24h', 'Search', 6)
  await visit(`/search?range=30d&f=${encodeURIComponent(`is:user.name:${setup.hostile}`)}`, 'Search', 3)
  await expect(page.getByLabel('Value')).toHaveValue(setup.hostile)
  await visit('/rules', 'Rules', 1)
  await visit(`/rules/${setup.rule}`, 'Login failed', 3)
  await visit('/agents', 'Agents', 1)
  await visit('/health', 'System health', 1)
  await visit('/audit', 'Audit log', 1)
  await visit('/users', 'Users', 0)
  await visit('/account', 'Your account', 0)
  await visit(`/${encodeURIComponent(setup.hostile)}`, 'Not found', 0)
})

test('a search takes filters, says what is wrong and exports a table', async () => {
  const page = as('viewer')
  await page.goto('/search')
  await page.getByLabel('Field').fill('source.ip')
  await page.getByLabel('Value').fill('nonsense')
  await page.getByRole('button', { name: 'Search' }).click()
  await expect(page.getByRole('alert')).toContainText('IP address')
  await page.getByLabel('Value').fill(setup.attacker)
  await page.getByRole('button', { name: 'Add a filter' }).click()
  await page.getByLabel('Field').nth(1).fill('user.name')
  await page.getByLabel('Condition').nth(1).selectOption('must not')
  await page.getByLabel('Comparison').nth(1).selectOption('contains')
  await page.getByLabel('Value').nth(1).fill('IMG')
  await page.getByRole('button', { name: 'Search' }).click()
  await expect(page.locator('.events tbody tr')).toHaveCount(2)
  await expect(page.getByLabel('Condition').nth(1)).toHaveValue('not')
  const waiting = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export as CSV' }).click()
  const file = await waiting
  expect(file.suggestedFilename()).toMatch(/^events-[\d-]+\.csv$/)
  const text = await readFile(await file.path(), 'utf8')
  expect(text).toContain('eve')
  expect(text).not.toContain('carol')
  await page.goBack()
  await expect(page.getByRole('alert')).toContainText('IP address')
})

// The server's own tests make real searches run into the limits. Here its answers
// are given, to see what the page does with them.
test('a search that reaches a limit says so and can go on', async () => {
  const page = as('viewer')
  const event = (id: string, line: string) => ({ id, time: '2026-01-02T03:04:05Z', fields: { raw: line }, shortened: false })
  const answers = [
    { status: 200, json: { events: [event('a', 'first line')], next: 'place-1', searched_to: '2026-01-02T00:00:00Z' } },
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
  await picture(page, 'search-limit')
  const goOn = page.getByRole('button', { name: 'Continue to older events' })
  await goOn.click()
  await expect(page.getByRole('alert')).toHaveText('The search reads too much: choose a shorter time.')
  await expect(page.locator('.events tbody tr')).toHaveCount(1)
  await goOn.click()
  await expect(page.locator('.events tbody tr')).toHaveCount(2)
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
  await expect(viewer.getByRole('heading', { name: 'Work on it' })).toHaveCount(0)
  await expect(viewer.getByRole('link', { name: 'Users' })).toHaveCount(0)
  await viewer.goto('/users')
  await expect(viewer.getByRole('heading', { name: 'Not found' })).toBeVisible()

  const analyst = as('analyst')
  await analyst.goto('/alerts/1')
  await analyst.getByRole('button', { name: 'Start to investigate' }).click()
  await analyst.getByLabel('Note').fill(`asked ${setup.hostile}`)
  await analyst.getByLabel('Result').selectOption('Close: a false alarm')
  await analyst.getByRole('button', { name: 'Close the alert' }).click()
  await expect(analyst.locator('.notes')).toContainText(`closed as false positive: asked ${setup.hostile}`)
  await expect(analyst.locator('.page-head')).toContainText('closed: false positive')
  await expect(analyst.locator('.notes')).toContainText('test-analyst')
  await harmless(analyst, 5)
  await analyst.goto(`/rules/${setup.rule}`)
  await expect(analyst.getByRole('button', { name: 'Turn off' })).toHaveCount(0)
  await analyst.getByText('Add a suppression').click()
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
test('an admin adds a computer', async () => {
  const page = as('admin')
  await page.goto('/agents')
  await page.getByText('Add a computer').click()
  await expect(page.getByText('only from the computer it runs on')).toBeVisible() // the test's gateway is on 127.0.0.1
  await page.getByLabel('System').selectOption('windows')
  await expect(page.getByText('Install.cmd')).toBeVisible()
  const zip = await downloadPackage(page)
  expect(zip.name).toBe('sentrix-agent-windows.zip')
  expect(zip.data.subarray(0, 2).toString()).toBe('PK')
  for (const file of ['Install.cmd', 'install-agent.ps1', 'agent.json', 'siem-agent.exe']) expect(zip.data.includes(file), file).toBe(true)
  await picture(page, 'add-windows')

  await page.getByLabel('System').selectOption('linux')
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
  await expect(page.getByText('Waiting for the computer')).toBeVisible()
  await picture(page, 'add-linux')
  const token = await page.locator('.secret').filter({ hasText: 'Token' }).locator('code').innerText()
  expect(packed.includes(token)).toBe(false)
  const enroll = ['enroll', '--config', 'mine.json', '--server', server, '--ca-fingerprint', fingerprint]
  expect(execFileSync('./siem-agent', enroll, { cwd: dir, input: `wrong\n${token}\n`, encoding: 'utf8' })).toContain('enrolled as')
  await expect(page.getByText('hasn’t reported yet')).toBeVisible()
  const agent = spawn('./siem-agent', ['run', '--config', 'mine.json'], { cwd: dir, stdio: 'ignore' })
  try {
    await expect(page.getByText(`${name} has joined.`)).toBeVisible()
    await expect(page.getByRole('row').filter({ hasText: name })).toContainText('working')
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

  await page.goto('/agents')
  const row = page.getByRole('row').filter({ hasText: setup.agent })
  await row.getByRole('button', { name: 'Revoke' }).click()
  await row.getByRole('button', { name: 'Cancel' }).click()
  await expect(row).toContainText('working')
  await row.getByRole('button', { name: 'Revoke' }).click()
  await row.getByRole('button', { name: 'Revoke' }).click()
  await expect(row).toContainText('revoked')

  await page.goto('/users')
  await page.getByText('Add a user').click()
  await page.getByLabel('Name').fill('test-new')
  await page.getByRole('button', { name: 'Add user' }).click()
  await expect(page.locator('.secret code')).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: 'test-new' })).toContainText('first login pending')
  await picture(page, 'new-user')

  // An open session ends when an admin disables the user.
  const other = await open(browser)
  await login(other, 'viewer', newPassword)
  await expect(other.getByRole('heading', { name: 'Alerts' })).toBeVisible()
  const viewer = page.getByRole('row').filter({ hasText: 'test-viewer' })
  await viewer.getByRole('button', { name: 'Disable' }).click()
  await viewer.getByRole('button', { name: 'Disable' }).click()
  await expect(viewer).toContainText('disabled')
  await other.getByRole('link', { name: 'Rules' }).click()
  await expect(other.getByRole('heading', { name: 'Log in' })).toBeVisible()
  await other.context().close()

  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('heading', { name: 'Log in' })).toBeVisible()
  await page.goto('/alerts')
  await expect(page.getByRole('heading', { name: 'Log in' })).toBeVisible()
})

test('no page ran a script, loaded something from elsewhere or broke its policy', () => {
  expect(problems).toEqual([])
})
