import { defineConfig } from '@playwright/test'

// `make e2e` starts a server with data for these tests and then runs them.
const executablePath = process.env['CHROMIUM']

export default defineConfig({
  testDir: 'test',
  fullyParallel: true,
  forbidOnly: true,
  retries: 0,
  workers: 3,
  timeout: 30_000,
  reporter: 'list',
  use: {
    browserName: 'chromium',
    actionTimeout: 5_000,
    ignoreHTTPSErrors: true, // the certificate comes from a CA made for the test
    viewport: { width: 1440, height: 900 },
    launchOptions: executablePath ? { executablePath } : {},
  },
})
