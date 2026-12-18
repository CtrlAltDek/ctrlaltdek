import { defineConfig, devices } from "@playwright/test";

const out = process.env.CAD_E2E_OUT || "./out";

export default defineConfig({
  testDir: "./tests",
  globalSetup: "./global-setup.mjs",
  timeout: 45_000,
  expect: { timeout: 8_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: true,
  reporter: [["list"], ["html", { open: "never", outputFolder: `${out}/report` }], ["json", { outputFile: `${out}/results.json` }]],
  outputDir: `${out}/artifacts`,
  use: {
    baseURL: process.env.CAD_BASE_URL || "http://cad-e2e:7317",
    storageState: `${out}/state.json`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    serviceWorkers: "block",
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } }, grepInvert: /@mobile/ },
    { name: "mobile", use: { ...devices["Pixel 7"] }, grep: /@mobile/ },
  ],
});
