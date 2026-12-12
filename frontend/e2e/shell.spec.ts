import { confirmReauth, expect, freshSession, openApp, test } from './fixtures'

// the seeded server enables the shell and its 3 s re-auth window has lapsed in a fresh session, so
// Connect asks for the password. The fake tty answers `echo` and ends on `exit` (tests/e2e/server.py).
// @fake-only: the exec TTY, the ticket and the WebSocket session are the fake backend's, not a real container's.
test('@fake-only shell re-authenticates, echoes a command, and ends disconnected', async ({ browser, baseURL }) => {
  const page = await freshSession(browser, baseURL)
  await openApp(page, 'sonarr', 'Shell')
  const tab = page.getByRole('region', { name: 'Shell' })
  await expect(tab).toBeVisible()

  await tab.getByRole('button', { name: 'Connect' }).click()
  await confirmReauth(page)

  const term = page.locator('.term-frame')
  await expect(term).toBeVisible()
  await expect(page.getByRole('timer')).toContainText('Idle timeout in 15:00')

  const rows = page.locator('.term-frame .xterm-rows')
  await expect(rows).toContainText('$', { timeout: 15_000 })
  await page.locator('.term-frame .xterm-helper-textarea').focus()
  await page.keyboard.type('echo probe-note')
  await page.keyboard.press('Enter')
  await expect(rows).toContainText('probe-note')

  // The tab has no Close control (only Connect/Reconnect); `exit` is how the operator ends this session.
  // A server-side end must reach the page as its disconnected state, not as an orphaned socket.
  await page.keyboard.type('exit')
  await page.keyboard.press('Enter')
  await expect(page.getByRole('button', { name: 'Reconnect' })).toBeVisible()
  await expect(tab.getByRole('status')).toHaveText('The shell ended.')
  await expect(tab.getByRole('button', { name: 'Connect', exact: true })).toHaveCount(0)
})
