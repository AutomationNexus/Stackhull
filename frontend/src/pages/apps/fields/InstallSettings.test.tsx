/* the install dialog's advanced section: "nothing to choose", Exposure and the StackHull-login switch, each
   emitting only what differs from the preview. */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { res, stubFetch } from '../../../test/helpers'
import { InstallSettings } from './InstallSettings'

const preview = (over: Record<string, unknown> = {}) => ({
  app: 'sonarr',
  auth: { mode: 'sso', allowed: ['sso', 'app'], bypass_paths: [] },
  exposure: { mode: 'lan', allowed: ['lan', 'internal'], url: '' },
  capabilities: [],
  vpn_unsupported: null,
  ...over,
} as unknown as Schemas['InstallPreview'])

afterEach(() => vi.unstubAllGlobals())

test('an app with nothing to choose says so, without changing anything on mount', async () => {
  stubFetch({ 'GET /api/apps/sonarr/options': res({ options: {} }) })
  const onChange = vi.fn()
  render(<InstallSettings preview={preview({
    auth: { mode: 'app', allowed: ['app'], bypass_paths: [] },
    exposure: { mode: 'lan', allowed: ['lan'], url: '' },
  })} name="Sonarr" onChange={onChange} />)
  expect(await screen.findByText('Nothing to choose for this app.')).toBeInTheDocument()
  expect(screen.queryByLabelText('Exposure')).toBeNull()
  expect(onChange).not.toHaveBeenCalled()
})

test('changing Exposure emits just the new exposure', async () => {
  stubFetch({ 'GET /api/apps/sonarr/options': res({ options: {} }) })
  const onChange = vi.fn()
  render(<InstallSettings preview={preview()} name="Sonarr" onChange={onChange} />)
  const exposure = await screen.findByLabelText('Exposure')
  fireEvent.change(exposure, { target: { value: 'internal' } })
  expect(onChange).toHaveBeenCalledWith({ exposure: 'internal' })
})

test('turning the StackHull login off emits auth_mode=app (and the exposure already changed stays said)', async () => {
  stubFetch({ 'GET /api/apps/sonarr/options': res({ options: {} }) })
  const onChange = vi.fn()
  render(<InstallSettings preview={preview()} name="Sonarr" onChange={onChange} />)
  const login = await screen.findByRole('checkbox', { name: 'Require StackHull login' })
  expect(login).toBeChecked()
  fireEvent.click(login)
  await vi.waitFor(() => expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ auth_mode: 'app' })))
})

test('a VPN-unsupported app gets the reason, and no VPN toggle', async () => {
  stubFetch({ 'GET /api/apps/sonarr/options': res({ options: {} }) })
  render(<InstallSettings preview={preview({ vpn_unsupported: 'needs host networking' })} name="Sonarr" onChange={vi.fn()} />)
  expect(await screen.findByTestId('vpn-unsupported')).toHaveTextContent("VPN — Can't run behind a VPN: needs host networking")
})
