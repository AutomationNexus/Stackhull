import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { AppPacks } from './AppPacks'

beforeEach(() => { document.cookie = 'cs_csrf=tok' })
afterEach(() => vi.unstubAllGlobals())

const open = () => renderAt(<AppPacks />, '/settings/app-packs')
const quiet = { packs: [], problems: [] }
const pack = {
  id: 'web-tools-pack',
  name: 'Web tools pack',
  version: '0.2.2',
  description: 'Web tools and its companion app definitions.',
  apps: ['web-tools', 'web-tools-proxy'],
  sha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  path: '/var/lib/stackhull/packs/web-tools-pack',
  min_manager: '1.0.0',
  trusted: true,
}
const sha = `sha256 ${pack.sha256.slice(0, 16)}…`

test('a loaded pack shows its version, hash, apps and trust badge', async () => {
  stubFetch({ 'GET /api/packs': res({ packs: [pack], problems: [] }) })
  open()
  expect(await screen.findByText('Web tools pack')).toBeInTheDocument()
  expect(document.body).toHaveTextContent('0.2.2')
  expect(document.body).toHaveTextContent('trusted')
  expect(document.body).toHaveTextContent('Apps: web-tools, web-tools-proxy')
  expect(document.body).toHaveTextContent(sha)
  expect(document.body).toHaveTextContent('needs StackHull 1.0.0+')
})

test('packs the service refused to load are listed as problems', async () => {
  stubFetch({ 'GET /api/packs': res({ packs: [], problems: ['web-tools-pack: sha256 changed since it was trusted'] }) })
  open()
  expect(await screen.findByText('web-tools-pack: sha256 changed since it was trusted')).toBeInTheDocument()
  expect(screen.getByText('No app packs loaded.')).toBeInTheDocument()
})

test('the shell commands for adding a pack are always shown', async () => {
  stubFetch({ 'GET /api/packs': res(quiet) })
  open()
  expect(await screen.findByText('No app packs loaded.')).toBeInTheDocument()
  expect(screen.getByLabelText('Pack commands')).toHaveTextContent('cs pack add ./mypack')
  expect(document.body).toHaveTextContent('systemctl restart stackhull')
})

test('removing asks first, then calls DELETE and reloads the list', async () => {
  let packs = [pack]
  stubFetch({
    'GET /api/packs': () => res({ packs, problems: [] }),
    'DELETE /api/packs/web-tools-pack': () => { packs = []; return res(null, 204) },
  })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Remove Web tools pack' }))
  expect(screen.getByRole('alertdialog', { name: 'Remove Web tools pack?' })).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Confirm remove' }))
  expect(await screen.findByText('No app packs loaded.')).toBeInTheDocument()
})

test('a refused removal keeps the pack and shows the API reason', async () => {
  stubFetch({
    'GET /api/packs': res({ packs: [pack], problems: [] }),
    'DELETE /api/packs/web-tools-pack': res({ code: 'conflict', message: 'apps still installed: web-tools' }, 409),
  })
  open()
  await userEvent.click(await screen.findByRole('button', { name: 'Remove Web tools pack' }))
  await userEvent.click(screen.getByRole('button', { name: 'Confirm remove' }))
  expect(await screen.findByText(/apps still installed: web-tools/)).toBeInTheDocument()
  expect(screen.getByText('Web tools pack')).toBeInTheDocument()
})
