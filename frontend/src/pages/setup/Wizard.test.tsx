import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { res, sentCount, stubFetch } from '../../test/helpers'
import { renderAt } from '../../test/render'
import { STEPS, type StepProps, type WizardStep } from './steps'
import { Wizard } from './Wizard'

beforeEach(() => {
  document.cookie = 'cs_csrf=tok'
})
afterEach(() => vi.unstubAllGlobals())

const fake = (id: string): WizardStep => ({
  id,
  title: `Title ${id}`,
  Component: ({ onDone, onBack }: StepProps) => (
    <>
      <button type="button" onClick={onBack}>{`Back ${id}`}</button>
      <button type="button" onClick={onDone}>{`Done ${id}`}</button>
    </>
  ),
  isComplete: (s) => s.admin && id === 'a',
})

const titles = () => within(screen.getByRole('list', { name: 'Setup steps' })).getAllByRole('listitem').map((li) => li.textContent)

test('the frame renders the registry in order, including a step inserted between network and apps', () => {
  const steps = [fake('network'), fake('domain-certs'), fake('apps')]
  renderAt(<Wizard steps={steps} />, '/setup', '/setup', { status: 'setup' })
  expect(titles()).toEqual(['Title network', 'Title domain-certs', 'Title apps'])
})

test('the shipped registry keeps the planned order', () => {
  expect(STEPS.map((s) => s.id)).toEqual(['token', 'admin', 'hardware', 'storage', 'network', 'domain-certs', 'updates', 'apps', 'review', 'install'])
})

test('a signed-out setup starts at the first step and each Done moves on', async () => {
  renderAt(<Wizard steps={[fake('a'), fake('b')]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done a' }))
  expect(screen.getByRole('button', { name: 'Done b' })).toBeInTheDocument()
})

test('after a reload it resumes at the first incomplete step', async () => {
  stubFetch({ 'GET /api/system/setup': res({ admin: true, storage: false, network: false }) })
  renderAt(<Wizard steps={[fake('a'), fake('b'), fake('c')]} />, '/setup', '/setup')
  expect(await screen.findByRole('button', { name: 'Done b' })).toBeInTheDocument()
})

test('a finished setup redirects to the dashboard', async () => {
  stubFetch({ 'GET /api/system/setup': res({ admin: true, storage: true, network: true }) })
  renderAt(<Wizard steps={[fake('a'), fake('apps')]} />, '/setup', '/setup')
  expect(await screen.findByTestId('where')).toHaveTextContent('/')
})

test('a failed session probe shows its problem page without asking for setup', () => {
  const f = stubFetch({})
  renderAt(<Wizard steps={[fake('a')]} />, '/setup', '/setup', { status: 'error', error: 'boom' })
  expect(screen.getByRole('alert')).toHaveTextContent('boom')
  expect(sentCount(f, 'GET /api/system/setup')).toBe(0)
})

test('an incomplete step inserted before apps resumes even when the network exists', async () => {
  stubFetch({ 'GET /api/system/setup': res({ admin: true, storage: true, network: true }) })
  renderAt(<Wizard steps={[fake('a'), fake('domain-certs'), fake('apps')]} />, '/setup', '/setup')
  expect(await screen.findByRole('button', { name: 'Done domain-certs' })).toBeInTheDocument()
})

test('a live install plan resumes at the install step instead of the dashboard', async () => {
  stubFetch({ 'GET /api/system/setup': res({ admin: true, storage: true, network: true, install_live: true }) })
  const install: WizardStep = { ...fake('install'), isComplete: () => false }
  renderAt(<Wizard steps={[fake('a'), fake('apps'), install]} />, '/setup', '/setup')
  expect(await screen.findByRole('button', { name: 'Done install' })).toBeInTheDocument()
  expect(screen.queryByTestId('where')).toBeNull()
})

test('a finished plan (install_live false) still redirects to the dashboard', async () => {
  stubFetch({ 'GET /api/system/setup': res({ admin: true, storage: true, network: true, install_live: false }) })
  const install: WizardStep = { ...fake('install'), isComplete: () => false }
  renderAt(<Wizard steps={[fake('a'), fake('apps'), install]} />, '/setup', '/setup')
  expect(await screen.findByTestId('where')).toHaveTextContent('/')
})

const adminV1 = (): WizardStep => ({ ...fake('admin'), isComplete: () => false })

test('the v1 branch: after the admin account a detected v1 install is announced and routes to System, v1 import', async () => {
  stubFetch({ 'GET /api/migrate/v1': res({ detected: true, version: '0.9.0', units: [], install_layout: {} }) })
  renderAt(<Wizard steps={[adminV1(), fake('storage'), fake('apps')]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done admin' }))
  expect(await screen.findByRole('heading', { name: 'A v1 install was found' })).toBeInTheDocument()
  expect(screen.getByText(/The predecessor \(cognitivesystems 0\.9\.0\) is installed on this host/)).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Done storage' })).toBeNull()
  expect(screen.getByRole('link', { name: /System, v1 import/ })).toHaveAttribute('href', '/system/v1-import')
})

test('the v1 branch without a detected version names the package line, not this product', async () => {
  stubFetch({ 'GET /api/migrate/v1': res({ detected: true, units: [], install_layout: {} }) })
  renderAt(<Wizard steps={[adminV1(), fake('storage'), fake('apps')]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done admin' }))
  expect(await screen.findByRole('heading', { name: 'A v1 install was found' })).toBeInTheDocument()
  expect(screen.getByText(/The predecessor \(cognitivesystems 0\.1\.x\) is installed on this host/)).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: 'Done storage' })).toBeNull()
})

test('without v1 (not detected, or the call fails) the wizard goes on to the next step unchanged', async () => {
  stubFetch({ 'GET /api/migrate/v1': res({ detected: false, units: [], install_layout: {} }) })
  const { unmount } = renderAt(<Wizard steps={[adminV1(), fake('storage')]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done admin' }))
  expect(await screen.findByRole('button', { name: 'Done storage' })).toBeInTheDocument()
  unmount()
  stubFetch({})
  renderAt(<Wizard steps={[adminV1(), fake('storage')]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done admin' }))
  expect(await screen.findByRole('button', { name: 'Done storage' })).toBeInTheDocument()
})

test('a retired v1 (only its leftover state dir) is not announced: the wizard goes on to the next step', async () => {
  stubFetch({ 'GET /api/migrate/v1': res({ detected: false, retired: true, units: [], install_layout: {} }) })
  renderAt(<Wizard steps={[adminV1(), fake('storage')]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done admin' }))
  expect(await screen.findByRole('button', { name: 'Done storage' })).toBeInTheDocument()
  expect(screen.queryByRole('heading', { name: 'A v1 install was found' })).toBeNull()
})

// WP-60: the progress rail
const rail = () => within(screen.getByRole('list', { name: 'Setup steps' })).getAllByRole('listitem')
const current = () => rail().filter((li) => li.getAttribute('aria-current') === 'step').map((li) => li.textContent)

test('the shipped rail items are exactly the step titles, and the step panel shows its title and description', () => {
  renderAt(<Wizard />, '/setup', '/setup', { status: 'setup' })
  expect(titles()).toEqual(STEPS.map((s) => s.title))
  expect(screen.getByRole('heading', { level: 2, name: 'Setup token' })).toBeInTheDocument()
  expect(screen.getByText('A one-time token from the host, so only its operator can finish the setup.')).toBeInTheDocument()
})

test('aria-current="step" moves with Continue and Back', async () => {
  renderAt(<Wizard steps={[fake('a'), fake('b'), fake('c')]} />, '/setup', '/setup', { status: 'setup' })
  expect(current()).toEqual(['Title a'])
  await userEvent.click(screen.getByRole('button', { name: 'Done a' }))
  expect(current()).toEqual(['Title b'])
  await userEvent.click(screen.getByRole('button', { name: 'Done b' }))
  expect(current()).toEqual(['Title c'])
  await userEvent.click(screen.getByRole('button', { name: 'Back c' }))
  expect(current()).toEqual(['Title b'])
})

test('a done step shows a labelled icon and keeps its item text', async () => {
  renderAt(<Wizard steps={[fake('a'), fake('b')]} />, '/setup', '/setup', { status: 'setup' })
  expect(within(rail()[0]).queryByRole('img', { name: 'Completed' })).toBeNull()
  await userEvent.click(screen.getByRole('button', { name: 'Done a' }))
  expect(within(rail()[0]).getByRole('img', { name: 'Completed' })).toBeInTheDocument()
  expect(rail()[0]).toHaveAttribute('data-state', 'done')
  expect(titles()).toEqual(['Title a', 'Title b'])
  expect(within(rail()[1]).queryByRole('img', { name: 'Completed' })).toBeNull()
})

// WP-262: a step can send the operator to another step by id (the Apps step links to the Domain step)
const jumper = (): WizardStep => ({
  id: 'apps',
  title: 'Title apps',
  Component: ({ goToStep }: StepProps) => (
    <>
      <button type="button" onClick={() => goToStep?.('domain-certs')}>Go to domain</button>
      <button type="button" onClick={() => goToStep?.('nowhere')}>Go nowhere</button>
    </>
  ),
  isComplete: () => false,
})

test('a step can jump to another step by id, and an unknown id stays put', async () => {
  renderAt(<Wizard steps={[fake('a'), fake('domain-certs'), jumper()]} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done a' }))
  await userEvent.click(screen.getByRole('button', { name: 'Done domain-certs' }))
  expect(current()).toEqual(['Title apps'])
  await userEvent.click(screen.getByRole('button', { name: 'Go nowhere' }))
  expect(current()).toEqual(['Title apps'])
  await userEvent.click(screen.getByRole('button', { name: 'Go to domain' }))
  expect(current()).toEqual(['Title domain-certs'])
  expect(screen.getByRole('button', { name: 'Done domain-certs' })).toBeInTheDocument()
})

test('the collapsed rail (390 px) reads "Step n of 10" and the title, and still holds all ten items', async () => {
  stubFetch({ 'GET /api/migrate/v1': res({ detected: false, units: [], install_layout: {} }) })
  renderAt(<Wizard steps={STEPS.map((s) => ({ ...fake(s.id), title: s.title }))} />, '/setup', '/setup', { status: 'setup' })
  await userEvent.click(screen.getByRole('button', { name: 'Done token' }))
  await userEvent.click(screen.getByRole('button', { name: 'Done admin' }))
  await userEvent.click(screen.getByRole('button', { name: 'Done hardware' }))
  await screen.findByRole('button', { name: 'Done storage' })
  expect(document.querySelector('.setup-now')).toHaveTextContent(/^Step 4 of 10\s*Storage$/)
  expect(rail()).toHaveLength(10)
  expect(titles()).toEqual(STEPS.map((s) => s.title))
})
