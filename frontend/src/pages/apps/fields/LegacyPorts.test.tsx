/* The grandfathered-ports notice is a pure component: it renders exactly the props it is given and
   asks its callbacks to act, so the Needs-attention panel can mount the same one without a second data fetch. */
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import type { Schemas } from '../../../api/client'
import { LegacyPorts } from './LegacyPorts'

const ports: Schemas['LegacyPortOut'][] = [
  { container: 'main', container_port: 42069, proto: 'udp', host_port: 42069, families: ['v4', 'v6'], forward: 'required' },
  { container: 'main', container_port: 6881, proto: 'tcp', host_port: 6881, families: ['v4'] },
]
const lan = (over: Partial<Schemas['ExposureOptionOut']> = {}): Schemas['ExposureOptionOut'] => ({
  exposure: 'lan', current: false, auth_mode: 'app', signin: 'own', risks: [], messages: {},
  url: null, lan_port: 8989, refusal: null, refusal_code: null, ...over,
})
const show = (over: Partial<Parameters<typeof LegacyPorts>[0]> = {}) => {
  const onClose = vi.fn(async () => {})
  const onMove = vi.fn(async () => {})
  render(<LegacyPorts app="sonarr" name="Sonarr" ports={ports} lan={lan()} busy={false}
    onClose={onClose} onMove={onMove} {...over} />)
  return { onClose, onMove }
}

test('renders exactly the legacy ports it is given, every field named', () => {
  show()
  const region = screen.getByRole('region', { name: 'Legacy host ports' })
  expect(region).toHaveTextContent('main 42069/udp on host 42069 (IPv4/IPv6)')
  expect(region).toHaveTextContent('forward required')
  expect(region).toHaveTextContent('main 6881/tcp on host 6881 (IPv4)')
  expect(region).toHaveTextContent('open from before the upgrade')
})

test('Close ports calls the close callback once', async () => {
  const { onClose, onMove } = show()
  await userEvent.click(screen.getByRole('button', { name: 'Close ports' }))
  expect(onClose).toHaveBeenCalledTimes(1)
  expect(onMove).not.toHaveBeenCalled()
})

test('Move to LAN shows the LAN risks and sends the acknowledgement only after they are ticked', async () => {
  const said = 'On a LAN port, Sonarr\'s own login is not set up yet, so whoever opens it first takes control.'
  const { onMove } = show({ lan: lan({ risks: ['first_visitor_admin'], messages: { first_visitor_admin: said } }) })
  const move = screen.getByRole('button', { name: 'Move to LAN' })
  expect(move).toBeDisabled()
  expect(screen.getByText(said)).toBeInTheDocument()
  await userEvent.click(screen.getByRole('checkbox', { name: /I understand the risk/ }))
  expect(move).toBeEnabled()
  await userEvent.click(move)
  expect(onMove).toHaveBeenCalledWith('lan', ['sonarr'])
})

// An acknowledgement is for the risks that were on screen: a reload that changes the list unticks the box.
test('a changed LAN risk list clears the acknowledgement', async () => {
  const props = { app: 'sonarr', name: 'Sonarr', ports, busy: false, onClose: vi.fn(async () => {}), onMove: vi.fn(async () => {}) }
  const said = { first_visitor_admin: 'Whoever opens it first takes control.', needs_https: 'It is plain http.' }
  const { rerender } = render(<LegacyPorts {...props} lan={lan({ risks: ['first_visitor_admin'], messages: said })} />)
  await userEvent.click(screen.getByRole('checkbox', { name: /I understand the risk/ }))
  expect(screen.getByRole('button', { name: 'Move to LAN' })).toBeEnabled()
  rerender(<LegacyPorts {...props} lan={lan({ risks: ['first_visitor_admin', 'needs_https'], messages: said })} />)
  expect(screen.getByRole('checkbox', { name: /I understand the risk/ })).not.toBeChecked()
  expect(screen.getByText('It is plain http.')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Move to LAN' })).toBeDisabled()
  await userEvent.click(screen.getByRole('checkbox', { name: /I understand the risk/ }))
  rerender(<LegacyPorts {...props} lan={lan({ risks: ['first_visitor_admin', 'needs_https'], messages: said })} busy />)
  rerender(<LegacyPorts {...props} lan={lan({ risks: ['first_visitor_admin', 'needs_https'], messages: said })} />)
  expect(screen.getByRole('checkbox', { name: /I understand the risk/ })).toBeChecked() // the same list keeps its tick
})

test('a LAN option the server refuses disables the move with its sentence and offers Domain', () => {
  show({ lan: lan({ refusal: 'Sonarr has no login of its own, and a LAN port skips the StackHull sign-in', refusal_code: 'lan_no_login' }) })
  const region = screen.getByRole('region', { name: 'Legacy host ports' })
  expect(within(region).getByRole('button', { name: 'Move to LAN' })).toBeDisabled()
  expect(region).toHaveTextContent('Sonarr has no login of its own, and a LAN port skips the StackHull sign-in')
  expect(region).toHaveTextContent(/Domain/)
})

test('no legacy ports renders nothing at all', () => {
  const { container } = render(<LegacyPorts app="sonarr" name="Sonarr" ports={[]} lan={lan()} busy={false}
    onClose={vi.fn(async () => {})} onMove={vi.fn(async () => {})} />)
  expect(container).toBeEmptyDOMElement()
})
