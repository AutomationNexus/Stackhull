import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { ApiError } from '../../../api/client'
import type { Schemas } from '../../../api/client'
import { AddressField } from './AddressField'

type Option = Schemas['ExposureOptionOut']
type View = Schemas['ExposureOut']

const option = (over: Partial<Option> & { exposure: string }): Option => ({
  current: false, auth_mode: 'sso', signin: 'cs', risks: [], messages: {}, url: null, lan_port: null,
  refusal: null, refusal_code: null, ...over,
})
const view = (over: Partial<View> = {}): View => ({
  app: 'sonarr', exposure: 'domain', auth_mode: 'sso+bypass', domain: true,
  options: [
    option({ exposure: 'internal', signin: 'none' }),
    option({ exposure: 'lan', signin: 'own', auth_mode: 'app', lan_port: 8989 }),
    option({ exposure: 'domain', current: true, signin: 'cs', url: 'https://sonarr.example.com' }),
  ],
  ...over,
})

const port = (over: Partial<Schemas['PortOut']> & { container_port: number }): Schemas['PortOut'] => ({
  container: 'main', proto: 'tcp', host_port: null, forward: null, ...over,
})

const show = (v: View = view(), onMove = vi.fn(async () => {}), busy = false) => {
  render(<AddressField name="Sonarr" view={v} busy={busy} onMove={onMove} />)
  return onMove
}

test('a native radio group of the allowed exposures, each with its meaning and address, the current one chosen', () => {
  show()
  const radios = screen.getAllByRole('radio')
  expect(radios.map((r) => (r as HTMLInputElement).value)).toEqual(['internal', 'lan', 'domain'])
  expect(screen.getByLabelText('Domain (current)')).toBeChecked()
  expect(screen.getByText('Only other apps on the StackHull network can reach it.')).toBeInTheDocument()
  expect(screen.getByText(/plain http: anyone on your network can open it/)).toBeInTheDocument()
  expect(screen.getByText(/http:\/\/<this server>:8989/)).toBeInTheDocument()
  expect(screen.getByText(/https:\/\/sonarr\.example\.com/)).toBeInTheDocument()
  expect(screen.getByRole('status')).toHaveTextContent('On your domain behind StackHull sign-in.')
  expect(screen.getByRole('button', { name: 'Move' })).toBeDisabled() // no move chosen
})

test('the sign-in result follows the chosen exposure, as the server planned it', async () => {
  show()
  await userEvent.click(screen.getByLabelText('LAN port'))
  expect(screen.getByRole('status')).toHaveTextContent('On a LAN port with its own login: the StackHull sign-in is skipped there.')
  await userEvent.click(screen.getByLabelText('Internal'))
  expect(screen.getByRole('status')).toHaveTextContent('Internal only: nothing is published and no route is made.')
  await userEvent.click(screen.getByLabelText('Domain (current)'))
  expect(screen.getByRole('status')).toHaveTextContent('On your domain behind StackHull sign-in.')
})

test('a domain with its own login says so, and points at the Login switch', async () => {
  const v = view({
    exposure: 'internal', auth_mode: 'sso',
    options: [
      option({ exposure: 'internal', current: true, signin: 'none' }),
      option({ exposure: 'domain', signin: 'own', auth_mode: 'app' }),
    ],
  })
  show(v)
  await userEvent.click(screen.getByLabelText('Domain'))
  expect(screen.getByRole('status')).toHaveTextContent(
    'On your domain with its own login (StackHull sign-in can be turned on with the Login switch).')
})

test('a domain with no domain set is disabled with the server sentence', () => {
  const v = view({
    domain: false, exposure: 'internal',
    options: [
      option({ exposure: 'internal', current: true, signin: 'none' }),
      option({ exposure: 'domain', refusal: 'Sonarr needs a domain: set one in Settings → Domain, or choose an exposure',
        refusal_code: 'needs_domain' }),  // fmt: skip
    ],
  })
  show(v)
  expect(screen.getByLabelText('Domain')).toBeDisabled()
  expect(screen.getByText(/needs a domain: set one in Settings/)).toBeInTheDocument()
})

test('a LAN port for an app with no login of its own is disabled with the sentence', () => {
  const v = view({
    app: 'heimdall', exposure: 'domain', auth_mode: 'sso',
    options: [
      option({ exposure: 'internal', signin: 'none' }),
      option({ exposure: 'lan', refusal: 'Heimdall has no login of its own, and a LAN port skips the StackHull sign-in',
        refusal_code: 'lan_no_login' }),  // fmt: skip
      option({ exposure: 'domain', current: true, signin: 'cs', url: 'https://heimdall.example.com' }),
    ],
  })
  show(v)
  expect(screen.getByLabelText('LAN port')).toBeDisabled()
  expect(screen.getByText(/has no login of its own, and a LAN port skips/)).toBeInTheDocument()
})

test('a risky move shows its sentences, needs the checkbox, and sends the acknowledgement', async () => {
  const v = view({
    app: 'seerr', exposure: 'internal', auth_mode: 'app',
    options: [
      option({ exposure: 'internal', current: true, signin: 'none' }),
      option({ exposure: 'domain', signin: 'own', auth_mode: 'app', risks: ['first_visitor_admin'],
        messages: { first_visitor_admin: 'Anyone on the internet who opens Seerr before you finish its setup becomes its admin.' } }),  // fmt: skip
    ],
  })
  const onMove = show(v)
  await userEvent.click(screen.getByLabelText('Domain'))
  expect(screen.getByText(/Anyone on the internet who opens Seerr/)).toBeInTheDocument()
  const button = screen.getByRole('button', { name: 'Move anyway' })
  expect(button).toBeDisabled()
  await userEvent.click(screen.getByRole('checkbox', { name: 'I understand the risk of moving it here.' }))
  expect(button).toBeEnabled()
  await userEvent.click(button)
  expect(onMove).toHaveBeenCalledWith('domain', ['seerr'])
})

test('the restart cost is named, and a failed move shows the server message', async () => {
  const onMove = vi.fn(async () => { throw new ApiError(422, 'validation_error', 'Acknowledge the risk first.') })
  show(view(), onMove)
  await userEvent.click(screen.getByLabelText('LAN port'))
  expect(screen.getByText('Moving it restarts Sonarr once while its ports and route change.')).toBeInTheDocument()
  await userEvent.click(screen.getByRole('button', { name: 'Move' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('Acknowledge the risk first.')
  expect(onMove).toHaveBeenCalledWith('lan', [])
})

test('busy disables the radio group and the move', async () => {
  show(view(), vi.fn(), true)
  for (const r of screen.getAllByRole('radio')) expect(r).toBeDisabled()
})

// Each option says what it publishes now and what moving there stops publishing, one line per port;
// an empty list says nothing at all, not "0 ports".
test('each option lists what it publishes and what moving there stops publishing, one line per port', () => {
  const v = view({
    exposure: 'lan',
    options: [
      option({ exposure: 'internal', signin: 'none', would_close: [port({ container_port: 42069, proto: 'udp', host_port: 42069 })] }),
      option({ exposure: 'lan', current: true, signin: 'own', lan_port: 8989, published: [port({ container_port: 8989, host_port: 8989 })] }),
      option({ exposure: 'domain', signin: 'cs', url: 'https://sonarr.example.com' }),
    ],
  })
  show(v)
  expect(screen.getByText('Publishes:')).toBeInTheDocument()
  expect(screen.getByText('main 8989/tcp on host 8989')).toBeInTheDocument()
  expect(screen.getByText('Stops publishing:')).toBeInTheDocument()
  expect(screen.getByText('main 42069/udp on host 42069')).toBeInTheDocument()
  expect(screen.getAllByText('Publishes:')).toHaveLength(1) // the domain option has no list, so no empty label
  expect(screen.getAllByText('Stops publishing:')).toHaveLength(1)
  expect(screen.queryByText(/0 ports/)).toBeNull()
})

// A forward: required port cannot work at internal; the server sentence is used when sent, otherwise a
// plain one naming the port. It is said once, never twice in the risk box as well.
test('a would_close port that needs a router forward says it cannot work while internal', () => {
  const plain = view({
    exposure: 'lan',
    options: [
      option({ exposure: 'internal', signin: 'none', would_close: [port({ container_port: 42069, proto: 'udp', host_port: 42069, forward: 'required' })] }),
      option({ exposure: 'lan', current: true, signin: 'own', lan_port: 8989 }),
    ],
  })
  const first = render(<AddressField name="Sonarr" view={plain} busy={false} onMove={vi.fn(async () => {})} />)
  expect(screen.getByText(/needs a router forward, so it cannot work while internal: choose LAN or Domain instead/)).toBeInTheDocument()
  first.unmount()

  const said = 'Sonarr would stop publishing host ports 42069/udp on internal, where it is reachable only inside its stack. A router forward is needed for 42069/udp, so it cannot work while internal: choose lan or domain instead.'
  const server = view({
    exposure: 'lan',
    options: [
      option({ exposure: 'internal', signin: 'none', risks: ['internal_ports_closed'], messages: { internal_ports_closed: said },
        would_close: [port({ container_port: 42069, proto: 'udp', host_port: 42069, forward: 'required' })] }),
      option({ exposure: 'lan', current: true, signin: 'own', lan_port: 8989 }),
    ],
  })
  render(<AddressField name="Sonarr" view={server} busy={false} onMove={vi.fn(async () => {})} />)
  expect(screen.getByText(said)).toBeInTheDocument()
})

// The risk box never holds a bare checkbox: once internal is chosen the forward sentence lives in the box, beside the
// acknowledgement it gates, and is not repeated under the radio.
test('a chosen internal option with a forward-required port keeps its sentence in the confirm box, said once', async () => {
  const said = 'Sonarr would stop publishing host ports 42069/udp on internal, where it is reachable only inside its stack. A router forward is needed for 42069/udp, so it cannot work while internal: choose lan or domain instead.'
  const v = view({
    exposure: 'lan',
    options: [
      option({ exposure: 'internal', signin: 'none', risks: ['internal_ports_closed'], messages: { internal_ports_closed: said },
        would_close: [port({ container_port: 42069, proto: 'udp', host_port: 42069, forward: 'required' })] }),
      option({ exposure: 'lan', current: true, signin: 'own', lan_port: 8989 }),
    ],
  })
  const { container } = render(<AddressField name="Sonarr" view={v} busy={false} onMove={vi.fn(async () => {})} />)
  expect(screen.getAllByText(said)).toHaveLength(1) // before the choice: under the radio
  expect(container.querySelector('.confirm-box')).toBeNull()
  await userEvent.click(screen.getByLabelText('Internal'))
  const box = container.querySelector('.confirm-box') as HTMLElement
  expect(box).toHaveTextContent(said) // after: in the box, with the checkbox
  expect(screen.getAllByText(said)).toHaveLength(1)
  expect(screen.getByRole('button', { name: 'Move anyway' })).toBeDisabled()
  await userEvent.click(screen.getByRole('checkbox', { name: 'I understand the risk of moving it here.' }))
  expect(screen.getByRole('button', { name: 'Move anyway' })).toBeEnabled()
})

// Each radio is described by what it says and, when present, the port lists and the forward note under it.
test('a radio is described by its meaning, its port lists and its forward note', () => {
  const v = view({
    exposure: 'lan',
    options: [
      option({ exposure: 'internal', signin: 'none', would_close: [port({ container_port: 42069, proto: 'udp', host_port: 42069, forward: 'required' })] }),
      option({ exposure: 'lan', current: true, signin: 'own', lan_port: 8989, published: [port({ container_port: 8989, host_port: 8989 })] }),
      option({ exposure: 'domain', signin: 'cs', url: 'https://sonarr.example.com' }),
    ],
  })
  show(v)
  expect(screen.getByLabelText('Internal')).toHaveAccessibleDescription(/Only other apps.*Stops publishing: main 42069\/udp on host 42069.*needs a router forward/)
  expect(screen.getByLabelText('LAN port (current)')).toHaveAccessibleDescription(/Publishes: main 8989\/tcp on host 8989/)
  expect(screen.getByLabelText('Domain')).toHaveAccessibleDescription('Reachable from the internet through the StackHull edge. https://sonarr.example.com')
})

// The internal_ports_closed risk the server names on an internal landing is shown in the server's
// words and gates Move behind the same acknowledgement checkbox the other risks use.
test('an internal option that closes grandfathered ports shows the sentence and needs the acknowledgement', async () => {
  const said = 'Sonarr would stop publishing host ports 8989/tcp on internal, where it is reachable only inside its stack.'
  const v = view({
    exposure: 'lan',
    options: [
      option({ exposure: 'internal', signin: 'none', risks: ['internal_ports_closed'], messages: { internal_ports_closed: said },
        would_close: [port({ container_port: 8989, host_port: 8989 })] }),
      option({ exposure: 'lan', current: true, signin: 'own', lan_port: 8989, published: [port({ container_port: 8989, host_port: 8989 })] }),
    ],
  })
  show(v)
  await userEvent.click(screen.getByLabelText('Internal'))
  expect(screen.getByText(said)).toBeInTheDocument()
  const move = screen.getByRole('button', { name: 'Move anyway' })
  expect(move).toBeDisabled()
  await userEvent.click(screen.getByRole('checkbox', { name: 'I understand the risk of moving it here.' }))
  expect(move).toBeEnabled()
})
