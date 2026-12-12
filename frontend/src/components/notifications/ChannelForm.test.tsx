/* the notification channel form: per-kind config and write-only secrets, default events, and a save
   that sends only typed secrets (a stored one stays unless replaced). */
import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, test, vi } from 'vitest'
import type { Schemas } from '../../api/client'
import { res, sent, stubFetch } from '../../test/helpers'
import { ChannelForm } from './ChannelForm'

const events = [
  { name: 'app.install', default_on: true },
  { name: 'job.failed', default_on: false },
] as unknown as Schemas['EventOut'][]
const channel = (over: Record<string, unknown> = {}) => ({
  id: 'alerts', kind: 'ntfy', enabled: true, events: ['job.failed'], config: { server: 'https://old.example.com' },
  secrets: { topic: { set: true }, token: { set: false } }, ...over,
} as unknown as Schemas['ChannelOut'])

afterEach(() => vi.unstubAllGlobals())

test('a new ntfy channel defaults to the default-on events and sends only what was typed', async () => {
  const f = stubFetch({ 'POST /api/notifications/channels': res({}) })
  const onSaved = vi.fn()
  render(<ChannelForm channel={null} events={events} onSaved={onSaved} onCancel={vi.fn()} />)
  fireEvent.change(screen.getByLabelText('Channel ID'), { target: { value: ' alerts ' } })
  fireEvent.change(screen.getByLabelText('Server URL'), { target: { value: ' https://ntfy.example.com ' } })
  fireEvent.change(screen.getByLabelText('Topic'), { target: { value: 'cs' } })
  expect(screen.getByRole('checkbox', { name: 'app.install' })).toBeChecked()
  expect(screen.getByRole('checkbox', { name: 'job.failed' })).not.toBeChecked()
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1))
  expect(JSON.parse(String(sent(f, 'POST /api/notifications/channels')?.body))).toEqual({
    id: 'alerts', kind: 'ntfy', config: { server: 'https://ntfy.example.com' }, events: ['app.install'],
    enabled: true, secrets: { topic: 'cs' },
  })
})

test('editing keeps the id fixed and a stored secret is only a note, not a value', async () => {
  const f = stubFetch({ 'PUT /api/notifications/channels/alerts': res({}) })
  const onSaved = vi.fn()
  render(<ChannelForm channel={channel()} events={events} onSaved={onSaved} onCancel={vi.fn()} />)
  expect(screen.getByLabelText('Channel ID')).toBeDisabled()
  expect(screen.getByLabelText('Topic')).toHaveAccessibleDescription('Set. Leave empty to keep it.')
  expect(screen.getByLabelText('Access token')).toHaveAccessibleDescription('Not set.')
  expect(screen.getByLabelText('Topic')).toHaveValue('')
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1))
  expect(JSON.parse(String(sent(f, 'PUT /api/notifications/channels/alerts')?.body))).toMatchObject({ secrets: {} })
})

test('smtp shows its own fields and sends the port as a number', async () => {
  const f = stubFetch({ 'POST /api/notifications/channels': res({}) })
  render(<ChannelForm channel={null} events={events} onSaved={vi.fn()} onCancel={vi.fn()} />)
  fireEvent.change(screen.getByLabelText('Channel ID'), { target: { value: 'mail' } })
  fireEvent.change(screen.getByLabelText('Kind'), { target: { value: 'smtp' } })
  fireEvent.change(screen.getByLabelText('Host'), { target: { value: 'mail.example.com' } })
  fireEvent.change(screen.getByLabelText('Port'), { target: { value: '587' } })
  fireEvent.change(screen.getByLabelText('Security'), { target: { value: 'starttls' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  await vi.waitFor(() => expect(sent(f, 'POST /api/notifications/channels')).toBeDefined())
  expect(JSON.parse(String(sent(f, 'POST /api/notifications/channels')?.body)).config)
    .toEqual({ host: 'mail.example.com', port: 587, security: 'starttls' })
})

test('a refused save shows the message and stays open', async () => {
  stubFetch({ 'POST /api/notifications/channels': res({ code: 'validation', message: 'topic is required' }, 422) })
  const onSaved = vi.fn()
  render(<ChannelForm channel={null} events={events} onSaved={onSaved} onCancel={vi.fn()} />)
  fireEvent.change(screen.getByLabelText('Channel ID'), { target: { value: 'alerts' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('topic is required')
  expect(onSaved).not.toHaveBeenCalled()
})

test('Cancel is the page\'s', () => {
  const onCancel = vi.fn()
  render(<ChannelForm channel={null} events={events} onSaved={vi.fn()} onCancel={onCancel} />)
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(onCancel).toHaveBeenCalledTimes(1)
})
