import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { expect, test, vi } from 'vitest'
import { ApiError } from '../../../api/client'
import { LoginField } from './LoginField'

const auth = { mode: 'sso+bypass', allowed: ['sso+bypass', 'app'], bypass_paths: ['/hook'] }
const show = (over: { exposure?: string; mode?: string; onSet?: () => Promise<void>; installing?: boolean } = {}) => {
  const onSet = vi.fn(over.onSet ?? (async () => {}))
  render(<LoginField name="Heimdall" auth={auth} exposure={over.exposure ?? 'lan'} mode={over.mode ?? 'sso+bypass'}
    installing={over.installing} onSet={onSet} />)
  return onSet
}

test('one switch and no mode select for an app with its own login', () => {
  show()
  expect(screen.getByRole('checkbox', { name: 'Require Stackhull login' })).toBeChecked()
  expect(screen.queryByRole('combobox')).toBeNull()
  expect(screen.queryByRole('radio')).toBeNull()
  expect(screen.getByText('Without Stackhull login: /hook')).toBeInTheDocument()
})

test('a strict sso mode does not claim a bypass', () => {
  render(<LoginField name="Heimdall" auth={{ mode: 'sso', allowed: ['sso', 'app'], bypass_paths: ['/hook'] }}
    exposure="domain" mode="sso" onSet={async () => {}} />)
  expect(screen.getByLabelText('Require Stackhull login')).toBeChecked()
  expect(screen.queryByText(/Without Stackhull login/)).toBeNull()
})

test('a sso+bypass mode names the bypass paths', () => {
  show({ mode: 'sso+bypass' })
  expect(screen.getByText('Without Stackhull login: /hook')).toBeInTheDocument()
})

test('switching off on a lan app sets app at once', async () => {
  const onSet = show()
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  expect(onSet).toHaveBeenCalledWith('app')
})

test('switching on sends the app\'s SSO mode', async () => {
  const onSet = show({ mode: 'app' })
  expect(screen.getByLabelText('Require Stackhull login')).not.toBeChecked()
  expect(screen.queryByText(/Without Stackhull login/)).toBeNull()
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  expect(onSet).toHaveBeenCalledWith('sso+bypass')
})

test('a domain app asks first and Keep leaves it alone', async () => {
  const onSet = show({ exposure: 'domain' })
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  expect(screen.getByRole('alert')).toHaveTextContent('behind its own login only. The Stackhull login is no longer required')
  expect(screen.getByLabelText('Require Stackhull login')).toBeChecked()
  await userEvent.click(screen.getByRole('button', { name: 'Keep Stackhull login' }))
  expect(onSet).not.toHaveBeenCalled()
})

test('a domain app switches off after the confirm', async () => {
  const onSet = show({ exposure: 'domain' })
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  await userEvent.click(screen.getByRole('button', { name: 'Turn off Stackhull login' }))
  expect(onSet).toHaveBeenCalledWith('app')
})

test('a refused switch shows the remedy and keeps the switch on', async () => {
  const err = new ApiError(409, 'app_login_off', 'Heimdall own login is off. Turn it on in the app, then try again.')
  show({ onSet: async () => { throw err } })
  await userEvent.click(screen.getByLabelText('Require Stackhull login'))
  expect(await screen.findByRole('alert')).toHaveTextContent('Turn it on in the app')
  expect(screen.getByLabelText('Require Stackhull login')).toBeChecked()
})

test('the install note says the login is checked after the install', () => {
  show({ installing: true })
  expect(screen.getByText(/not checked until it is running/)).toBeInTheDocument()
})

test('an app that only has its own login shows a note, no switch', () => {
  render(<LoginField name="X" auth={{ mode: 'app', allowed: ['app'], bypass_paths: [] }} exposure="lan" mode="app" onSet={async () => {}} />)
  expect(screen.getByText('Uses its own login only')).toBeInTheDocument()
  expect(screen.queryByRole('checkbox')).toBeNull()
})

test('an app without its own login shows a note, no switch', () => {
  render(<LoginField name="X" auth={{ mode: 'sso', allowed: ['sso'], bypass_paths: [] }} exposure="domain" mode="sso" onSet={async () => {}} />)
  expect(screen.getByText('Always behind the Stackhull login')).toBeInTheDocument()
  expect(screen.queryByRole('checkbox')).toBeNull()
  expect(screen.queryByRole('combobox')).toBeNull()
})
