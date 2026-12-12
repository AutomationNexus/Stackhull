/* the stack checklist: plain members are checkboxes, a domain-blocked app is disabled with that reason
   and a link, an exclusive group is a radio set held by the installed rival, and every risk is described in the
   server's words. It holds no state: every click reports the new ticked ids. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import type { Schemas } from '../api/client'
import { StackChecklist } from './StackChecklist'

type Member = Schemas['StackOut']['members'][number]
const member = (over: Record<string, unknown>): Member => ({
  id: 'sonarr', name: 'Sonarr', core: false, installed: false, needs_domain: false, skip_without_domain: false,
  has_icon: false, own_login: false, ...over,
} as unknown as Member)
const stack = (members: Member[], over: Record<string, unknown> = {}) =>
  ({ id: 'arr', title: 'Arr automation', members, ...over } as unknown as Schemas['StackOut'])

test('plain members tick, and an installed one is listed and locked', () => {
  const onChange = vi.fn()
  render(<StackChecklist stack={stack([member({}), member({ id: 'radarr', name: 'Radarr', installed: true })])}
    value={[]} onChange={onChange} />)
  expect(screen.getByRole('group', { name: 'Apps' })).toBeInTheDocument()
  fireEvent.click(screen.getByRole('checkbox', { name: /^Sonarr/ }))
  expect(onChange).toHaveBeenCalledWith(['sonarr'])
  expect(screen.getByRole('checkbox', { name: /^Radarr/ })).toBeDisabled()
  expect(screen.getByText('already installed')).toBeInTheDocument()
})

test('a domain-blocked member is disabled, says why and links to setting a domain', () => {
  const onChange = vi.fn()
  render(<StackChecklist
    stack={stack([member({ needs_domain: true, install_exposure: 'domain' })])}
    value={[]} onChange={onChange}
    domainLink={() => <a href="/settings/domain">Set a domain</a>} />)
  const box = screen.getByRole('checkbox', { name: /^Sonarr/ })
  expect(box).toBeDisabled()
  expect(screen.getByText('Needs a domain')).toBeInTheDocument()
  expect(screen.getByRole('link', { name: 'Set a domain' })).toHaveAttribute('href', '/settings/domain')
  expect(box).toHaveAccessibleDescription(/Needs a domain/)
})

test('an exclusive group is a radio set: the installed holder blocks its rival and None is the default', () => {
  const onChange = vi.fn()
  const sw = { exclusive: true, group: 'arr', title: 'Arr automation', installed_member: 'sonarr' }
  render(<StackChecklist
    stack={stack([member({ installed: true, switch: sw }), member({ id: 'radarr', name: 'Radarr', switch: sw })], { id: 'arr', title: 'Arr automation' })}
    value={[]} onChange={onChange} prefix="Arr automation" />)
  expect(screen.getByRole('group', { name: 'Arr automation: Arr automation (pick one)' })).toBeInTheDocument()
  expect(screen.getByRole('radio', { name: 'None' })).toBeChecked()
  const rival = screen.getByRole('radio', { name: /^Radarr/ })
  expect(rival).toBeDisabled()
  expect(rival).toHaveAccessibleDescription(/Only one Arr automation at a time: sonarr is installed/)
  fireEvent.click(screen.getByRole('radio', { name: 'None' }))
  expect(onChange).not.toHaveBeenCalled() // already the choice
})

test('picking a member replaces the group choice, keeping other ticks', () => {
  const onChange = vi.fn()
  const sw = { exclusive: true, group: 'arr', title: 'Arr automation' }
  render(<StackChecklist
    stack={stack([member({ id: 'lidarr', name: 'Lidarr', switch: sw }), member({ id: 'radarr', name: 'Radarr', switch: sw })])}
    value={['sonarr', 'lidarr']} onChange={onChange} />)
  fireEvent.click(screen.getByRole('radio', { name: /^Radarr/ }))
  expect(onChange).toHaveBeenCalledWith(['sonarr', 'radarr'])
})

test('a LAN risk is said once per risk, in the server\'s words, and describes the control', () => {
  render(<StackChecklist
    stack={stack([member({ install_exposure: 'lan', lan_risks: ['no_login'], lan_risk_messages: { no_login: 'No login on this port.' } })])}
    value={[]} onChange={vi.fn()} />)
  expect(screen.getByRole('note')).toHaveTextContent('No login on this port.')
  expect(screen.getByRole('checkbox', { name: /^Sonarr/ })).toHaveAccessibleDescription(/No login on this port./)
  expect(screen.getByText('LAN')).toBeInTheDocument()
})
