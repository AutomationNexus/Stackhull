/* the stack plan banner is shown only while `show`, names the stack from the catalogue, and passes the
   plan progress the reload/end callbacks it was given. */
import { render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import type { Schemas } from '../api/client'
import { res, stubFetch } from '../test/helpers'
import type { useStackPlan } from './useStackPlan'
import { StackPlanBanner } from './StackPlanBanner'

const stack = (id: string, title: string, members: [string, string][]) =>
  ({ id, title, members: members.map(([mid, name]) => ({ id: mid, name })) } as unknown as Schemas['StackOut'])

const state = (over: Record<string, unknown> = {}) => ({
  show: true, plan: { rows: [], job_id: null }, reload: vi.fn(), dismiss: vi.fn(), follow: vi.fn(), live: false,
  ...over,
} as unknown as ReturnType<typeof useStackPlan>)

test('nothing renders while the hook says there is nothing to show', () => {
  const { container } = render(<StackPlanBanner state={state({ show: false })} onJobEnd={vi.fn()} />)
  expect(container).toBeEmptyDOMElement()
})

test('the banner names the stack, names the apps from the catalogue and shows the plan rows', async () => {
  stubFetch({ 'GET /api/stacks/plan': res({ rows: [{ app: 'radarr', status: 'pending' }], job_id: null }) })
  render(<StackPlanBanner state={state({ plan: { rows: [], job_id: null, stack: 'arr' } })}
    stacks={[stack('arr', 'Arr automation', [['radarr', 'Radarr']])]} onJobEnd={vi.fn()} />)
  expect(screen.getByRole('region', { name: 'Arr automation install' })).toBeInTheDocument()
  const plan = await screen.findByRole('list', { name: 'Install plan' })
  expect(plan).toHaveTextContent('Radarr')
  expect(plan).toHaveTextContent('pending')
})

test('a plan with no known catalogue name still says Stack', async () => {
  stubFetch({ 'GET /api/stacks/plan': res({ rows: [], job_id: null }) })
  render(<StackPlanBanner state={state()} onJobEnd={vi.fn()} />)
  expect(screen.getByRole('region', { name: 'Stack install' })).toBeInTheDocument()
  expect(await screen.findByText('Setup is complete.')).toBeInTheDocument()
})
