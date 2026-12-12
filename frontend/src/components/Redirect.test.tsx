/* a renamed route keeps its query string and hash, so a bookmarked filter still lands on the view. */
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { expect, test } from 'vitest'
import { Redirect } from './Redirect'

function Here() {
  const l = useLocation()
  return <p data-testid="where">{l.pathname + l.search + l.hash}</p>
}

function mountAt(route: string, to: string) {
  render(
    <MemoryRouter initialEntries={[route]}>
      <Routes>
        <Route path={new URL(route, 'http://x').pathname} element={<Redirect to={to} />} />
        <Route path="*" element={<Here />} />
      </Routes>
    </MemoryRouter>,
  )
}

test('the old address lands on the new one with search and hash intact', async () => {
  mountAt('/activity?action=app.stop#today', '/audit')
  expect(await screen.findByTestId('where')).toHaveTextContent('/audit?action=app.stop#today')
})

test('a bare old address lands on the bare new one', async () => {
  mountAt('/system/connections', '/links')
  expect(await screen.findByTestId('where')).toHaveTextContent('/links')
})
