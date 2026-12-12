/* the media lists: add (button or Enter), remove, save the whole pair, and the answer that says what
   was created and what stays in place (nothing is deleted). */
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, test, vi } from 'vitest'
import { held, res, sent, sentCount, stubFetch } from '../../test/helpers'
import { MediaEditor } from './MediaEditor'

afterEach(() => vi.unstubAllGlobals())

test('a remove and an Enter-add change the pair, and Save sends both lists', async () => {
  const f = stubFetch({ 'PUT /api/settings/media': res({ created: ['movies'], left_in_place: ['tv'] }) })
  const onSaved = vi.fn()
  render(<MediaEditor initial={{ categories: ['tv'], libraries: [] }} onSaved={onSaved} />)
  expect(screen.getByRole('list', { name: 'Categories' })).toHaveTextContent('tv')
  expect(screen.getByText('None yet.')).toBeInTheDocument()

  fireEvent.click(screen.getByRole('button', { name: 'Remove tv' }))
  fireEvent.change(screen.getByLabelText('New category'), { target: { value: 'movies' } })
  fireEvent.keyDown(screen.getByLabelText('New category'), { key: 'Enter' })
  expect(screen.getByRole('list', { name: 'Categories' })).toHaveTextContent('movies')
  fireEvent.change(screen.getByLabelText('New library'), { target: { value: 'shows' } })
  fireEvent.click(screen.getByRole('button', { name: 'Add library' }))

  fireEvent.click(screen.getByRole('button', { name: 'Save categories and libraries' }))
  await vi.waitFor(() => expect(onSaved).toHaveBeenCalledTimes(1))
  expect(JSON.parse(String(sent(f, 'PUT /api/settings/media')?.body))).toEqual({ categories: ['movies'], libraries: ['shows'] })
  expect(await screen.findByRole('status')).toHaveTextContent('Created: movies.')
  expect(screen.getByText('Left in place (nothing is deleted): tv.')).toBeInTheDocument()
})

test('a duplicate add is ignored, and a blank add does nothing', () => {
  render(<MediaEditor initial={{ categories: ['tv'], libraries: [] }} onSaved={vi.fn()} />)
  fireEvent.change(screen.getByLabelText('New category'), { target: { value: ' tv ' } })
  fireEvent.click(screen.getByRole('button', { name: 'Add category' }))
  expect(screen.getAllByText('tv')).toHaveLength(1)
  fireEvent.click(screen.getByRole('button', { name: 'Add category' }))
  expect(screen.getAllByText('tv')).toHaveLength(1)
})

test('field errors are shown per message, and no status claims success', async () => {
  stubFetch({
    'PUT /api/settings/media': res({
      code: 'validation', message: 'bad', detail: { errors: [{ loc: ['body', 'categories'], msg: 'tv is reserved' }] },
    }, 422),
  })
  render(<MediaEditor initial={{ categories: ['tv'], libraries: [] }} onSaved={vi.fn()} />)
  fireEvent.click(screen.getByRole('button', { name: 'Save categories and libraries' }))
  expect(await screen.findByRole('alert')).toHaveTextContent('tv is reserved')
  expect(screen.queryByRole('status')).toBeNull()
})

test('Save is busy while the request is out, so a double click saves once', async () => {
  const put = held(res({ created: [], left_in_place: [] }))
  const f = stubFetch({ 'PUT /api/settings/media': put.route })
  render(<MediaEditor initial={{ categories: ['tv'], libraries: [] }} onSaved={vi.fn()} />)
  await userEvent.dblClick(screen.getByRole('button', { name: 'Save categories and libraries' }))
  expect(sentCount(f, 'PUT /api/settings/media')).toBe(1)
  expect(screen.getByRole('button', { name: 'Save categories and libraries' })).toHaveAttribute('aria-busy', 'true')
  expect(screen.getByRole('button', { name: 'Save categories and libraries' })).toBeDisabled()
  await put.answer()
  expect(await screen.findByRole('status')).toHaveTextContent('Nothing to create.')
  expect(screen.getByRole('button', { name: 'Save categories and libraries' })).not.toHaveAttribute('aria-busy')
})
