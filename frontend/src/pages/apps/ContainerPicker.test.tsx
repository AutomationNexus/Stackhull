/* the shared container choice: nothing to pick with one container, a labelled select with more. */
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, test, vi } from 'vitest'
import { ContainerPicker } from './ContainerPicker'

test('one container means no picker at all', () => {
  const { container } = render(<ContainerPicker keys={['main']} value="main" onChange={vi.fn()} />)
  expect(container).toBeEmptyDOMElement()
})

test('several containers give a labelled select that reports the choice', () => {
  const onChange = vi.fn()
  render(<ContainerPicker keys={['main', 'sidecar']} value="main" onChange={onChange} />)
  const select = screen.getByLabelText('Container')
  expect(select).toHaveValue('main')
  expect(screen.getByRole('option', { name: 'sidecar' })).toBeInTheDocument()
  fireEvent.change(select, { target: { value: 'sidecar' } })
  expect(onChange).toHaveBeenCalledWith('sidecar')
})
