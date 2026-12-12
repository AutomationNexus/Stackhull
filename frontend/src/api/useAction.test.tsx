/* `useAction` reports `pending` while a request runs, keeps the API's error text
   (with its id) and clears it at the start of the next run. Local deferred promises; no network. */
import { act, renderHook, waitFor } from '@testing-library/react'
import { expect, test } from 'vitest'
import { ApiError } from './client'
import { useAction } from './useAction'

function deferred<T>() {
  let resolve!: (v: T) => void
  let reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

test('pending is true during the run and false after success and after failure', async () => {
  const { result } = renderHook(() => useAction())
  expect(result.current.pending).toBe(false)

  const ok = deferred<void>()
  act(() => {
    void result.current.run(() => ok.promise)
  })
  expect(result.current.pending).toBe(true)
  await act(async () => ok.resolve())
  expect(result.current.pending).toBe(false)
  expect(result.current.error).toBeNull()

  const bad = deferred<void>()
  act(() => {
    void result.current.run(() => bad.promise)
  })
  expect(result.current.pending).toBe(true)
  await act(async () => bad.reject(new ApiError(500, 'internal', 'boom')))
  expect(result.current.pending).toBe(false)
  await waitFor(() => expect(result.current.error).toBe('boom'))
})

test('an error clears at the start of the next run, and its id comes along', async () => {
  const { result } = renderHook(() => useAction())
  await act(async () => {
    await result.current.run(() => Promise.reject(new ApiError(500, 'internal', 'boom', { error_id: 'abcdef123456' })))
  })
  expect(result.current.error).toBe('boom (Error id: abcdef123456)')
  expect(result.current.errorId).toBe('abcdef123456')

  await act(async () => {
    await result.current.run(() => Promise.resolve())
  })
  expect(result.current.error).toBeNull()
  expect(result.current.errorId).toBeNull()
})

test('failure keeps the thrown error for field messages, and the next run clears it', async () => {
  const { result } = renderHook(() => useAction())
  const boom = new ApiError(422, 'validation_error', 'invalid')
  await act(async () => {
    await result.current.run(() => Promise.reject(boom))
  })
  expect(result.current.failure).toBe(boom)

  await act(async () => {
    await result.current.run(() => Promise.resolve())
  })
  expect(result.current.failure).toBeNull()
})

test('a failure that is not an ApiError reads as the generic message', async () => {
  const { result } = renderHook(() => useAction())
  await act(async () => {
    await result.current.run(() => Promise.reject(new Error('socket closed')))
  })
  expect(result.current.error).toBe('Request failed')
  expect(result.current.errorId).toBeNull()
})
