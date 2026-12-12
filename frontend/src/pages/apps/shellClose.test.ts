/* the message a closed shell shows, from the server's reason or the close code. */
import { expect, test } from 'vitest'
import { closedMessage } from './shellClose'

test('a known reason wins, and every server reason has words', () => {
  expect(closedMessage(1000, 'idle')).toBe('Closed after 15 minutes without input.')
  expect(closedMessage(1000, 'client')).toBe('The shell ended.')
  expect(closedMessage(1000, 'disabled')).toBe('Closed because shell access was turned off in Settings > Auth.')
})

test('without a reason the code decides; 1000 is the client closing', () => {
  expect(closedMessage(1000, '')).toBe('The shell ended.')
  expect(closedMessage(4001, '')).toBe('Closed after 15 minutes without input.')
  expect(closedMessage(4003, '')).toBe('Closed because shell access was turned off in Settings > Auth.')
  expect(closedMessage(1008, '')).toBe('The ticket was refused or had expired. Reconnect to get a new one.')
  expect(closedMessage(1013, '')).toBe('Too many shells are open (limit 4). Close one and reconnect.')
})

test('an unknown code or reason reads as a lost connection, never a silent close', () => {
  expect(closedMessage(4000, 'something new')).toMatch(/refused the connection or it was lost/)
  expect(closedMessage(1006, '')).toMatch(/refused the connection or it was lost/)
})
