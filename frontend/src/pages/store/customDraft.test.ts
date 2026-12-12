/* the custom-app form's pure translation: text stays text until send, an untouched secret goes back
   as `{name, secret}` so the API keeps it, and a numeric-looking expect code is sent as a number. */
import { expect, test } from 'vitest'
import type { Schemas } from '../../api/client'
import { emptyDraft, fromOut, toBody, type Draft } from './customDraft'

test('the empty draft becomes the API\'s empty body, with nulls for the optional numbers', () => {
  expect(toBody(emptyDraft, [])).toEqual({
    slug: '', image: '', tag: 'latest', runs_as: 'image', web_port: null, health_path: null,
    privileged: false, network_mode: null, cap_add: [], env: [], mounts: [], ports: [],
    exposure: 'internal', auth: 'sso', own_login: false, login_check: null,
    auto_update: false, acknowledge: [],
  })
})

test('toBody trims, numbers ports, folds host networking and sends only what each mount kind has', () => {
  const d: Draft = {
    ...emptyDraft, slug: 'my-app', image: 'img', web_port: ' 8080 ', health_path: ' /health ', privileged: true,
    host_network: true, cap_add: 'NET_ADMIN, SYS_TIME',
    env: [
      { name: 'A', secret: true, value: '', set: true },
      { name: 'B', secret: true, value: 'new', set: true },
      { name: 'C', secret: false, value: 'v', set: false },
    ],
    mounts: [
      { kind: 'host', source: '/srv/x', target: '/data', subpath: '', read_only: true },
      { kind: 'data', source: '', target: '/d', subpath: '', read_only: false },
      { kind: 'config', source: '', target: '/cfg', subpath: '  ', read_only: false },
    ],
    ports: [{ container: '8080', host: ' 9090 ', proto: 'tcp' }, { container: '9000', host: '', proto: 'udp' }],
    exposure: 'domain', auth: 'app', own_login: true,
    lc_path: '/login', lc_expect: '200, title=Hi', lc_location: ' /in ',
    auto_update: true,
  }
  expect(toBody(d, ['lan'])).toEqual({
    slug: 'my-app', image: 'img', tag: 'latest', runs_as: 'image', web_port: 8080, health_path: '/health',
    privileged: true, network_mode: 'host', cap_add: ['NET_ADMIN', 'SYS_TIME'],
    env: [
      { name: 'A', secret: true },
      { name: 'B', secret: true, value: 'new' },
      { name: 'C', secret: false, value: 'v' },
    ],
    mounts: [
      { kind: 'host', source: '/srv/x', target: '/data', read_only: true },
      { kind: 'data', target: '/d', read_only: false },
      { kind: 'config', target: '/cfg', subpath: null, read_only: false },
    ],
    ports: [{ container: 8080, host: 9090, proto: 'tcp' }, { container: 9000, host: null, proto: 'udp' }],
    exposure: 'domain', auth: 'app', own_login: true,
    login_check: { path: '/login', expect: [200, 'title=Hi'], location: '/in' },
    auto_update: true, acknowledge: ['lan'],
  })
})

test('fromOut never returns a secret value and blanks the optional fields', () => {
  const o = {
    slug: 'my-app', image: 'img', tag: '1.0', runs_as: 'own', web_port: null, health_path: null,
    privileged: false, network_mode: null, cap_add: ['A'], env: [
      { name: 'S', secret: true, value: 'never shown', set: true },
      { name: 'P', secret: false, value: null, set: false },
    ],
    mounts: [
      { kind: 'host', source: '/srv', target: '/t', read_only: true },
      { kind: 'config', target: '/cfg', subpath: null, read_only: false },
      { kind: 'data', target: '/d', read_only: false },
    ],
    ports: [{ container: 80, host: 8080, proto: 'tcp' }, { container: 53, host: null, proto: 'udp' }],
    exposure: 'internal', auth: 'sso', own_login: false, login_check: null, auto_update: false,
  } as unknown as Schemas['CustomAppOut']
  expect(fromOut(o)).toEqual({
    slug: 'my-app', image: 'img', tag: '1.0', runs_as: 'own', web_port: '', health_path: '',
    privileged: false, host_network: false, cap_add: 'A',
    env: [{ name: 'S', secret: true, value: '', set: true }, { name: 'P', secret: false, value: '', set: false }],
    mounts: [
      { kind: 'host', target: '/t', read_only: true, source: '/srv', subpath: '' },
      { kind: 'config', target: '/cfg', read_only: false, source: '', subpath: '' },
      { kind: 'data', target: '/d', read_only: false, source: '', subpath: '' },
    ],
    ports: [{ container: '80', host: '8080', proto: 'tcp' }, { container: '53', host: '', proto: 'udp' }],
    exposure: 'internal', auth: 'sso', own_login: false, lc_path: '', lc_expect: '', lc_location: '',
    auto_update: false,
  })
})
