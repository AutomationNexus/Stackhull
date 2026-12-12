import type { Schemas } from '../../api/client'

/** The data-loss text, also sent by the API as `rollback_note`; the dialogs never show a rollback without it. */
export const DATA_LOSS =
  'Rolling back restores the old app as it was; data created in the new app during the window is lost.'

/** The switch states a banner is shown for. */
export const PENDING = ['parked', 'interrupted', 'rolled_back']

/** The app a finalize deletes the data of: `from` while parked, `to` once rolled back (the API's rule). */
export const parkedSide = (s: Schemas['SwitchOut']) => (s.state === 'rolled_back' ? s.to_app : s.from_app)
