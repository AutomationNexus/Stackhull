import type { Schemas } from '../../api/client'
import { safeHref } from '../../lib/safeHref'
import { Alert } from '../ui/Alert'
import { Badge } from '../ui/Badge'
import { AppNotes } from './AppNotes'
import { shortDigest } from './digest'
import { bumpLabel, bumpTone, BLOCKED_HINT, MAJOR_NOTE, noticeText, RISK_LABEL, UNTESTED_BADGE } from './versions'

type Row = Schemas['UpdateOut']

/**
 * What one container's update offer means, shared by the Updates page and an app's Actions tab: the version move
 * and its bump, why it is blocked, a skip or hold, a notice, the app's own release notes read on request,,
 * and the upstream's own notes page as a link.
 */
export function OfferSummary({ r, label }: { r: Row; label?: string }) {
  const offer = r.available_tag
  const bump = bumpLabel(r.bump ?? null)
  const notes = safeHref(r.release_notes_url)
  return (
    <div className="nu-offer" aria-label={label ? `Update offer for ${label}` : undefined}>
      {offer && (
        <p className="nu-version">
          {label && <strong>{`${label}: `}</strong>}
          {`${r.current_tag} → ${offer} `}
          {bump && <Badge tone={bumpTone(r.bump ?? null)}>{bump}</Badge>}
          {r.bump === 'track_manual' && <Badge>manual only</Badge>}
        </p>
      )}
      {/* a digest-only move keeps the tag, so the move is the digest — the same diff, one line down. */}
      {!offer && r.available_digest && (
        <p className="nu-version">
          {label && <strong>{`${label}: `}</strong>}
          {`${r.current_tag} digest ${shortDigest(r.current_digest)} → ${shortDigest(r.available_digest)} `}
          <Badge>same tag</Badge>
        </p>
      )}
      {!offer && r.available_digest && !notes && (
        <p className="nu-meta muted">Upstream rebuilt this tag; no release notes exist for it.</p>
      )}
      {offer && r.risk && (
        <Alert tone="fail" label={RISK_LABEL[r.risk.kind]}>{r.risk.note}</Alert>
      )}
      {offer && r.bump === 'major' && <p className="nu-meta" role="note">{MAJOR_NOTE}</p>}
      {r.above_ceiling && r.ceiling && (
        <p className="nu-meta muted">{`Running ${r.current_tag}; StackHull has validated up to ${r.ceiling}.`}</p>
      )}
      {r.untested_tag && (
        <p className="nu-meta nu-untested" role="note">
          {`Newer version ${r.untested_version ?? r.untested_tag}: `}
          <Badge tone="warn">{UNTESTED_BADGE}</Badge>
          {' by StackHull.'}
        </p>
      )}
      {r.blocked_reason && (
        <p className="nu-meta" role="note">
          {`${offer ? `Blocked: ${r.blocked_reason}` : `A newer version exists but is blocked: ${r.blocked_reason}`} ${BLOCKED_HINT}`}
        </p>
      )}
      {r.quarantined_until && <p className="nu-meta muted">{`Quarantined until ${r.quarantined_until}.`}</p>}
      {r.skipped_tag && <p className="nu-meta muted">{`Skipped version ${r.skipped_tag}.`}</p>}
      {r.held_tag && <p className="nu-meta muted">{`Held at ${r.held_tag}.`}</p>}
      {r.notice && <p className="nu-meta" role="note" data-kind={r.notice.kind}>{noticeText(r.notice)}</p>}
      {/* Keyed on the offer, so notes read for one move are never shown against another one. */}
      {offer && r.notes_source && <AppNotes key={offer} app={r.app} container={r.container} />}
      {offer && notes && (
        <p className="nu-meta">
          <a href={notes} target="_blank" rel="noopener noreferrer">Release notes</a>
        </p>
      )}
    </div>
  )
}
