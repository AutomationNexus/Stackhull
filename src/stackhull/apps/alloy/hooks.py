"""alloy hooks: the linked ``log-store`` is where the log pipeline pushes.

Notes
-----
``config.alloy`` is a template rendered at install with no pipeline (nothing is read until a log store is linked).
The link hook rewrites it through the ``stack`` root with the whole pipeline and the provider's push URL, and the
reconciler restarts Alloy after a changed link (StackHull enables no Alloy reload endpoint). An unlink writes the unlinked
form back and restarts Alloy here: the reconciler does not after ``unlink_*``. A provide with ``auth`` is refused:
the credential would have to sit in the config file.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import LinkFailed, ManagedRef
import stackhull.links.observe as obs

AUTH_REFUSED = "log-store with auth: not supported yet"


def link_log_store(ctx, provider):
    """Write ``config.alloy`` with the pipeline pushing to the provider's Loki push URL."""
    entry = provider.provides
    if entry is not None and entry.auth is not None:
        if ctx.files.write("stack", obs.ALLOY_FILE, obs.alloy_config(None)):  # never keep pushing without the credential
            obs.restart_if_running(ctx)
        raise LinkFailed(AUTH_REFUSED)
    # the provide's own port first, as Prometheus does: both are the ports the provider runs on now
    port = (entry.port if entry is not None else None) or provider.port
    if not port:
        raise LinkFailed(f"{provider.name} has no port to push to")
    try:
        url = obs.alloy_push_url(provider.alias, port, entry.path if entry is not None else None)
    except ValueError as e:
        raise LinkFailed(f"{provider.name}: {e}") from None
    ctx.files.write("stack", obs.ALLOY_FILE, obs.alloy_config(url))
    return [ManagedRef("config", provider.id, url)]


def unlink_log_store(ctx, provider):
    """Write the unlinked form (no pipeline), then restart Alloy so it stops reading."""
    if ctx.files.write("stack", obs.ALLOY_FILE, obs.alloy_config(None)):
        obs.restart_if_running(ctx)
