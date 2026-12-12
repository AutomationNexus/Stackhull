"""grafana hooks: a provisioned datasource per linked store and a contact point for the alert sink.

Notes
-----
Grafana provisions ``/etc/grafana/provisioning/datasources/*.yml`` at start, so a changed link restarts it (the
reconciler does after ``link_*``; ``unlink_*`` restarts here). Removing a provisioned file does not delete the
datasource, so an unlink replaces the file with one that holds only ``deleteDatasources`` (by name and org). That file
is a no-op once the datasource is gone, survives every restart and is replaced by the next link of the same provider.

The ``alert-sink`` link writes ``alerting/cs-<provider>.yml``: a webhook contact point that carries the provider's
credential, so the file is written with the secret flag. StackHull never provisions a notification policy (a provisioned one
takes over Grafana's whole policy tree and makes it read-only in the UI): the operator picks the contact point as the
default one, which the app's checklist says. An unlink writes ``deleteContactPoints`` for the same uid.
"""

from __future__ import annotations

import stackhull.core.naming as naming
from stackhull.lifecycle.hooks import LinkFailed, ManagedRef
import stackhull.links.observe as obs


def _link(ctx, provider, kind, *, default):
    if not provider.port:
        raise LinkFailed(f"{provider.name} has no port to read")
    ctx.files.write("stack", obs.datasource_file(provider.id),
                    obs.datasource(provider.id, provider.name, kind, provider.url, default=default))  # fmt: skip
    return [ManagedRef("datasource", naming.grafana_uid(provider.id), provider.name)]


def _unlink(ctx, provider):
    if ctx.files.write("stack", obs.datasource_file(provider.id), obs.datasource_delete(provider.name)):
        obs.restart_if_running(ctx)


def link_metrics_store(ctx, provider):
    """Provision a Prometheus datasource (the default one) named after the provider."""
    return _link(ctx, provider, "prometheus", default=True)


def unlink_metrics_store(ctx, provider):
    """Delete the datasource, then restart Grafana."""
    _unlink(ctx, provider)


def link_log_store(ctx, provider):
    """Provision a Loki datasource (never the default)."""
    return _link(ctx, provider, "loki", default=False)


def unlink_log_store(ctx, provider):
    """Delete the datasource, then restart Grafana."""
    _unlink(ctx, provider)


def link_alert_sink(ctx, provider):
    """Provision a webhook contact point that posts to the sink's ``cs-grafana`` topic with its credential."""
    entry = provider.provides
    port = (entry.port if entry is not None else None) or provider.port
    if not port:
        raise LinkFailed(f"{provider.name} has no port to post to")
    scheme = credentials = None
    auth = entry.auth if entry is not None else None
    if auth is not None:
        if auth.header.lower() != "authorization":  # Grafana's webhook sets the Authorization header and no other
            raise LinkFailed(f"{provider.name}: an alert-sink that wants the {auth.header} header is not supported")
        try:
            credentials = provider.secret(auth.secret).reveal()
        except KeyError:  # SecretNotFound
            raise LinkFailed(f"{provider.name} has no {auth.secret} yet") from None
        if auth.value:  # a header value of its own shape is not a scheme and a credential
            raise LinkFailed(f"{provider.name}: an alert-sink credential with its own header value is not supported")
        if not auth.scheme:  # Grafana always sends "<scheme> <credential>"
            raise LinkFailed(f"{provider.name}: an alert-sink credential without a scheme is not supported")
        scheme = auth.scheme
    try:
        url = obs.contact_point_url(provider.alias, port, entry.path if entry is not None else None)
        text = obs.contact_point(provider.id, provider.name, url, scheme=scheme, credentials=credentials)
    except ValueError as e:
        raise LinkFailed(f"{provider.name}: {e}") from None
    ctx.files.write("stack", obs.contact_point_file(provider.id), text, secret=True)
    return [ManagedRef("contact-point", naming.grafana_uid(provider.id), provider.name)]


def unlink_alert_sink(ctx, provider):
    """Delete the contact point, then restart Grafana."""
    if ctx.files.write("stack", obs.contact_point_file(provider.id), obs.contact_point_delete(provider.id)):
        obs.restart_if_running(ctx)
