"""Stash hooks: the seeded login in ``config.yml``.

Notes
-----
First run: v0.31.1 logs "config file not found. Assuming new system" and writes no file until the GraphQL
``setup`` mutation runs (``internal/api/resolver_mutation_setup.go``, ``Manager.Setup``); the hook sends it, then seeds.

``SetupInput`` takes ``initialUsername`` / ``initialPassword`` (v0.32.0 ``graphql/schema/types/config.graphql``;
``Manager.Setup`` then does ``cfg.SetString(Username, ...)`` and ``cfg.SetPassword(...)``, a bcrypt hash of its own), so
the setup call carries StackHull's login and Stash has it from the moment ``config.yml`` exists. The seed then swaps Stash's
own hash for the derived ``admin_password_hash`` of the same password, which is what a later run compares.

Expected, unverified (not yet proven): the ``username`` / ``password`` keys of Stash's ``config.yml``
(the file is Stash's own; it rewrites it on start) and a bcrypt hash in ``password`` (Stash ``internal/manager/
config/config.go``: ``ValidateCredentials`` bcrypt-compares). The hash is the derived ``admin_password_hash``.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import LinkFailed
from stackhull.links.formats import edit_config, yaml_edit, yaml_load
from stackhull.links.harvest import ensure_secret

CFG = "config.yml"  # relative to the /root/.stash mount
GQL = "/graphql"
STATUS = "query { systemStatus { status } }"
SETUP = "mutation Setup($input: SetupInput!) { setup(input: $input) }"
# the in-container paths of app.yml's mounts (the media root is the read-only data mount)
SETUP_INPUT = {
    "configLocation": "/root/.stash/config.yml",
    "stashes": [{"path": "/homeserver/data/media/", "excludeVideo": False, "excludeImage": False}],
    "databaseFile": "/root/.stash/stash-go.sqlite",
    "generatedLocation": "/generated/",
    "cacheLocation": "/cache/",
    "storeBlobsInDatabase": False,
    "blobsLocation": "/blobs/",
}


def harvest(ctx):
    """Preseed ``admin_password`` (no rotation: the hook can copy the derived hash, not compute a new one)."""
    if ctx.stage == "preseed":
        ensure_secret(ctx, "admin_password", kind="password")


def _seed(text, pw_hash):
    data = yaml_load(text)
    if data.get("username") or data.get("password"):
        return text  # a login is set (ours or the operator's): never touched
    return yaml_edit(text, lambda d: d.update(username="admin", password=pw_hash))


def _gql(ctx, query, variables=None, *, what, read=False):
    r = ctx.http.post(GQL, json={"query": query, "variables": variables or {}}, auth=read)  # auth=True: a query changes nothing
    body = r.json() if r.status < 400 else None
    if not isinstance(body, dict) or body.get("errors"):
        raise LinkFailed(f"stash's {what} failed ({r.status})")
    return body.get("data") or {}


def _complete_setup(ctx, password):
    """Finish the setup wizard through GraphQL: a fresh Stash writes no ``config.yml`` until it is done.

    A ``config.yml`` means setup is done; Stash then answers an unauthenticated ``/graphql`` with 401 once a login is
    set, so the status query is only sent while the file is absent. The setup carries StackHull's login, which
    closes the seconds the app would otherwise have none. Returns True when the setup ran here.
    """
    if ctx.files.read("config", CFG) is not None:
        return False
    status = (_gql(ctx, STATUS, what="status query", read=True).get("systemStatus") or {}).get("status")
    if status != "SETUP":
        return False
    ctx.remember(password)  # the plain password is in the request body
    login = {"initialUsername": "admin", "initialPassword": password}
    _gql(ctx, SETUP, {"input": {**SETUP_INPUT, **login}}, what="first-run setup")
    return True


def configure(ctx):
    """Finish first-run setup if open, then seed the login while none is set; Stash is stopped around the write."""
    pw = ctx.secrets.get("admin_password").reveal()
    done_here = _complete_setup(ctx, pw)
    pw_hash = ctx.secrets.get("admin_password_hash").reveal()
    ctx.remember(pw_hash)
    seen = {}

    def seed(text):
        data = yaml_load(text)
        if done_here and data.get("username") == "admin" and data.get("password") != pw_hash:
            # Stash hashed the password we just sent with a salt of its own: it is ours, now in the derived form
            seen["ours"] = True
            return yaml_edit(text, lambda d: d.update(username="admin", password=pw_hash))
        seen["ours"] = not (data.get("username") or data.get("password")) or data.get("password") == pw_hash
        return _seed(text, pw_hash)

    edit_config(ctx, CFG, seed)
    # seeded now or our hash already: in use; another login (bcrypt, not compared here): kept
    if seen.get("ours", True):
        ctx.secrets.applied("admin_password")
    else:
        ctx.secrets.kept("admin_password")
