"""The URL-userinfo and key=value patterns are linear in a client-controlled access-log path.

The differential test locks the semantics against the pre-fix patterns; the timing test locks the cost.
"""

from __future__ import annotations

import random
import re
import time

import pytest

from stackhull.core import redaction
from stackhull.core.redaction import MASK, redact

# the exact pre-fix patterns (the reference); _AUTH is unchanged and used from the module
OLD_USERINFO = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@:]+:[^/\s@]*@")
OLD_KEYVAL = re.compile(
    r"(?i)((?:api[_-]?key|token|password|secret|passwd)[\w.-]*[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s\"',&;]+)"
)


@pytest.fixture(autouse=True)
def _no_registered_values():
    redaction.reset()
    yield
    redaction.reset()


def old_redact(text: str) -> str:
    text = OLD_USERINFO.sub(rf"\1{MASK}@", text)
    text = redaction._AUTH.sub(rf"\1\2 {MASK}", text)
    return OLD_KEYVAL.sub(rf"\1{MASK}", text)


HAND = [
    "1abc://u:p@h", "a=token=secret", '"password": "x"', "X_API_KEY=abc", "mytokenvalue: v",
    "Authorization: Bearer abc", "token=a&password=b", "http://u:p@h https://x:y@z", '--token "q"',
    "k" * 150 + "token=v", "token" * 30 + "=v", "1.2.3://u:p@h", "+-.://u:p@h", "-abc://u:p@h", "9://u:p@h",
    'token="a"bc token=x', "a.b-token_x : 'q' secret=1;passwd=2", "postgres://user:pa:ss@db/x",
    "GET /x?token=abc HTTP/1.1", "ab1+.-c://u:p@h://v:w@z", "TOKEN\t=\tv", "api-key='k k'", "http://a:@h",
]
PIECES = list("aAt0_-.:=/@\"' &;") + [
    "token", "PASSWORD", "api_key", "secret", "passwd", "://", "authorization", "Bearer ", "http", "x1", "key",
]


def corpus(n: int = 20_000):
    rnd = random.Random(319)
    for _ in range(n):
        s = ""
        while len(s) < rnd.randint(0, 48):
            s += rnd.choice(PIECES)
        yield s[:48]


def test_new_redact_equals_the_old_one_on_hand_picked_and_random_inputs():
    for s in [*HAND, *corpus()]:
        assert redact(s) == old_redact(s), repr(s)


@pytest.mark.parametrize("unit", ["token", "token-", "x_token_", "a", "1a", "password.", "http://a:", 'a="'])
def test_a_long_client_path_is_redacted_in_linear_time(unit):
    path = (unit * (16_000 // len(unit) + 1))[:16_000]
    line = f'127.0.0.1:5555 - "GET /{path} HTTP/1.1" 404'
    t0 = time.perf_counter()
    redact(line)
    took = time.perf_counter() - t0
    assert took < 0.25, f"{unit!r}: {took:.2f}s"
