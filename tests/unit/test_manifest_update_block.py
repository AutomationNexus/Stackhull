import pytest
from pydantic import ValidationError

from stackhull.apps.manifest import ContainerSpec

BASE = {"image": "example.com/team/app", "tag": "6.13.9", "runs_as": "image"}
SERIES = r"^v?\d+\.\d+\.\d+$"


def spec(**update):
    return ContainerSpec.model_validate({**BASE, "update": {"series": SERIES, **update}})


def test_no_update_block_is_digest_only():
    assert ContainerSpec.model_validate(BASE).update is None


def test_defaults_and_blocks():
    c = spec(blocks=[{"from_below": "15.0.0", "reason": "config rewrite; needs a StackHull migration"}])
    assert (c.update.scheme, c.update.bump) == ("semver", "semver")
    assert c.update.blocks[0].from_below == "15.0.0"


def test_pin_outside_series_rejected():
    with pytest.raises(ValidationError, match="does not match update.series"):
        ContainerSpec.model_validate(
            {**BASE, "tag": "6.13", "update": {"series": SERIES}}
        )


def test_bad_regex_rejected():
    with pytest.raises(ValidationError, match="not a valid regex"):
        spec(series="^(unclosed")


def test_bad_bound_and_long_reason_rejected():
    with pytest.raises(ValidationError, match="from_below"):
        spec(blocks=[{"from_below": "x", "reason": "r"}])
    with pytest.raises(ValidationError):
        spec(blocks=[{"from_below": "15.0.0", "reason": "r" * 161}])


def test_unknown_scheme_and_key_rejected():
    with pytest.raises(ValidationError):
        spec(scheme="zzz")
    with pytest.raises(ValidationError):
        spec(extra=1)
