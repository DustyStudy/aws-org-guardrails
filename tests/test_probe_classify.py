"""How the live-proof probe classifies AWS errors (proof/probe.py)."""

import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proof"))
from probe import NOT_DENIED, SCP, UNNAMED_DENY, classify


def _raise(code: str, message: str):
    def call(_session):
        raise ClientError({"Error": {"Code": code, "Message": message}}, "Op")

    return call


@pytest.mark.parametrize(
    ("code", "message", "expected"),
    [
        ("AccessDeniedException", "... with an explicit deny in a service control policy", SCP),
        ("NoSuchEntity", "The role cannot be found.", NOT_DENIED),
        ("AccessDeniedException", "You don't have access to the model with the specified model ID.", NOT_DENIED),
        ("AccessDeniedException", "You don't have permissions to access this resource.", UNNAMED_DENY),
        # Never reached a policy check: must not count as "not denied".
        ("InvalidClientTokenId", "The security token included in the request is invalid.", "not evaluated"),
        ("UnrecognizedClientException", "The security token included in the request is invalid.", "not evaluated"),
        ("ExpiredToken", "The security token included in the request is expired", "not evaluated"),
        # Throttled or failed inside AWS: outcome unknown.
        ("ThrottlingException", "Rate exceeded", "not evaluated"),
        ("InternalFailure", "An internal error occurred.", "not evaluated"),
    ],
)
def test_classify(code: str, message: str, expected: str) -> None:
    assert classify(None, _raise(code, message))[0] == expected
