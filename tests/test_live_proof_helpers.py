"""The decisions the live-proof scripts make about what AWS returned."""

import base64
import importlib.util
import sys
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError

PROOF = Path(__file__).resolve().parent.parent / "proof"


def load(name: str, path: str):
    # proof/ has several probe.py files, so import each under its own name.
    spec = importlib.util.spec_from_file_location(name, PROOF / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


modules = load("proof_modules_probe", "modules/probe.py")
# run2/probe.py imports proof/probe.py as "probe".
sys.path.insert(0, str(PROOF))
run2 = load("proof_run2_probe", "run2/probe.py")


GOOD_LOGGING = {
    "textDataDeliveryEnabled": True,
    "imageDataDeliveryEnabled": False,
    "embeddingDataDeliveryEnabled": False,
    "s3Config": {"bucketName": "logs"},
    "cloudWatchConfig": {"logGroupName": "g"},
}


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        (GOOD_LOGGING, "on"),
        (None, "off"),
        (GOOD_LOGGING | {"textDataDeliveryEnabled": False}, "drifted"),
        (GOOD_LOGGING | {"s3Config": {"bucketName": "elsewhere"}}, "drifted"),
    ],
)
def test_logging_state(config: dict | None, expected: str) -> None:
    assert modules.logging_state(config, "logs") == expected


@pytest.mark.parametrize(
    ("flagged", "complete", "problems"),
    [
        (["wide", "tool", "other"], True, 0),
        (["wide"], True, 1),
        (["wide", "tool", "scoped"], True, 1),
        (["wide", "tool"], False, 1),
    ],
)
def test_audit_verdict(flagged: list[str], complete: bool, problems: int) -> None:
    body = {"flagged_roles": flagged, "complete": complete, "gaps": []}
    assert len(modules.audit_verdict(body, "wide", "scoped", "tool")) == problems


@pytest.mark.parametrize(
    ("status", "error_type", "body", "expected"),
    [
        (403, "AccessDeniedException:http://x", '{"message": "... in a service control policy"}', run2.SCP),
        (403, "", '{"error": {"message": "... in a service control policy"}}', run2.SCP),
        (403, "", '{"error": {"message": "no"}}', run2.UNNAMED_DENY),
        # A key that was not accepted proves nothing about the policies.
        (401, "", "bad key", "not evaluated"),
        (503, "", "", "not evaluated"),
        (404, "", "[]", run2.NOT_DENIED),
    ],
)
def test_api_key_errors(status: int, error_type: str, body: str, expected: str) -> None:
    def call(_session):
        raise run2.http_error(status, error_type, body)

    assert run2.classify(None, call)[0] == expected


def test_short_term_api_key_is_a_presigned_bearer_call() -> None:
    session = boto3.Session("id", "test", "token", region_name="us-gov-west-1")
    prefix, encoded = "bedrock-api-key-", run2.short_term_api_key(session)
    url = base64.b64decode(encoded.removeprefix(prefix)).decode()
    assert encoded.startswith(prefix)
    assert url.startswith("bedrock.amazonaws.com/?Action=CallWithBearerToken&")
    assert "us-gov-west-1%2Fbedrock%2Faws4_request" in url
    assert url.endswith("&Version=1")


def test_delete_user_tries_every_step_and_reports_failures(capsys) -> None:
    done = []

    class Iam:
        def __getattr__(self, name: str):
            def call(**_):
                done.append(name)
                if name == "list_access_keys":
                    raise ClientError({"Error": {"Code": "Throttling"}}, name)
                return {"ServiceSpecificCredentials": [{"ServiceSpecificCredentialId": "x"}]}

            return call

    class Session:
        def client(self, _: str) -> Iam:
            return Iam()

    run2.delete_user(Session())
    assert {"delete_user_policy", "delete_service_specific_credential", "delete_user"} <= set(done)
    assert "access keys of IAM user" in capsys.readouterr().err
