from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

LAMBDA = "modules/sagemaker-notebook-exposure/lambda/remediate_sagemaker_notebook_exposure.py"
ARN = "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/nb1"


def _description(status="InService", internet="Enabled", root="Disabled"):
    return {
        "NotebookInstanceArn": ARN,
        "NotebookInstanceStatus": status,
        "DirectInternetAccess": internet,
        "RootAccess": root,
    }


@pytest.fixture
def make_fn(load_lambda):
    def _make(description, pending=False, **env):
        module = load_lambda(LAMBDA, SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:alerts", **env)
        sagemaker = MagicMock()
        sagemaker.describe_notebook_instance.return_value = description
        tags = [{"Key": "sagemaker-remediation-pending", "Value": "true"}] if pending else []
        sagemaker.list_tags.return_value = {"Tags": tags}
        module.sagemaker, module.sns = sagemaker, MagicMock()
        return module

    return _make


def _cloudtrail_event(name="nb1"):
    return {
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {"eventName": "CreateNotebookInstance", "requestParameters": {"notebookInstanceName": name}},
    }


def _stopped_event(name="nb1"):
    return {
        "detail-type": "SageMaker Notebook Instance State Change",
        "detail": {"NotebookInstanceStatus": "Stopped", "NotebookInstanceName": name},
    }


def test_running_exposed_notebook_is_tagged_and_stopped(make_fn):
    fn = make_fn(_description())

    fn.lambda_handler(_cloudtrail_event(), None)

    fn.sagemaker.add_tags.assert_called_once()
    fn.sagemaker.stop_notebook_instance.assert_called_once_with(NotebookInstanceName="nb1")
    fn.sagemaker.update_notebook_instance.assert_not_called()


def test_compliant_notebook_is_left_alone(make_fn):
    fn = make_fn(_description(internet="Disabled"))

    fn.lambda_handler(_cloudtrail_event(), None)

    fn.sagemaker.add_tags.assert_not_called()
    fn.sagemaker.stop_notebook_instance.assert_not_called()


def test_stop_event_disables_root_and_waits_for_the_update(make_fn):
    fn = make_fn(_description(status="Stopped", internet="Disabled", root="Enabled"), pending=True, AUTO_RESTART="true")

    fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.update_notebook_instance.assert_called_once_with(NotebookInstanceName="nb1", RootAccess="Disabled")
    # Starting it now would race the Updating state; the next Stopped event finishes.
    fn.sagemaker.delete_tags.assert_not_called()
    fn.sagemaker.start_notebook_instance.assert_not_called()


def test_stop_event_after_the_update_clears_the_tag_and_leaves_it_stopped(make_fn):
    fn = make_fn(_description(status="Stopped", internet="Disabled", root="Disabled"), pending=True)

    fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.update_notebook_instance.assert_not_called()
    fn.sagemaker.delete_tags.assert_called_once()
    fn.sagemaker.start_notebook_instance.assert_not_called()


def test_update_call_matches_the_sagemaker_api(make_fn):
    # The client is a MagicMock, so check the arguments against botocore's
    # model; a parameter UpdateNotebookInstance lacks fails before any call.
    import boto3

    fn = make_fn(_description(status="Stopped", internet="Disabled", root="Enabled"), pending=True)
    fn.lambda_handler(_stopped_event(), None)

    model = boto3.client("sagemaker").meta.service_model.operation_model("UpdateNotebookInstance")
    assert set(fn.sagemaker.update_notebook_instance.call_args.kwargs) <= set(model.input_shape.members)


def test_internet_access_is_quarantined_not_updated(make_fn):
    fn = make_fn(_description(status="Stopped", internet="Enabled", root="Disabled"), pending=True, AUTO_RESTART="true")

    fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.update_notebook_instance.assert_not_called()
    fn.sagemaker.delete_tags.assert_not_called()
    fn.sagemaker.start_notebook_instance.assert_not_called()
    assert "recreated" in fn.sns.publish.call_args.kwargs["Subject"]


def test_restarted_or_pending_notebook_is_stopped_when_in_service(make_fn):
    fn = make_fn(_description(status="InService"), pending=True)
    event = {
        "detail-type": "SageMaker Notebook Instance State Change",
        "detail": {"NotebookInstanceStatus": "InService", "NotebookInstanceName": "nb1"},
    }

    fn.lambda_handler(event, None)

    fn.sagemaker.stop_notebook_instance.assert_called_once_with(NotebookInstanceName="nb1")


def test_auto_restart_starts_it_again(make_fn):
    fn = make_fn(
        _description(status="Stopped", internet="Disabled", root="Disabled"), pending=True, AUTO_RESTART="true"
    )

    fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.start_notebook_instance.assert_called_once_with(NotebookInstanceName="nb1")


def test_stop_event_without_pending_tag_does_nothing(make_fn):
    # Non-compliant on both counts, so only the missing tag holds remediation back.
    fn = make_fn(_description(status="Stopped", internet="Enabled", root="Enabled"), AUTO_RESTART="true")

    fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.update_notebook_instance.assert_not_called()
    fn.sagemaker.delete_tags.assert_not_called()
    fn.sagemaker.start_notebook_instance.assert_not_called()
    fn.sns.publish.assert_not_called()


def test_already_stopped_notebook_is_fixed_in_one_pass(make_fn):
    fn = make_fn(_description(status="Stopped", internet="Disabled", root="Enabled"))
    fn.sagemaker.list_tags.side_effect = lambda ResourceArn: {
        "Tags": [{"Key": "sagemaker-remediation-pending", "Value": "true"}]
    }

    fn.lambda_handler({"notebook_instance_name": ARN}, None)

    fn.sagemaker.describe_notebook_instance.assert_called_with(NotebookInstanceName="nb1")
    fn.sagemaker.update_notebook_instance.assert_called_once()


def test_direct_invocation_with_a_govcloud_arn_stops_the_notebook(make_fn):
    fn = make_fn(_description())

    fn.lambda_handler(
        {"notebook_instance_name": "arn:aws-us-gov:sagemaker:us-gov-west-1:123456789012:notebook-instance/nb1"}, None
    )

    fn.sagemaker.stop_notebook_instance.assert_called_once_with(NotebookInstanceName="nb1")


def test_failed_update_keeps_the_tag_and_notifies(make_fn):
    fn = make_fn(_description(status="Stopped", root="Enabled"), pending=True)
    fn.sagemaker.update_notebook_instance.side_effect = ClientError(
        {"Error": {"Code": "ValidationException", "Message": "no subnet"}}, "UpdateNotebookInstance"
    )

    fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.delete_tags.assert_not_called()
    assert "FAILED" in fn.sns.publish.call_args.kwargs["Subject"]


_PUBLISH_DENIED = ClientError({"Error": {"Code": "AuthorizationError"}}, "Publish")


def test_lost_recreate_notice_fails_the_invocation_and_keeps_the_tag(make_fn):
    fn = make_fn(_description(status="Stopped", internet="Enabled", root="Disabled"), pending=True)
    fn.sns.publish.side_effect = _PUBLISH_DENIED

    with pytest.raises(ClientError):
        fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.delete_tags.assert_not_called()


def test_lost_failure_notice_fails_the_invocation(make_fn):
    fn = make_fn(_description(status="Stopped", root="Enabled"), pending=True)
    fn.sagemaker.update_notebook_instance.side_effect = ClientError(
        {"Error": {"Code": "ValidationException", "Message": "no subnet"}}, "UpdateNotebookInstance"
    )
    fn.sns.publish.side_effect = _PUBLISH_DENIED

    with pytest.raises(ClientError):
        fn.lambda_handler(_stopped_event(), None)

    fn.sagemaker.delete_tags.assert_not_called()


def test_non_stopped_state_change_is_ignored(make_fn):
    fn = make_fn(_description())

    fn.lambda_handler(
        {"detail-type": "SageMaker Notebook Instance State Change", "detail": {"NotebookInstanceStatus": "Stopping"}},
        None,
    )

    fn.sagemaker.describe_notebook_instance.assert_not_called()
