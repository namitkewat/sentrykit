"""The ``s3://`` address: what it refuses, and what it says when its SDK is not installed.

Everything here runs with or without ``boto3``. An address is read and refused before the
SDK is asked for, so each refusal is the same in every environment; and the one test about a
missing SDK takes it away, which leaves an environment that has it looking like one that
does not.

The refusal that matters most is the first: an address with a secret in it. The check is not
only that it is refused but that the error does not repeat it, because an error message is
how a secret in a configuration value reaches a log.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

import pytest

from sentrykit import available, build_audit_sink, build_grant_store
from sentrykit.errors import ConfigurationError
from sentrykit.registry import parse_dsn, resolve
from sentrykit.remote.s3 import S3AuditSink, S3GrantStore, S3ObjectStore

pytestmark = pytest.mark.unit

BUILDERS = [build_grant_store, build_audit_sink]
SECRET = "wJalrXUtnFEMI-K7MDENG-bPxRfiCYEXAMPLEKEY"
"""Stands for a secret access key. No test may find it in an error message."""


def refusal(builder: object, dsn: str) -> str:
    with pytest.raises(ConfigurationError) as refused:
        builder(dsn)  # type: ignore[operator]
    return str(refused.value)


# --- credentials --------------------------------------------------------------------------


@pytest.mark.parametrize("builder", BUILDERS)
@pytest.mark.parametrize(
    "dsn",
    [
        f"s3://AKIAIOSFODNN7EXAMPLE:{SECRET}@my-bucket/sentrykit",
        f"s3://AKIAIOSFODNN7EXAMPLE:{SECRET}@my-bucket",
        f"s3://{SECRET}@my-bucket/sentrykit",
        # A secret access key may hold a slash, which ends what looks like the bucket early.
        f"s3://AKIAIOSFODNN7EXAMPLE:{SECRET[:10]}/{SECRET[10:]}@my-bucket/sentrykit",
        f"s3://AKIAIOSFODNN7EXAMPLE:{SECRET}@my-bucket/sentrykit?region=eu-west-1",
        f"s3://AKIAIOSFODNN7EXAMPLE:{SECRET}",
    ],
)
def test_an_address_that_carries_credentials_is_refused_without_repeating_them(
    builder: object, dsn: str
) -> None:
    message = refusal(builder, dsn)

    assert "must not carry credentials" in message
    assert "boto3's own chain" in message
    for leaked in (SECRET, SECRET[:10], SECRET[10:], "AKIAIOSFODNN7EXAMPLE", dsn):
        assert leaked not in message


@pytest.mark.parametrize("builder", BUILDERS)
@pytest.mark.parametrize("option", ["aws_secret_access_key", "secret", "token", "profile"])
def test_a_secret_passed_as_an_option_is_refused_by_name_and_its_value_is_not_repeated(
    builder: object, option: str
) -> None:
    message = refusal(builder, f"s3://my-bucket/sentrykit?{option}={SECRET}")

    assert option in message and "does not take" in message
    assert SECRET not in message


@pytest.mark.parametrize("builder", BUILDERS)
@pytest.mark.parametrize(
    "endpoint",
    [f"http://minio:{SECRET}@localhost:9000", "localhost:9000", "ftp://localhost", "s3.internal"],
)
def test_an_endpoint_that_is_not_a_plain_http_address_is_refused(
    builder: object, endpoint: str
) -> None:
    message = refusal(builder, f"s3://my-bucket/sentrykit?endpoint_url={endpoint}")

    assert "endpoint_url that is not a plain http:// or https:// address" in message
    assert SECRET not in message


# --- the rest of the address --------------------------------------------------------------


@pytest.mark.parametrize("builder", BUILDERS)
@pytest.mark.parametrize(
    "dsn",
    ["s3://", "s3:///prefix-and-no-bucket", "s3://ab", "s3://My_Bucket/x", "s3://-bucket/x", "s3"],
)
def test_an_address_that_names_no_usable_bucket_is_refused(builder: object, dsn: str) -> None:
    assert "does not name a bucket S3 would accept" in refusal(builder, dsn)


@pytest.mark.parametrize(
    ("builder", "option"),
    [
        (build_audit_sink, "cache=30"),
        (build_grant_store, "on_error=all-or-nothing"),
        (build_grant_store, "fsync=true"),
        (build_audit_sink, "rotate=64MB"),
        (build_grant_store, "namespace=tenant-a"),
        (build_grant_store, "Region=eu-west-1"),
    ],
)
def test_an_option_the_backend_does_not_take_is_refused_and_the_ones_it_takes_are_listed(
    builder: object, option: str
) -> None:
    message = refusal(builder, f"s3://my-bucket/sentrykit?{option}")

    assert f"has the option(s) {option.partition('=')[0]}," in message
    takes = (
        "cache, endpoint_url, region"
        if builder is build_grant_store
        else "endpoint_url, on_error, region"
    )
    assert message.endswith(f"it takes {takes}")


@pytest.mark.parametrize("value", ["soon", "-1", "inf", "nan", "30s", "1e999"])
def test_a_cache_that_is_not_a_number_of_seconds_is_refused(value: str) -> None:
    message = refusal(build_grant_store, f"s3://my-bucket/sentrykit?cache={value}")

    assert message == (
        "the option 'cache' of an s3:// address is a number of seconds, zero or more"
    )


# --- without the SDK ----------------------------------------------------------------------


@pytest.fixture
def no_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``import boto3`` fail, as it does where the extra is not installed."""
    monkeypatch.setitem(sys.modules, "boto3", None)
    monkeypatch.setitem(sys.modules, "botocore", None)
    monkeypatch.setitem(sys.modules, "botocore.exceptions", None)


@pytest.mark.usefixtures("no_sdk")
@pytest.mark.parametrize("builder", BUILDERS)
def test_naming_the_backend_without_its_sdk_says_which_extra_to_install(builder: object) -> None:
    message = refusal(builder, "s3://my-bucket/sentrykit")

    assert message == (
        "the s3:// backend needs boto3, which is not installed; install it with the s3 "
        "extra: pip install 'sentrykit[s3]'"
    )


@pytest.mark.usefixtures("no_sdk")
def test_building_one_directly_without_the_sdk_says_the_same() -> None:
    for build in (
        lambda: S3ObjectStore("my-bucket"),
        lambda: S3GrantStore("my-bucket", "sentrykit"),
        lambda: S3AuditSink("my-bucket", "sentrykit"),
    ):
        with pytest.raises(ConfigurationError, match=r"pip install 'sentrykit\[s3\]'"):
            build()


@pytest.mark.usefixtures("no_sdk")
@pytest.mark.parametrize("builder", BUILDERS)
def test_an_address_is_still_refused_for_its_own_faults_without_the_sdk(builder: object) -> None:
    # The address is read first, so a secret in it is reported as that and never as a
    # missing package -- which would invite somebody to install the package and try again.
    assert "must not carry credentials" in refusal(builder, f"s3://key:{SECRET}@my-bucket/x")
    assert "does not take" in refusal(builder, "s3://my-bucket/x?nope=1")


@pytest.mark.usefixtures("no_sdk")
def test_the_backend_is_registered_and_listed_whether_or_not_its_sdk_is_installed() -> None:
    assert "s3" in available("grant_store")
    assert "s3" in available("audit_sink")
    assert "s3" not in available("counter_store")
    assert "s3" not in available("policy_source")
    assert resolve("grant_store", "s3").factory == S3GrantStore.from_dsn
    assert resolve("audit_sink", "s3").factory == S3AuditSink.from_dsn


def test_a_store_needs_a_bucket_and_a_page_size_of_one_or_more() -> None:
    with pytest.raises(ConfigurationError, match="needs the name of a bucket"):
        S3ObjectStore("  ")
    for size in (0, -5, True):
        with pytest.raises(ConfigurationError, match="page size of one or more"):
            S3ObjectStore("my-bucket", page_size=size)


def test_the_address_is_parsed_like_any_other_dsn() -> None:
    dsn = parse_dsn("S3://my-bucket/team/sentrykit?region=eu-west-1&cache=30")

    assert (dsn.scheme, dsn.target) == ("s3", "my-bucket/team/sentrykit")
    assert dict(dsn.options) == {"region": "eu-west-1", "cache": "30"}


def test_importing_and_listing_the_backend_imports_no_sdk_and_logs_nothing() -> None:
    # In a process of its own, because this one may already have imported the SDK. Entry
    # points are swept the way a host's first DSN lookup sweeps them, the command line is
    # asked for its help, and nothing may have reached for boto3 or complained on the way.
    program = textwrap.dedent(
        """
        import contextlib, io, logging, sys

        records = []

        class Keep(logging.Handler):
            def emit(self, record):
                records.append(record)

        logging.getLogger("sentrykit").addHandler(Keep())
        for blocked in ("boto3", "botocore"):
            sys.modules[blocked] = None

        import sentrykit.remote
        import sentrykit.remote.s3
        from sentrykit import available
        from sentrykit.cli import main

        print(available("grant_store"))
        print(available("audit_sink"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(SystemExit):
            main(["--help"])
        print([record.getMessage() for record in records if record.levelno >= logging.WARNING])
        """
    )

    finished = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, check=False
    )

    assert finished.returncode == 0, finished.stderr
    assert finished.stdout.splitlines() == [
        "('jsonfile', 'memory', 's3', 'sqlite')",
        "('jsonl', 'memory', 's3', 'sqlite')",
        "[]",
    ]
