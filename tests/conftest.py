"""Shared pytest fixtures.

Everything here exists so a test starts from a known-empty world. sentrykit keeps
process-wide state — the cached :class:`~sentrykit.config.Settings`, per-action overrides,
the ambient principal and environment, and the installed governor — and a test that inherits
any of it from whichever test ran before it is exactly the hygiene failure this fixture
exists to prevent. The reset is autouse so nobody has to remember it.

The Cedar policy set below is deliberately small and every policy carries an ``@id``
annotation, because "the determining policy is reported by its annotation, not by Cedar's
generated ``policy0``" is itself part of the contract under test.
"""

from __future__ import annotations

import hashlib
import io
import os
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sentrykit.cedar import Entity, EntityRef, PolicyEngine
from sentrykit.config import ENV_PREFIX, reset_settings
from sentrykit.constraints import ArgumentConstraint, ConstraintSet
from sentrykit.context import Principal, clear_context
from sentrykit.engine import Governor, set_governor
from sentrykit.registry import ENTRY_POINT_GROUPS, clear_registry, registrations, remember

SEARCH_ACTION = EntityRef("Action", "tool.search_orders")
"""Permitted for anyone in ``Role::"support"`` on ``Tool::"orders"``."""

EXPORT_ACTION = EntityRef("Action", "tool.export_orders")
"""Permitted for support too; used for the required-argument cases."""

AUDIT_EXPORT_ACTION = EntityRef("Action", "tool.audit_export")
"""Guarded by a policy that reads an attribute the principal may not have."""

PING_ACTION = EntityRef("Action", "tool.ping")
"""Permitted against *any* resource, so a callable declaring none can still be planned."""

ORDERS_TOOL = EntityRef("Tool", "orders")
SUPPORT_ROLE = EntityRef("Role", "support")

POLICY_TEXT = """
@id("support-may-search")
permit (
  principal in Role::"support",
  action == Action::"tool.search_orders",
  resource == Tool::"orders"
);

@id("support-may-export")
permit (
  principal in Role::"support",
  action == Action::"tool.export_orders",
  resource == Tool::"orders"
);

@id("support-may-ping")
permit (
  principal in Role::"support",
  action == Action::"tool.ping",
  resource
);

@id("suspended-principals-are-forbidden")
forbid (
  principal,
  action,
  resource
)
when { principal has suspended && principal.suspended };

@id("audit-export-needs-clearance")
permit (
  principal in Role::"support",
  action == Action::"tool.audit_export",
  resource == Tool::"orders"
)
when { principal.clearance == "high" };
"""
"""A permit for a role, a forbid on an attribute, and a policy that reads an attribute a
principal may be missing — which Cedar reports as an *engine error* rather than a denial."""


@pytest.fixture
def seeded_desk() -> Iterator[None]:
    """Drop and reseed the example apps' database, so a test can assert a row or a count.

    Deliberately **not** autouse. The desk lives in memory for the whole process and the
    governed callables that write to it really write: issuing a refund inserts a row and
    allocates the next id in sequence, so a test that asserts ``rf-0015`` or a live
    ``pending_refunds`` count depends on which tests ran before it in the same process.
    Reseeding is cheap but not free -- a few tenths of a second -- and most tests here assert
    an authorization *outcome*, which no amount of written data can move. Paying that cost on
    every test in the suite to serve the handful that pin a printed body would be several
    wasted minutes an hour.

    So the rule is: ask for this fixture when the assertion names a row, an allocated id or a
    count, and leave it alone when the assertion is about the decision. Where a stable field
    will do -- ``fmt`` after a refill, ``status`` after an approval -- prefer asserting that
    and skip the reseed entirely.

    Yields:
        Nothing; the value of this fixture is the state it leaves behind.
    """
    from examples.desk import reset_desk

    reset_desk()
    yield


@pytest.fixture(autouse=True)
def clean_process_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Give every test an empty environment, no settings, no principal, and no governor."""
    for name in [name for name in os.environ if name.startswith(ENV_PREFIX)]:
        monkeypatch.delenv(name, raising=False)
    # Empty, and never merely absent. `examples.ollama` treats an unset URL as "look on
    # localhost" and an empty one as "do not look", so deleting the variable along with every
    # other `SENTRYKIT_*` one is what would send the agent examples at whatever daemon happens
    # to be listening on the machine running the suite. An example's behaviour must not depend
    # on that, and a test that reached for a live model would be asserting against a different
    # model on every laptop. Setting it here rather than in the agent suite's own conftest
    # because the reach is an *import* away from any test: anything that calls `default_model()`
    # or `create_server()` probes, and nobody should have to remember which of those it touched.
    monkeypatch.setenv("SENTRYKIT_OLLAMA_URL", "")
    # The same switch for the frontier tier, and it needs its own line because the sweep above
    # cannot reach what guards it. `OPENROUTER_API_KEY` carries no `SENTRYKIT_` prefix, so it
    # survives the loop -- and `examples.models` reads it from `.env` at the repo root when the
    # environment does not carry it, which is exactly where a developer keeps one. Deleting
    # `SENTRYKIT_OPENROUTER_URL` along with every other prefixed variable therefore restores
    # its *default*, which means the tier is on. The consequence is worse than a daemon on a
    # laptop: the suite would send real, billable requests to a third party, and assert against
    # a different model on every machine and every week.
    monkeypatch.setenv("SENTRYKIT_OPENROUTER_URL", "")
    # And the key itself, emptied rather than deleted, because `examples.models` reads `.env`
    # when the environment does not carry the variable and treats an empty value as "no key".
    # Two reasons, and the second is the one that bites. It is a second, independent guard on
    # the same hazard: the URL above is what turns the tier off, and an empty key means a bug
    # in that switch still cannot bill anybody. And without it the suite is not *reproducible*
    # -- `why_no_model()` says "no key is set" on one machine and "the tier is turned off" on
    # the next, so a test or a documented banner quoting that sentence passes or fails
    # depending on whether whoever ran it happens to keep a key in `.env`. A test that needs a
    # key present sets a fake one, which is also the honest way to assert that a key is not
    # enough.
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    _reset()
    yield
    _reset()


def _reset() -> None:
    reset_settings()
    clear_context()  # also drops the last decision envelope
    set_governor(None)


@pytest.fixture
def clean_registry() -> Iterator[None]:
    """Let a test register, clear and rebuild the plugin registry without leaking.

    ``register_*`` writes into a process-wide dict, and built-ins reach it by importing their
    module — so a test that calls :func:`~sentrykit.registry.clear_registry` and then returns
    would leave every later test without ``jsonl``, because re-importing an already-imported
    module re-runs no decorator. This snapshots the registrations and puts them back through
    the public :func:`~sentrykit.registry.remember`, which also preserves each backend's
    ``builtin`` provenance rather than letting it be rediscovered as an entry point.

    It lives here rather than in a suite's own conftest because three suites need the same
    guarantee — the registry tests, the CLI tests and the scenarios all register a backend
    under a scheme that must not outlive them — and three copies of a teardown is three places
    for one of them to drift into leaking.

    Not autouse: most tests never touch the registry, and a snapshot per test would be work
    done to protect against something that did not happen. A test that registers anything
    depends on this explicitly.

    Yields:
        Nothing; the value of this fixture is its teardown.
    """
    saved = {kind: dict(registrations(kind)) for kind in ENTRY_POINT_GROUPS}
    try:
        yield
    finally:
        clear_registry()
        for plugins in saved.values():
            for plugin in plugins.values():
                remember(plugin)


class EmulatedS3:
    """An S3 emulator running in this process, and the means to reach it.

    Attributes:
        region: The region every client made here is given.
    """

    region = "us-east-1"

    def __init__(self, boto3: Any) -> None:
        self._boto3 = boto3

    def client(self) -> Any:
        """Build a new S3 client. Each call returns one that shares nothing with the others."""
        return self._boto3.client("s3", region_name=self.region)

    def bucket(self, name: str) -> str:
        """Create an empty bucket and return its name."""
        self.client().create_bucket(Bucket=name)
        return name


@pytest.fixture
def emulated_s3(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[EmulatedS3]:
    """Stand an S3 emulator up in this process, where nothing can reach a real account.

    Skips the test where ``boto3`` or ``moto`` is not installed, which is every environment
    without the object-storage extra.

    Three things are arranged before any client exists, because a client reads them when it
    is built. The credentials are fakes and no profile or configuration file is read, so a
    request that somehow left the process could not be signed for anybody's account. The
    emulator is entered, so no request does leave. And requests are sent one at a time.

    That last one is about the emulator and not about the code under test. S3 decides a
    conditional write as one step: of two ``PutObject`` requests with ``If-None-Match: *``
    for one key, exactly one is accepted. The emulator checks the precondition and then
    stores the object, as two steps with nothing holding the key between them, so two
    threads can both pass the check. Sending one request at a time gives it the one property
    the tests rely on the service for. It also means these tests show what the backend does
    with a refusal, and not that S3 refuses: that is the service's to guarantee.

    Yields:
        The emulator, with a factory for clients and for buckets.
    """
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    from botocore.client import BaseClient

    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", EmulatedS3.region)
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))

    # Re-entrant, because the SDK can make a request of its own while handling an answer.
    gate = threading.RLock()
    send = BaseClient._make_api_call

    def one_at_a_time(self: Any, operation_name: str, api_params: Any) -> Any:
        with gate:
            return send(self, operation_name, api_params)

    monkeypatch.setattr(BaseClient, "_make_api_call", one_at_a_time)
    with moto.mock_aws():
        yield EmulatedS3(boto3)


class StandInS3Error(Exception):
    """What the stand-in client raises for an error answer, shaped as the SDK shapes one."""

    def __init__(self, code: str, status: int) -> None:
        super().__init__(f"An error occurred ({code})")
        self.response = {
            "Error": {"Code": code, "Message": f"{code} from the stand-in"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        }


class StandInS3Unreachable(Exception):
    """What the stand-in client raises when a request gets no answer at all."""


class StandInS3:
    """Buckets held in a dict, answering the three requests the S3 adapter makes.

    Not an emulator of S3: it knows ``GetObject``, ``PutObject`` with either precondition
    and ``ListObjectsV2``, and answers each the way the adapter is written to expect. Its
    job is to run the adapter's own logic — which answer means a refused write, which means
    an absent object, how a listing is followed — in an environment that has no SDK. Whether
    the adapter is right about the real interface is what the emulator is for.

    Attributes:
        buckets: Every bucket's objects, as key to ``(body, etag)``.
        calls: The name of every request made through any client of this stand-in.
        answers: Errors to answer the next requests of a kind with, by request name. Each is
            raised once, in order, in place of the answer the request would have had.
        built: The arguments of every call that asked for a client.
    """

    def __init__(self) -> None:
        self.buckets: dict[str, dict[str, tuple[bytes, str]]] = {}
        self.calls: list[str] = []
        self.answers: dict[str, list[Exception]] = {}
        self.built: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self._lock = threading.Lock()

    def taken(self) -> list[str]:
        """The requests made since this was last asked, oldest first."""
        made, self.calls = self.calls, []
        return made

    @staticmethod
    def error(code: str, status: int) -> Exception:
        """An error answer to queue in :attr:`answers`, such as ``("AccessDenied", 403)``."""
        return StandInS3Error(code, status)

    @staticmethod
    def no_answer() -> Exception:
        """A request that got no answer at all, to queue in :attr:`answers`."""
        return StandInS3Unreachable("the connection was reset")

    def _asked(self, request: str) -> None:
        """Note a request, and answer it with a queued error if one is waiting."""
        self.calls.append(request)
        queued = self.answers.get(request)
        if queued:
            raise queued.pop(0)

    def bucket(self, name: str) -> str:
        """Create an empty bucket and return its name."""
        self.buckets.setdefault(name, {})
        return name

    def client(self, *args: Any, **kwargs: Any) -> StandInS3:
        """Stand in for ``boto3.client``: every client shares these buckets."""
        self.built.append((args, kwargs))
        return self

    def _objects(self, bucket: str) -> dict[str, tuple[bytes, str]]:
        if bucket not in self.buckets:
            raise StandInS3Error("NoSuchBucket", 404)
        return self.buckets[bucket]

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        with self._lock:
            self._asked("get_object")
            held = self._objects(Bucket).get(Key)
        if held is None:
            raise StandInS3Error("NoSuchKey", 404)
        return {"Body": io.BytesIO(held[0]), "ETag": held[1]}

    def put_object(
        self,
        *,
        Bucket: str,
        Key: str,
        Body: bytes,
        IfNoneMatch: str | None = None,
        IfMatch: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._asked("put_object")
            objects = self._objects(Bucket)
            held = objects.get(Key)
            if IfNoneMatch == "*" and held is not None:
                raise StandInS3Error("PreconditionFailed", 412)
            if IfMatch is not None:
                if held is None:
                    raise StandInS3Error("NoSuchKey", 404)
                if held[1] != IfMatch:
                    raise StandInS3Error("PreconditionFailed", 412)
            etag = f'"{hashlib.md5(bytes(Body), usedforsecurity=False).hexdigest()}"'
            objects[Key] = (bytes(Body), etag)
        return {"ETag": etag}

    def delete_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        with self._lock:
            self._objects(Bucket).pop(Key, None)
        return {}

    def list_objects_v2(
        self,
        *,
        Bucket: str,
        Prefix: str = "",
        StartAfter: str | None = None,
        Delimiter: str | None = None,
        MaxKeys: int = 1000,
        ContinuationToken: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._asked("list_objects_v2")
            keys = sorted(
                (key for key in self._objects(Bucket) if key.startswith(Prefix)),
                key=lambda key: key.encode("utf-8"),
            )
        entries: list[tuple[str, str]] = []
        for key in keys:
            if StartAfter is not None and key.encode("utf-8") <= StartAfter.encode("utf-8"):
                continue
            rest = key[len(Prefix) :]
            if Delimiter and Delimiter in rest:
                rolled = ("CommonPrefixes", Prefix + rest.split(Delimiter, 1)[0] + Delimiter)
                if rolled not in entries:
                    entries.append(rolled)
            else:
                entries.append(("Contents", key))
        first = int(ContinuationToken) if ContinuationToken is not None else 0
        page = entries[first : first + MaxKeys]
        answer: dict[str, Any] = {
            "Contents": [{"Key": name} for kind, name in page if kind == "Contents"],
            "CommonPrefixes": [{"Prefix": name} for kind, name in page if kind != "Contents"],
            "IsTruncated": first + MaxKeys < len(entries),
        }
        if answer["IsTruncated"]:
            answer["NextContinuationToken"] = str(first + MaxKeys)
        return answer


@pytest.fixture
def stand_in_s3(monkeypatch: pytest.MonkeyPatch) -> StandInS3:
    """Put a stand-in where the S3 adapter looks for its SDK, in any environment.

    ``sentrykit.remote.s3`` takes three things from ``boto3`` and ``botocore``: the factory
    for a client and the two exception types. This hands it :class:`StandInS3` for all three,
    so the adapter's own code runs where the SDK is not installed. A store built with no
    ``client`` gets the stand-in, as one built from an ``s3://`` address does.

    Returns:
        The stand-in, with its buckets and a note of every request made.
    """
    from sentrykit.remote import s3

    stand_in = StandInS3()
    monkeypatch.setattr(
        s3, "_sdk", lambda: s3._Sdk(stand_in.client, StandInS3Error, StandInS3Unreachable)
    )
    return stand_in


@pytest.fixture
def policy_text() -> str:
    """The Cedar policy text every governed test decides against."""
    return POLICY_TEXT


@pytest.fixture
def base_entities() -> tuple[Entity, ...]:
    """The stable half of the entity graph: roles and resources, never principals."""
    return (
        Entity(EntityRef("Role", "support")),
        Entity(EntityRef("Role", "guest")),
        Entity(ORDERS_TOOL),
        Entity(EntityRef("Resource", "tool.ping")),
    )


@pytest.fixture
def policy_engine(policy_text: str, base_entities: tuple[Entity, ...]) -> PolicyEngine:
    """A parsed engine over :data:`POLICY_TEXT`."""
    return PolicyEngine(policy_text, base_entities)


@pytest.fixture
def governor(policy_engine: PolicyEngine) -> Iterator[Governor]:
    """A governor over the fixture policy set, installed as the process default."""
    installed = Governor(policy_engine)
    set_governor(installed)
    yield installed
    set_governor(None)


@pytest.fixture
def entitled_principal() -> Principal:
    """In ``Role::"support"``, so the search/export/ping permits apply. No constraints."""
    return Principal(id="alice", roles=("support",))


@pytest.fixture
def unentitled_principal() -> Principal:
    """In no role any policy mentions, so every action is a default deny."""
    return Principal(id="mallory", roles=("guest",))


@pytest.fixture
def suspended_principal() -> Principal:
    """Entitled by role but caught by the named ``forbid``, so the denial has a policy id."""
    return Principal(id="sam", roles=("support",), attributes={"suspended": True})


@pytest.fixture
def constrained_principal() -> Principal:
    """Entitled, and carrying every constraint shape the filter has to enforce.

    ``tool.search_orders`` gets an allow-set with a default, a pattern with a default, and a
    range with *no* default — the last one so "every supplied argument was rejected and no
    default can complete the call" is reachable. ``tool.export_orders`` gets the required
    argument, kept on a separate action so it does not make every search deny.
    """
    return Principal(
        id="casey",
        roles=("support",),
        constraints={
            'Action::"tool.search_orders"': ConstraintSet(
                arguments={
                    "customer_id": ArgumentConstraint(
                        allow=("c-1", "c-2"),
                        default="c-1",
                        policy="grant-orders-customers",
                    ),
                    "region": ArgumentConstraint(
                        pattern=r"[a-z]{2}-[a-z]+",
                        default="eu-west",
                        policy="grant-orders-region",
                    ),
                    "limit": ArgumentConstraint(
                        minimum=1,
                        maximum=50,
                        policy="grant-orders-limit",
                    ),
                }
            ),
            'Action::"tool.export_orders"': ConstraintSet(
                arguments={
                    "tenant": ArgumentConstraint(required=True, policy="grant-export-tenant"),
                    "fmt": ArgumentConstraint(
                        allow=("csv", "json"),
                        default="csv",
                        policy="grant-export-format",
                    ),
                }
            ),
        },
    )
