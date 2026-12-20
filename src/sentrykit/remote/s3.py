"""Amazon S3 as the object store behind a grant store and an audit sink.

```python
install(policy_source="file://./policies",
        grant_store="s3://my-bucket/sentrykit",
        audit_sink="s3://my-bucket/sentrykit")
```

The address is ``s3://BUCKET/PREFIX``, and both backends take the same one: grants are kept
under ``PREFIX/grants/`` and audit records under ``PREFIX/audit/``. Three options follow a
``?``:

* ``region`` — the bucket's region, when the environment does not already say.
* ``endpoint_url`` — where to send requests instead of to AWS: an emulator, or another
  store that speaks the S3 protocol and honours both conditional writes.
* ``cache`` — for the grant store only, how many seconds a principal's grants may be
  answered from a copy. Left out, every request reads the bucket.

**Credentials are never read from the address.** They come from ``boto3``'s own chain — the
environment, the shared configuration files, the role of the instance or the function — and
an address that carries any is refused without being repeated in the error.

The bucket has to be a general purpose bucket: the audit log is found and read back in the
order names are listed, and a directory bucket does not list in order.

This module is the only one in sentrykit that imports ``boto3``, and it imports it when a
store is built and not before. Importing the module, or having it registered, needs nothing
installed; building a store without ``boto3`` raises a
:class:`~sentrykit.errors.ConfigurationError` that says which extra to install.

All the logic is in :mod:`sentrykit.remote.objectstore`. What is here is
:class:`S3ObjectStore`, which performs that module's five operations with five S3 requests,
and two thin classes that put the grant store and the audit sink over it.
"""

from __future__ import annotations

import random
import re
import time
from collections.abc import Callable, Iterator, Mapping
from typing import Any, Final, Literal, NamedTuple

from sentrykit.errors import ConfigurationError
from sentrykit.registry import DSN, register_audit_sink, register_grant_store
from sentrykit.remote.objectstore import (
    ObjectAuditSink,
    ObjectGrantStore,
    ObjectStoreError,
    StoredObject,
)

__all__ = ["S3AuditSink", "S3GrantStore", "S3ObjectStore"]

_CONFLICT_ATTEMPTS: Final = 5
"""How many times one request is sent while S3 keeps answering 409 to it.

S3 answers a conditional write with ``409 ConditionalRequestConflict`` when another request
for the same name is still in flight, and documents that the request may be sent again. It
says nothing yet about who wrote, so it is neither of the two answers a conditional write
has; after this many it is reported as a failure of the store.
"""

_CONFLICT_PAUSE: Final = 0.05
"""The longest pause, in seconds, before a request answered with 409 is sent again."""

_BUCKET: Final = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_GRANT_OPTIONS: Final = frozenset({"region", "endpoint_url", "cache"})
_SINK_OPTIONS: Final = frozenset({"region", "endpoint_url", "on_error"})

_Outcome = Literal["done", "refused", "absent"]


class _Sdk(NamedTuple):
    """The three things this module takes from ``boto3`` and ``botocore``."""

    client: Callable[..., Any]
    answered_with_an_error: type[Exception]
    never_answered: type[Exception]


def _sdk() -> _Sdk:
    """Import the SDK, the first time a store is built.

    Raises:
        ConfigurationError: If ``boto3`` is not installed.
    """
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as exc:
        raise ConfigurationError(
            "the s3:// backend needs boto3, which is not installed; install it with the "
            "s3 extra: pip install 'sentrykit[s3]'"
        ) from exc
    return _Sdk(boto3.client, ClientError, BotoCoreError)


def _pause_before_resending() -> None:
    """Wait a short, random moment before sending again a request S3 answered with 409."""
    # Jitter between two requests in flight, and nothing an attacker gains by predicting.
    time.sleep(random.uniform(0.0, _CONFLICT_PAUSE))  # noqa: S311


class S3ObjectStore:
    """The object-store operations, performed against one S3 bucket.

    * a read is ``GetObject``, and an object's version is its ``ETag``;
    * a write only if absent is ``PutObject`` with ``If-None-Match: *``;
    * a write only if unchanged is ``PutObject`` with ``If-Match`` on that ``ETag``;
    * both listings are ``ListObjectsV2``, followed page by page as they are consumed.

    A ``412 Precondition Failed`` is the store saying no to a conditional write, and is
    returned as ``False``. A ``NoSuchKey`` is an absent object on a read and a refused write
    on a write-if-unchanged. A ``409 ConditionalRequestConflict`` is sent again a few times.
    Everything else — a missing bucket, a refused credential, a timeout — is raised as
    :class:`~sentrykit.remote.objectstore.ObjectStoreError`.

    Each call blocks until S3 answers. The timeouts and the retries of transient failures
    are the client's: pass a ``client`` built with the ``botocore`` configuration the
    deployment wants.

    Args:
        bucket: The bucket's name.
        client: A ``boto3`` S3 client to use. Left out, one is built from ``boto3``'s own
            credential chain. It is typed as ``object`` because ``boto3`` builds its clients
            at runtime and publishes no type for them.
        region: The region for a client built here. Ignored when ``client`` is given.
        endpoint_url: Where a client built here sends requests instead of to AWS. Ignored
            when ``client`` is given.
        page_size: The most names to ask for in one listing request. Left out, S3 decides,
            which is a thousand.

    Raises:
        ConfigurationError: If ``boto3`` is not installed, the bucket is not named, the page
            size is not a positive number, or a client could not be built.
    """

    __slots__ = ("_bucket", "_client", "_page_size", "_sdk")

    def __init__(
        self,
        bucket: str,
        client: object | None = None,
        *,
        region: str | None = None,
        endpoint_url: str | None = None,
        page_size: int | None = None,
    ) -> None:
        if not bucket.strip():
            raise ConfigurationError("an S3 object store needs the name of a bucket")
        if page_size is not None and (isinstance(page_size, bool) or page_size < 1):
            raise ConfigurationError(
                f"an S3 object store needs a page size of one or more, not {page_size!r}"
            )
        self._sdk = _sdk()
        self._bucket = bucket
        self._page_size = page_size
        if client is None:
            try:
                client = self._sdk.client("s3", region_name=region, endpoint_url=endpoint_url)
            except (self._sdk.never_answered, ValueError) as exc:
                raise ConfigurationError(f"an S3 client could not be built: {exc}") from exc
        # ``Any`` because boto3 generates the client's methods at runtime and ships no type
        # for them; every call on it is made in :meth:`_request`.
        self._client: Any = client

    @property
    def bucket(self) -> str:
        """The bucket this store reads and writes."""
        return self._bucket

    def read(self, name: str) -> StoredObject | None:
        """Read one object with ``GetObject``, or ``None`` when S3 has no such key."""
        outcome, response = self._request("read", name, "get_object", {"Key": name})
        if outcome == "absent":
            return None
        if outcome != "done":
            raise ObjectStoreError("read", name, "S3 answered a read with a failed precondition")
        version = response.get("ETag")
        if not isinstance(version, str) or not version:
            raise ObjectStoreError("read", name, "S3 returned the object without an ETag")
        try:
            body = response["Body"].read()
        except (self._sdk.never_answered, OSError, KeyError) as exc:
            raise ObjectStoreError("read", name, str(exc) or repr(exc)) from exc
        return StoredObject(body=bytes(body), version=version)

    def write_if_absent(self, name: str, body: bytes) -> bool:
        """Create an object with ``PutObject`` and ``If-None-Match: *``.

        Returns:
            Whether S3 wrote it. ``False`` is S3's ``412``: the key exists.
        """
        outcome, _ = self._request(
            "write", name, "put_object", {"Key": name, "Body": body, "IfNoneMatch": "*"}
        )
        if outcome == "absent":
            raise ObjectStoreError("write", name, "S3 answered a write with no such key")
        return outcome == "done"

    def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
        """Replace an object with ``PutObject`` and ``If-Match`` on the ``ETag`` it was read with.

        Returns:
            Whether S3 wrote it. ``False`` is S3's ``412``, or its ``404`` when the object
            has gone.
        """
        outcome, _ = self._request(
            "write", name, "put_object", {"Key": name, "Body": body, "IfMatch": version}
        )
        return outcome == "done"

    def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
        """List the keys under ``prefix`` with ``ListObjectsV2``, a page at a time.

        The first request is made when the first name is asked for.
        """
        arguments: dict[str, object] = {"Prefix": prefix}
        if after is not None:
            arguments["StartAfter"] = after
        return self._listed(prefix, arguments, "Contents", "Key")

    def list_prefixes(self, prefix: str) -> Iterator[str]:
        """List the prefixes one level below ``prefix``: ``ListObjectsV2`` with a delimiter."""
        return self._listed(
            prefix, {"Prefix": prefix, "Delimiter": "/"}, "CommonPrefixes", "Prefix"
        )

    # --- internals ------------------------------------------------------------------------

    def _listed(
        self, prefix: str, arguments: Mapping[str, object], group: str, field: str
    ) -> Iterator[str]:
        """Follow one listing to its end, yielding ``field`` of each entry under ``group``."""
        token: str | None = None
        while True:
            page = dict(arguments)
            if self._page_size is not None:
                page["MaxKeys"] = self._page_size
            if token is not None:
                page["ContinuationToken"] = token
            outcome, response = self._request("list", prefix, "list_objects_v2", page)
            if outcome != "done":
                raise ObjectStoreError("list", prefix, "S3 did not answer the listing")
            for entry in response.get(group) or ():
                yield str(entry[field])
            if not response.get("IsTruncated"):
                return
            token = response.get("NextContinuationToken")
            if not token:
                raise ObjectStoreError(
                    "list", prefix, "S3 cut the listing short and gave nothing to continue from"
                )

    def _request(
        self, operation: str, name: str, method: str, arguments: Mapping[str, object]
    ) -> tuple[_Outcome, Mapping[str, Any]]:
        """Send one request and read S3's answer as one of the three a caller acts on.

        Returns:
            ``done`` with the response; ``refused`` when a precondition failed; ``absent``
            when S3 has no such key.

        Raises:
            ObjectStoreError: For every other answer, for no answer, and for a request S3
                kept answering with 409.
        """
        for attempt in range(_CONFLICT_ATTEMPTS):
            if attempt:
                _pause_before_resending()
            try:
                response = getattr(self._client, method)(Bucket=self._bucket, **arguments)
            except self._sdk.answered_with_an_error as exc:
                answer = getattr(exc, "response", None) or {}
                error = answer.get("Error") or {}
                code = str(error.get("Code") or "")
                status = (answer.get("ResponseMetadata") or {}).get("HTTPStatusCode")
                if code == "PreconditionFailed" or status == 412:
                    return "refused", {}
                # By code and not by status: a missing *bucket* is also a 404, and it is a
                # failure, not an absent object.
                if code == "NoSuchKey":
                    return "absent", {}
                if code == "ConditionalRequestConflict":
                    continue
                raise ObjectStoreError(
                    operation, name, f"{code or status}: {error.get('Message') or exc}"
                ) from exc
            except self._sdk.never_answered as exc:
                raise ObjectStoreError(operation, name, str(exc) or repr(exc)) from exc
            return "done", response
        raise ObjectStoreError(
            operation,
            name,
            f"S3 answered 409 ConditionalRequestConflict to each of {_CONFLICT_ATTEMPTS} attempts",
        )


@register_grant_store("s3")
class S3GrantStore(ObjectGrantStore):
    """Grants in an S3 bucket, one object per principal, for instances that share no disk.

    :class:`~sentrykit.remote.objectstore.ObjectGrantStore` over an
    :class:`S3ObjectStore`; see there for what a request, a grant and a revocation cost and
    for what ``cache_seconds`` delays. The grants are kept under ``<prefix>/grants/``.

    Args:
        bucket: The bucket's name.
        prefix: The prefix shared with the audit sink. May be empty.
        client: A ``boto3`` S3 client to use, in place of one built from the default chain.
        region: The region for a client built here.
        endpoint_url: Where a client built here sends requests instead of to AWS.
        cache_seconds: How long a principal's grants may be answered from a copy. Zero, the
            default, reads the bucket on every request.
        name: Short name for this store, used for audit provenance and error messages.
        clock: Reads a monotonic time in seconds, for the cache's lifetime.

    Raises:
        ConfigurationError: If ``boto3`` is not installed, the bucket is not named, a client
            could not be built, or ``cache_seconds`` is negative.
    """

    __slots__ = ()

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        *,
        client: object | None = None,
        region: str | None = None,
        endpoint_url: str | None = None,
        cache_seconds: float = 0,
        name: str = "s3",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(
            S3ObjectStore(bucket, client, region=region, endpoint_url=endpoint_url),
            prefix=_under(prefix, "grants"),
            name=name,
            cache_seconds=cache_seconds,
            clock=clock,
        )

    @classmethod
    def from_dsn(cls, dsn: DSN) -> S3GrantStore:
        """Build from ``s3://BUCKET/PREFIX?region=…&endpoint_url=…&cache=SECONDS``.

        Args:
            dsn: The parsed address.

        Returns:
            The store.

        Raises:
            ConfigurationError: If the address carries credentials, names no bucket, has an
                option this store does not take or a ``cache`` that is not a number of
                seconds, or if ``boto3`` is not installed.
        """
        bucket, prefix, region, endpoint_url = _address(dsn, _GRANT_OPTIONS)
        return cls(
            bucket,
            prefix,
            region=region,
            endpoint_url=endpoint_url,
            cache_seconds=_cache_option(dsn),
            name=dsn.scheme,
        )


@register_audit_sink("s3")
class S3AuditSink(ObjectAuditSink):
    """An audit log in an S3 bucket, one object per record, written by any number of instances.

    :class:`~sentrykit.remote.objectstore.ObjectAuditSink` over an :class:`S3ObjectStore`;
    see there for how several writers keep one chain and what a record costs. The records
    are kept under ``<prefix>/audit/``, a thousand to a prefix.

    The chain shows a record that was altered or removed from the middle. It cannot show
    one removed from the end, so the bucket has to refuse that: deny ``s3:DeleteObject`` on
    the audit prefix, and use S3 Object Lock where the log must outlast its administrators.

    Args:
        bucket: The bucket's name.
        prefix: The prefix shared with the grant store. May be empty.
        client: A ``boto3`` S3 client to use, in place of one built from the default chain.
        region: The region for a client built here.
        endpoint_url: Where a client built here sends requests instead of to AWS.
        name: Short name for this sink, used in error reporting.

    Raises:
        ConfigurationError: If ``boto3`` is not installed, the bucket is not named, or a
            client could not be built.
    """

    __slots__ = ()

    def __init__(
        self,
        bucket: str,
        prefix: str = "",
        *,
        client: object | None = None,
        region: str | None = None,
        endpoint_url: str | None = None,
        name: str = "s3",
    ) -> None:
        super().__init__(
            S3ObjectStore(bucket, client, region=region, endpoint_url=endpoint_url),
            prefix=_under(prefix, "audit"),
            name=name,
        )

    @classmethod
    def from_dsn(cls, dsn: DSN) -> S3AuditSink:
        """Build from ``s3://BUCKET/PREFIX?region=…&endpoint_url=…``.

        ``on_error`` is accepted and left to the fan-out it configures when this sink is the
        first of several.

        Args:
            dsn: The parsed address.

        Returns:
            The sink.

        Raises:
            ConfigurationError: If the address carries credentials, names no bucket or has
                an option this sink does not take, or if ``boto3`` is not installed.
        """
        bucket, prefix, region, endpoint_url = _address(dsn, _SINK_OPTIONS)
        return cls(bucket, prefix, region=region, endpoint_url=endpoint_url, name=dsn.scheme)


def _under(prefix: str, part: str) -> str:
    """The prefix one backend keeps its objects under, below the one the address names."""
    shared = prefix.strip("/")
    return f"{shared}/{part}/" if shared else f"{part}/"


def _address(dsn: DSN, allowed: frozenset[str]) -> tuple[str, str, str | None, str | None]:
    """Read the bucket, the prefix and the client options out of an ``s3://`` address.

    No error raised here repeats the address or the value of an option: the one mistake this
    function exists to catch is an address with a secret in it, and an error message is
    where that secret would otherwise be copied to a log.

    Returns:
        The bucket, the prefix, the region and the endpoint.

    Raises:
        ConfigurationError: If the address carries credentials, names no usable bucket, or
            has an option that is not in ``allowed``.
    """
    bucket, _, prefix = dsn.target.partition("/")
    if "@" in dsn.target or ":" in bucket:
        raise ConfigurationError(
            "an s3:// address must not carry credentials, and this one has something before "
            "an '@' or a ':' where the bucket's name belongs. It was not used and is not "
            "repeated here. Credentials come from boto3's own chain: the environment, the "
            "shared configuration files, or the role of the instance or function"
        )
    if not _BUCKET.fullmatch(bucket):
        raise ConfigurationError(
            "an s3:// address names its bucket first, as s3://BUCKET/PREFIX, and this one "
            "does not name a bucket S3 would accept"
        )
    unknown = sorted(set(dsn.options) - allowed)
    if unknown:
        raise ConfigurationError(
            f"the s3:// address for bucket {bucket!r} has the option(s) {', '.join(unknown)}, "
            f"which this backend does not take; it takes {', '.join(sorted(allowed))}"
        )
    endpoint_url = dsn.option("endpoint_url") or None
    if endpoint_url is not None and (
        "@" in endpoint_url or not endpoint_url.startswith(("http://", "https://"))
    ):
        raise ConfigurationError(
            f"the s3:// address for bucket {bucket!r} has an endpoint_url that is not a plain "
            "http:// or https:// address; one that carries credentials is not used"
        )
    return bucket, prefix, dsn.option("region") or None, endpoint_url


def _cache_option(dsn: DSN) -> float:
    """Read ``?cache=`` as a number of seconds, defaulting to none.

    Raises:
        ConfigurationError: If it is not a number of zero or more.
    """
    raw = dsn.option("cache")
    if raw is None or not raw.strip():
        return 0.0
    try:
        seconds = float(raw)
    except ValueError:
        seconds = -1.0
    if not 0 <= seconds < float("inf"):
        raise ConfigurationError(
            "the option 'cache' of an s3:// address is a number of seconds, zero or more"
        )
    return seconds
