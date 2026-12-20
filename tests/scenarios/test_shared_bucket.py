"""Two instances that share nothing but a bucket.

The deployment the object-storage backend exists for: several copies of one application, on
machines or in function instances that share no disk and do not know about each other, each
wired by the same three lines.

```python
install(policy_source="file://./policies",
        grant_store="s3://bucket/prefix",
        audit_sink="s3://bucket/prefix")
```

Here two governors are built that way against an S3 emulator in this process. Each has its
own ``boto3`` clients, its own idea of where the audit log ends and no cache, and the same
protected function is pinned to each, as it would be loaded into each instance. What the
scenarios hold them to is what an operator relies on: a grant made through one is in force on
the other's next request, a revocation likewise, and whatever both of them record ends up as
one audit log that verifies as a single chain with nothing missing.

The emulator stands in for S3. It shows that the instances cooperate through the interface;
it does not show that S3 implements the interface, which only a real bucket can.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("boto3")
pytest.importorskip("moto")

from sentrykit import audit
from sentrykit.audit import AuthzAuditRecord, verify_chain
from sentrykit.cedar import Entity, EntityRef
from sentrykit.context import Principal, establish
from sentrykit.decorator import protect
from sentrykit.engine import Governor, install
from sentrykit.errors import AuthzDenied, NoContext
from sentrykit.registry import build_audit_sink
from sentrykit.remote.s3 import S3AuditSink, S3GrantStore
from sentrykit.stores.base import AuditWindow, GrantSpec

pytestmark = pytest.mark.scenario

BUCKET = "sentrykit-two-instances"
ADDRESS = f"s3://{BUCKET}/desk"

DESK = EntityRef("Resource", "desk")
WORLD = (Entity(EntityRef("Role", "support")), Entity(DESK))
ADMIN = Principal(id="root", roles=("admin",))

POLICY = """
@id("support-may-search")
permit (
  principal in Role::"support",
  action == Action::"orders.search",
  resource == Resource::"desk"
);
"""


def search_orders(query: str = "") -> dict[str, object]:
    """The side effect being governed: the same function, loaded into each instance."""
    return {"query": query, "orders": ["o-1", "o-2"]}


@dataclass
class Instance:
    """One copy of the application: a governor of its own, and the function pinned to it."""

    governor: Governor
    search: Callable[..., dict[str, object]]

    def request(self, who: str, query: str) -> dict[str, object]:
        """Serve one request the way a framework boundary does.

        The caller is looked up in the grant store, which is the read every request pays,
        and the protected function is called as them. A caller the store has never heard of
        is nobody, and the call is refused for having no principal.
        """
        store = self.governor.grants
        assert store is not None
        principal = store.get_principal(who)
        if principal is None:
            return self.search(query=query)
        with establish(principal, channel="http"):
            return self.search(query=query)

    def grant(self, who: str, role: str) -> str:
        """Grant a role through this instance, on the record, and return the grant's id."""
        store, trail = self.governor.grants, self.governor.audit
        assert store is not None and trail is not None
        record = store.grant(GrantSpec(principal=EntityRef("User", who), kind="role", subject=role))
        trail.record_mutation(record.as_record(), actor=ADMIN, outcome="granted")
        return record.id

    def revoke(self, grant_id: str) -> None:
        """Revoke a grant through this instance, on the record."""
        store, trail = self.governor.grants, self.governor.audit
        assert store is not None and trail is not None
        record = store.revoke(grant_id, revoked_by="root")
        trail.record_mutation(record.as_record(), actor=ADMIN, outcome="revoked")


@pytest.fixture
def instances(
    emulated_s3: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Instance, Instance]:
    """Two instances wired by the same three lines, against one empty bucket."""
    emulated_s3.bucket(BUCKET)
    (tmp_path / "desk.cedar").write_text(POLICY, encoding="utf-8")
    # The pause before a record is chained again is a few milliseconds of real time. It
    # changes nothing these scenarios assert, so it is skipped.
    monkeypatch.setattr(audit, "_pause_before_rechaining", lambda: None)

    def start() -> Instance:
        governor = install(
            policy_source=f"file://{tmp_path.as_posix()}",
            entities=WORLD,
            grant_store=ADDRESS,
            audit_sink=ADDRESS,
        )
        pinned = protect(action="orders.search", resource=DESK, governor=governor)(search_orders)
        return Instance(governor, pinned)

    return start(), start()


def log() -> list[AuthzAuditRecord]:
    """The whole audit log, read by something that was never either instance."""
    reader = build_audit_sink(ADDRESS)
    assert reader is not None
    return list(reader.query(AuditWindow()))


def test_each_instance_was_built_from_the_address_and_shares_no_object_with_the_other(
    instances: tuple[Instance, Instance],
) -> None:
    one, other = instances

    for instance in instances:
        assert isinstance(instance.governor.grants, S3GrantStore)
        assert instance.governor.audit is not None
        assert isinstance(instance.governor.audit.sink, S3AuditSink)
    assert one.governor is not other.governor
    assert one.governor.grants is not other.governor.grants
    assert one.governor.audit is not other.governor.audit
    assert one.governor.grants.store is not other.governor.grants.store  # type: ignore[union-attr]


def test_a_grant_made_through_one_instance_is_in_force_on_the_others_next_request(
    instances: tuple[Instance, Instance],
) -> None:
    one, other = instances
    with pytest.raises(NoContext):
        other.request("ana", "before")

    one.grant("ana", "support")

    assert other.request("ana", "after")["orders"] == ["o-1", "o-2"]
    assert one.request("ana", "after")["orders"] == ["o-1", "o-2"]


def test_a_revocation_made_through_one_instance_stops_the_others_next_request(
    instances: tuple[Instance, Instance],
) -> None:
    one, other = instances
    grant_id = one.grant("ana", "support")
    assert other.request("ana", "while granted")
    assert one.request("ana", "while granted")

    other.revoke(grant_id)

    # No cache: the very next request on the instance that did not make the revocation.
    with pytest.raises(AuthzDenied):
        one.request("ana", "after the revocation")
    with pytest.raises(AuthzDenied):
        other.request("ana", "after the revocation")
    # A revoked grant can be granted again, from either side.
    one.grant("ana", "support")
    assert other.request("ana", "granted again")


def test_decisions_recorded_by_both_instances_in_turn_are_one_chain(
    instances: tuple[Instance, Instance],
) -> None:
    one, other = instances
    one.grant("ana", "support")
    other.grant("cy", "intern")
    asked: list[str] = []

    for turn, instance in enumerate((one, other, other, one, other, one, one, other)):
        query = f"turn-{turn}"
        asked.append(query)
        if turn % 3 == 2:
            with pytest.raises(AuthzDenied):
                instance.request("cy", query)
        else:
            instance.request("ana", query)

    records = log()
    assert [record.sequence for record in records] == list(range(10))
    assert [(record.kind, record.outcome) for record in records] == [
        ("mutation", "granted"),
        ("mutation", "granted"),
        ("decision", "allowed"),
        ("decision", "allowed"),
        ("decision", "denied"),
        ("decision", "allowed"),
        ("decision", "allowed"),
        ("decision", "denied"),
        ("decision", "allowed"),
        ("decision", "allowed"),
    ]
    assert [record.proposed["query"] for record in records[2:]] == asked
    verdict = verify_chain(records, whole=True)
    assert verdict.ok, verdict.reason
    assert all(record.dropped_since_last_write == 0 for record in records)


def test_decisions_recorded_by_both_instances_at_once_are_one_chain_with_every_record(
    instances: tuple[Instance, Instance],
) -> None:
    one, other = instances
    one.grant("ana", "support")
    other.grant("cy", "intern")
    workers = 4
    each = 8
    start = threading.Barrier(workers)
    failures: list[BaseException] = []

    def serve(instance: Instance, worker: int) -> Callable[[], None]:
        def run() -> None:
            try:
                start.wait(timeout=60)
                for index in range(each):
                    query = f"worker-{worker}-request-{index}"
                    if index % 4 == 3:
                        with pytest.raises(AuthzDenied):
                            instance.request("cy", query)
                    else:
                        instance.request("ana", query)
            except BaseException as raised:
                failures.append(raised)

        return run

    threads = [
        threading.Thread(target=serve(instances[worker % 2], worker)) for worker in range(workers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert failures == []
    records = log()
    decisions = [record for record in records if record.kind == "decision"]
    expected = {
        f"worker-{worker}-request-{index}" for worker in range(workers) for index in range(each)
    }
    # Every decision either instance made is in the log exactly once...
    assert sorted(record.proposed["query"] for record in decisions) == sorted(expected)
    assert len(records) == 2 + workers * each
    assert sum(record.outcome == "denied" for record in decisions) == workers * each // 4
    # ...and the log is one chain: no fork, no gap, no record lost to a collision.
    assert [record.sequence for record in records] == list(range(len(records)))
    verdict = verify_chain(records, whole=True)
    assert verdict.ok, verdict.reason
    assert all(record.dropped_since_last_write == 0 for record in records)


def test_an_instance_started_later_picks_the_log_up_where_the_others_left_it(
    instances: tuple[Instance, Instance], tmp_path: Path
) -> None:
    one, other = instances
    one.grant("ana", "support")
    one.request("ana", "first")
    other.request("ana", "second")

    late = install(
        policy_source=f"file://{tmp_path.as_posix()}",
        entities=WORLD,
        grant_store=ADDRESS,
        audit_sink=ADDRESS,
    )
    third = Instance(
        late, protect(action="orders.search", resource=DESK, governor=late)(search_orders)
    )
    third.request("ana", "third")
    one.request("ana", "fourth")

    records = log()
    assert [record.proposed.get("query") for record in records[1:]] == [
        "first",
        "second",
        "third",
        "fourth",
    ]
    assert verify_chain(records, whole=True).ok
