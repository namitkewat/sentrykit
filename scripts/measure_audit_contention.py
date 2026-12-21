"""Measure how many records one shared audit log admits, in round trips to its store.

Several instances that share nothing but an object store write one audit chain. Each record
is a conditional write on a name derived from its sequence, so one writer gets a position
and the others chain again on the new tail. That makes the log a single point every record
passes through, and this script measures what follows: how fast the log as a whole moves,
and when a record runs out of attempts and its write is refused.

It measures the algorithm and not a service. Each "instance" is a thread with its own
:class:`~sentrykit.remote.objectstore.ObjectAuditSink` and
:class:`~sentrykit.audit.AuditTrail` over one
:class:`~sentrykit.remote.objectstore.InMemoryObjectStore`, wrapped so that every operation
takes a fixed time, standing in for a round trip. Nothing here touches a network. An instance
records, pauses, and records again: one request at a time, as on a function runtime.

Results are printed in round trips, because that is the unit that carries over to a real
bucket: the figures did not change between a round trip of 15 ms and one of 50 ms.

    pixi run python scripts/measure_audit_contention.py --pause 13 --jitter
    pixi run python scripts/measure_audit_contention.py --each 1 --sizes 8,16,24,32,64

The first is a steady rate: every instance records once per thirteen round trips. The second
is a burst: every instance records once, at the same moment.

Each run ends by reading the log back and verifying it as one chain, and by checking that it
holds exactly the records that were reported as written. A run that fails either prints
``BROKEN`` in the ``chain`` column and the script exits 1.
"""

from __future__ import annotations

import argparse
import random
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass

from sentrykit.audit import AuditTrail, verify_chain
from sentrykit.errors import AuditUnavailable
from sentrykit.masking import Masker
from sentrykit.remote.objectstore import InMemoryObjectStore, ObjectAuditSink, StoredObject
from sentrykit.stores.base import AuditWindow


class PacedStore:
    """The in-memory object store, with a fixed delay before each operation and a count."""

    def __init__(self, round_trip: float) -> None:
        self.inner = InMemoryObjectStore()
        self.round_trip = round_trip
        self.operations = 0
        self._lock = threading.Lock()

    def _pay(self) -> None:
        with self._lock:
            self.operations += 1
        time.sleep(self.round_trip)

    def read(self, name: str) -> StoredObject | None:
        self._pay()
        return self.inner.read(name)

    def write_if_absent(self, name: str, body: bytes) -> bool:
        self._pay()
        return self.inner.write_if_absent(name, body)

    def write_if_unchanged(self, name: str, body: bytes, version: str) -> bool:
        self._pay()
        return self.inner.write_if_unchanged(name, body, version)

    def list_names(self, prefix: str, *, after: str | None = None) -> Iterator[str]:
        self._pay()
        return self.inner.list_names(prefix, after=after)

    def list_prefixes(self, prefix: str) -> Iterator[str]:
        self._pay()
        return self.inner.list_prefixes(prefix)


@dataclass(frozen=True)
class Outcome:
    """What one run of ``instances`` writers did."""

    instances: int
    attempted: int
    landed: int
    refused: int
    chain_ok: bool
    operations_per_record: float
    median_round_trips: float
    worst_round_trips: float
    round_trips_per_record: float

    def row(self) -> str:
        share = 100 * self.refused / self.attempted
        return (
            f"{self.instances:>9} {self.attempted:>9} {self.landed:>6} {self.refused:>7} "
            f"{share:>6.1f}% {'ok' if self.chain_ok else 'BROKEN':>6} "
            f"{self.operations_per_record:>8.1f} {self.median_round_trips:>10.1f} "
            f"{self.worst_round_trips:>9.1f} {self.round_trips_per_record:>11.2f}"
        )


HEADER = (
    "instances attempted landed refused   share  chain  ops/rec  median_rt  worst_rt  rt_per_rec"
)


def run(instances: int, each: int, pause: float, round_trip: float, jitter: bool) -> Outcome:
    """Run ``instances`` writers, ``each`` records apiece, and report what happened."""
    store = PacedStore(round_trip)
    trails = [
        AuditTrail(ObjectAuditSink(store), masker=Masker(key=b"measure"), strict=True)
        for _ in range(instances)
    ]
    gate = threading.Barrier(instances)
    landed: list[float] = []
    refused: list[int] = []
    lock = threading.Lock()

    def work(trail: AuditTrail, label: int) -> None:
        gate.wait(timeout=120)
        if jitter and pause:
            time.sleep(random.uniform(0.0, pause))  # noqa: S311 - spreading load, not a secret
        for index in range(each):
            began = time.perf_counter()
            try:
                trail.record_unauthenticated(
                    action='Action::"tool.search"', callable_name=f"m.{label}.{index}"
                )
            except AuditUnavailable:
                with lock:
                    refused.append(label)
            else:
                with lock:
                    landed.append(time.perf_counter() - began)
            if pause:
                time.sleep(random.uniform(0.0, 2 * pause) if jitter else pause)  # noqa: S311

    threads = [threading.Thread(target=work, args=(t, n)) for n, t in enumerate(trails)]
    began = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - began

    records = list(ObjectAuditSink(store.inner).query(AuditWindow()))
    chain_ok = verify_chain(records, whole=True).ok and len(records) == len(landed)
    landed.sort()
    count = max(1, len(landed))
    return Outcome(
        instances=instances,
        attempted=instances * each,
        landed=len(landed),
        refused=len(refused),
        chain_ok=chain_ok,
        operations_per_record=store.operations / count,
        median_round_trips=landed[len(landed) // 2] / round_trip if landed else float("nan"),
        worst_round_trips=landed[-1] / round_trip if landed else float("nan"),
        round_trips_per_record=elapsed / (count * round_trip),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n", 1)[0])
    parser.add_argument("--round-trip", type=float, default=0.015, help="seconds per operation")
    parser.add_argument(
        "--pause", type=float, default=0.0, help="round trips an instance waits between records"
    )
    parser.add_argument("--each", type=int, default=12, help="records per instance")
    parser.add_argument("--sizes", default="1,2,4,8,16,32", help="numbers of instances to run")
    parser.add_argument(
        "--jitter", action="store_true", help="randomise the start and each pause around --pause"
    )
    parser.add_argument("--repeat", type=int, default=1, help="runs per size")
    args = parser.parse_args()

    print(
        f"round trip {args.round_trip * 1000:.0f} ms, pause {args.pause:g} round trips"
        f"{' (jittered)' if args.jitter else ''}, {args.each} record(s) per instance"
    )
    print(HEADER)
    broken = False
    for size in (int(value) for value in args.sizes.split(",")):
        for _ in range(args.repeat):
            pause = args.pause * args.round_trip
            outcome = run(size, args.each, pause, args.round_trip, args.jitter)
            broken = broken or not outcome.chain_ok
            print(outcome.row(), flush=True)
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
