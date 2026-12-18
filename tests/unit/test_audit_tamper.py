"""What the hash chain detects, what it does not, and what the JSONL sink survives.

One matrix, so the claim in the docs can be read off the test names. Every tampering a reader
would try is here with its verdict — including the two the chain cannot see on its own, which
are asserted as *undetected* on purpose: a limit that is only written down drifts, and one
that is pinned by a test has to be changed deliberately.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from sentrykit.audit import GENESIS_HASH, AuditTrail, AuthzAuditRecord, verify_chain
from sentrykit.cedar import EntityRef, PolicyEngine
from sentrykit.config import Settings
from sentrykit.context import Principal
from sentrykit.engine import ArgumentSpec, Governor
from sentrykit.errors import ConfigurationError
from sentrykit.masking import Masker
from sentrykit.stores.jsonl import JsonlAuditSink

ACTION = EntityRef("Action", "desk.act")
PERMIT_ALL = '@id("anyone") permit (principal, action, resource);'


def act(n: int = 0, q: str = "") -> dict[str, object]:
    return {"n": n}


SPEC = ArgumentSpec.from_callable(act)


def _governor(sink: JsonlAuditSink) -> Governor:
    settings = Settings()
    return Governor(
        PolicyEngine(PERMIT_ALL),
        settings,
        audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
    )


def _write(path: Path, count: int, *, who: str = "alice") -> None:
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink)
        for n in range(count):
            governor.plan(SPEC, principal=Principal(id=who), action=ACTION, proposed={"n": n})


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines(keepends=True)


def _rewrite(path: Path, lines: list[str]) -> None:
    path.write_text("".join(lines), encoding="utf-8", newline="")


def _verify(path: Path):
    with JsonlAuditSink(path) as sink:
        return sink.verify()


@pytest.fixture
def log(tmp_path: Path) -> Path:
    path = tmp_path / "audit.jsonl"
    _write(path, 6)
    return path


# --- detected --------------------------------------------------------------------------


def test_an_untouched_log_verifies(log: Path) -> None:
    assert _verify(log).ok is True


def test_an_edited_record_is_detected_at_that_record(log: Path) -> None:
    lines = _lines(log)
    record = json.loads(lines[3])
    record["decision"] = "deny"
    lines[3] = json.dumps(record, separators=(",", ":")) + "\n"
    _rewrite(log, lines)

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 3


@pytest.mark.parametrize("removed", [1, 2, 5])
def test_records_deleted_from_the_start_of_the_log_are_detected(log: Path, removed: int) -> None:
    _rewrite(log, _lines(log)[removed:])

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == removed
    assert "begin" in (verdict.reason or "")


def test_a_record_deleted_from_the_middle_is_detected(log: Path) -> None:
    lines = _lines(log)
    del lines[2]
    _rewrite(log, lines)

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 3


def test_two_records_swapped_are_detected(log: Path) -> None:
    lines = _lines(log)
    lines[2], lines[3] = lines[3], lines[2]
    _rewrite(log, lines)

    assert _verify(log).ok is False


def test_a_duplicated_record_is_detected(log: Path) -> None:
    lines = _lines(log)
    lines.insert(3, lines[2])
    _rewrite(log, lines)

    assert _verify(log).ok is False


def test_a_suffix_spliced_in_from_another_log_is_detected(log: Path, tmp_path: Path) -> None:
    other = tmp_path / "other.jsonl"
    _write(other, 6, who="mallory")
    _rewrite(log, _lines(log)[:3] + _lines(other)[3:])

    verdict = _verify(log)

    assert verdict.ok is False
    assert verdict.broken_at == 3


def test_a_record_with_its_hash_removed_is_detected(log: Path) -> None:
    lines = _lines(log)
    record = json.loads(lines[0])
    record["record_hash"] = ""
    lines[0] = json.dumps(record, separators=(",", ":")) + "\n"
    _rewrite(log, lines)

    assert _verify(log).ok is False


# --- a window is not a log --------------------------------------------------------------


def test_a_window_over_a_longer_log_still_verifies_on_its_own_links(log: Path) -> None:
    with JsonlAuditSink(log) as sink:
        records = [AuthzAuditRecord.model_validate_json(line) for line in _lines(log)]
        assert sink.verify().ok

    assert verify_chain(records[2:]).ok is True


def test_the_same_run_read_as_a_whole_log_is_missing_its_beginning(log: Path) -> None:
    records = [AuthzAuditRecord.model_validate_json(line) for line in _lines(log)]

    verdict = verify_chain(records[2:], whole=True)

    assert verdict.ok is False
    assert verdict.broken_at == 2


def test_a_whole_log_must_begin_at_the_genesis_hash_as_well_as_at_sequence_zero(
    log: Path,
) -> None:
    records = [AuthzAuditRecord.model_validate_json(line) for line in _lines(log)]
    forged = records[0].model_copy(update={"prev_hash": "f" * 64})
    forged = forged.model_copy(update={"record_hash": forged.compute_hash()})

    verdict = verify_chain([forged], whole=True)

    assert records[0].prev_hash == GENESIS_HASH
    assert verdict.ok is False


def test_an_empty_whole_log_is_intact_by_definition() -> None:
    assert verify_chain((), whole=True).ok is True


# --- not detected by the chain alone, and pinned as such ---------------------------------


def test_records_removed_from_the_end_are_not_detected_by_the_chain_alone(log: Path) -> None:
    # The chain binds each record to its predecessor, so nothing in what remains says there
    # was once more. Only something held outside the log — a retained tail hash, write-once
    # storage — can. If this ever starts failing, the docs' statement of the limit is stale.
    _rewrite(log, _lines(log)[:3])

    assert _verify(log).ok is True


def test_a_log_rewritten_from_scratch_by_someone_who_can_write_it_is_not_detected(
    log: Path, tmp_path: Path
) -> None:
    forged = tmp_path / "forged.jsonl"
    _write(forged, 2, who="mallory")
    _rewrite(log, _lines(forged))

    assert _verify(log).ok is True


# --- more than one writer ----------------------------------------------------------------


def test_two_sinks_appending_to_one_file_share_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as first, JsonlAuditSink(path) as second:
        one, two = _governor(first), _governor(second)
        for n in range(10):
            one.plan(SPEC, principal=Principal(id="a"), action=ACTION, proposed={"n": n})
            two.plan(SPEC, principal=Principal(id="b"), action=ACTION, proposed={"n": n})

    records = [json.loads(line) for line in _lines(path)]
    assert [record["sequence"] for record in records] == list(range(20))
    assert _verify(path).ok is True


def test_threads_writing_through_two_sinks_share_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as first, JsonlAuditSink(path) as second:
        governors = [_governor(first), _governor(second)]

        def work(index: int) -> None:
            for n in range(25):
                governors[index % 2].plan(
                    SPEC, principal=Principal(id=f"t{index}"), action=ACTION, proposed={"n": n}
                )

        threads = [threading.Thread(target=work, args=(index,)) for index in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    assert len(_lines(path)) == 150
    assert _verify(path).ok is True


_WORKER = textwrap.dedent(
    """
    import logging, sys
    from sentrykit.audit import AuditTrail
    from sentrykit.cedar import EntityRef, PolicyEngine
    from sentrykit.config import Settings
    from sentrykit.context import Principal
    from sentrykit.engine import ArgumentSpec, Governor
    from sentrykit.masking import Masker
    from sentrykit.stores.jsonl import JsonlAuditSink

    logging.disable(logging.CRITICAL)

    def act(n: int = 0, q: str = "") -> dict:
        return {}

    path, who, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
    settings = Settings()
    with JsonlAuditSink(path) as sink:
        governor = Governor(
            PolicyEngine("permit (principal, action, resource);"),
            settings,
            audit=AuditTrail(sink, masker=Masker.from_settings(settings)),
        )
        spec = ArgumentSpec.from_callable(act)
        for n in range(count):
            action = EntityRef("Action", "a")
            governor.plan(spec, principal=Principal(id=who), action=action, proposed={"n": n})
    """
)


def test_several_processes_appending_to_one_file_share_one_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    script = tmp_path / "worker.py"
    script.write_text(_WORKER, encoding="utf-8")

    workers = [
        subprocess.Popen(
            [sys.executable, str(script), str(path), f"w{index}", "40"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for index in range(4)
    ]
    failures = [worker.communicate()[1].decode() for worker in workers if worker.wait() != 0]

    assert failures == []
    records = [json.loads(line) for line in _lines(path)]
    assert len(records) == 160
    assert [record["sequence"] for record in records] == list(range(160))
    assert {record["principal"]["id"] for record in records} == {"w0", "w1", "w2", "w3"}
    assert _verify(path).ok is True


# --- a crash mid-write --------------------------------------------------------------------


def test_a_torn_final_line_is_set_aside_and_the_chain_carries_on(log: Path) -> None:
    with log.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write('{"record_id":"abc","timest')

    _write(log, 2)

    assert len(_lines(log)) == 8
    assert _verify(log).ok is True
    torn = log.with_name(log.name + ".torn")
    assert '{"record_id":"abc","timest' in torn.read_text(encoding="utf-8")


def test_a_final_record_that_lost_only_its_newline_is_kept(log: Path) -> None:
    text = log.read_text(encoding="utf-8")
    log.write_text(text.rstrip("\n"), encoding="utf-8", newline="")

    _write(log, 1)

    assert len(_lines(log)) == 7
    assert _verify(log).ok is True
    assert not log.with_name(log.name + ".torn").exists()


def test_a_complete_final_line_that_is_not_a_record_still_stops_the_sink(log: Path) -> None:
    # A whole line that will not parse is not an interrupted append; it is evidence.
    with log.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("this is not a record\n")

    with pytest.raises(ConfigurationError):
        JsonlAuditSink(log)


# --- text the file cannot otherwise hold --------------------------------------------------


def test_a_record_holding_malformed_text_is_written_and_still_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    with JsonlAuditSink(path) as sink:
        governor = _governor(sink)
        with pytest.raises(Exception) as caught:
            governor.plan(
                SPEC, principal=Principal(id="a"), action=ACTION, proposed={"q": "x\ud800y"}
            )

    assert getattr(caught.value, "audit_failure", None) is None
    assert len(_lines(path)) == 1
    assert _verify(path).ok is True
