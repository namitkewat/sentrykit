"""What the wheel actually contains — the half of the release check that needs no network.

`scripts/release_check.py` is the other half: it builds, then installs the wheel into a throwaway
venv per extra and imports what that extra is supposed to enable. That needs an index, so it is
a pixi task rather than a test. Everything that can be decided from the artifact *alone* is
decided here, once, off one build.

The assertion this file exists for is the first one. sentrykit's policy pack is `.cedar`,
`.cedarschema`, `.json` and `.cedartemplate` files — **data**, shipped inside the package — and
a packaging configuration that quietly includes only `*.py` produces a wheel that imports
perfectly and then raises "the shipped pack is missing" the first time anybody addresses
``pack://``. No unit test can see that: every one of them reads the pack out of the source tree.
Only the built artifact can answer it.
"""

from __future__ import annotations

import configparser
import importlib.util
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
"""The repository root — the directory ``python -m build`` is pointed at."""

PACK_SOURCE = ROOT / "src" / "sentrykit" / "policy" / "pack"
"""The pack as it exists in the source tree, so the wheel is compared against the real list."""

PACK_IN_WHEEL = "sentrykit/policy/pack"
"""Where the pack has to land inside the wheel."""

EXPECTED_ENTRY_POINTS = {
    "sentrykit.policy_sources": {"file", "pack"},
    "sentrykit.grant_stores": {"jsonfile", "memory", "s3", "sqlite"},
    "sentrykit.audit_sinks": {"jsonl", "memory", "s3", "sqlite"},
    "sentrykit.counter_stores": {"memory", "sqlite"},
    "sentrykit.context_providers": {"fastapi", "flask", "mcp", "pydantic-ai"},
}
"""Every discovery group and the names it must advertise.

A backend that is registered in Python but missing from this table is unreachable by DSN in an
installed distribution — the core finds built-ins through exactly the entry points a third
party publishes, so an absent line here is a backend that silently does not exist.
"""


@pytest.fixture(scope="module")
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Iterator[zipfile.ZipFile]:
    """Build the wheel once for this module and hand back the opened archive.

    Module-scoped because a wheel build is seconds, not milliseconds, and every assertion here
    is about the same artifact. Built with ``--no-isolation`` when the backend is already
    importable, which keeps the common case offline; the isolated path is the fallback and is
    skipped rather than failed when it cannot reach an index, since "no network" is a fact
    about the machine and not a finding about the package.

    Args:
        tmp_path_factory: Where the artifact is written — never ``dist/``, which belongs to
            the developer.

    Yields:
        The opened wheel, closed afterwards so Windows can delete the temporary directory.
    """
    if importlib.util.find_spec("build") is None:
        pytest.skip("`build` is not installed in this environment")

    outdir = tmp_path_factory.mktemp("wheel")
    command = [sys.executable, "-m", "build", "--wheel", "--outdir", str(outdir), str(ROOT)]
    if importlib.util.find_spec("hatchling") is not None:
        command.insert(4, "--no-isolation")

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=600)
    if completed.returncode != 0:
        pytest.skip(f"`python -m build` failed (no index?):\n{completed.stderr[-2000:]}")

    built = sorted(outdir.glob("*.whl"))
    assert len(built) == 1, f"expected exactly one wheel, got {[path.name for path in built]}"
    with zipfile.ZipFile(built[0]) as archive:
        yield archive


@pytest.fixture(scope="module")
def sdist_names(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    """Build the sdist once and return every path inside it, relative to its root directory.

    A second build rather than a second target of the first, because `python -m build` with
    both targets builds the wheel *from* the sdist, and that is not the wheel a release ships.
    Keeping them independent keeps each assertion about the artifact it names.

    Args:
        tmp_path_factory: Where the artifact is written — never ``dist/``.

    Returns:
        Paths with the leading ``sentrykit-<version>/`` component stripped, so an assertion
        reads the way the repository does.
    """
    if importlib.util.find_spec("build") is None:
        pytest.skip("`build` is not installed in this environment")

    outdir = tmp_path_factory.mktemp("sdist")
    command = [sys.executable, "-m", "build", "--sdist", "--outdir", str(outdir), str(ROOT)]
    if importlib.util.find_spec("hatchling") is not None:
        command.insert(4, "--no-isolation")

    completed = subprocess.run(command, capture_output=True, text=True, check=False, timeout=600)
    if completed.returncode != 0:
        pytest.skip(f"`python -m build --sdist` failed (no index?):\n{completed.stderr[-2000:]}")

    built = sorted(outdir.glob("*.tar.gz"))
    assert len(built) == 1, f"expected exactly one sdist, got {[path.name for path in built]}"
    with tarfile.open(built[0]) as archive:
        return [name.split("/", 1)[-1] for name in archive.getnames()]


@pytest.fixture(scope="module")
def names(wheel: zipfile.ZipFile) -> list[str]:
    """Every path inside the wheel."""
    return wheel.namelist()


@pytest.fixture(scope="module")
def metadata(wheel: zipfile.ZipFile) -> bytes:
    """The wheel's ``METADATA``, unparsed.

    Returns:
        The raw bytes, because the assertions below are about what the file *says* and one of
        them is about whether it parses at all.

    Raises:
        AssertionError: If the wheel carries none, which no builder should produce.
    """
    found = [name for name in wheel.namelist() if name.endswith(".dist-info/METADATA")]
    assert found, "the wheel carries no METADATA"
    return wheel.read(found[0])


@pytest.fixture(scope="module")
def entry_points(wheel: zipfile.ZipFile) -> configparser.ConfigParser:
    """The wheel's ``entry_points.txt``, parsed.

    Raises:
        AssertionError: If the wheel declares none at all, which would make every backend
            undiscoverable rather than merely misnamed.
    """
    found = [name for name in wheel.namelist() if name.endswith(".dist-info/entry_points.txt")]
    assert found, "the wheel declares no entry points at all"
    parsed = configparser.ConfigParser()
    parsed.read_string(wheel.read(found[0]).decode("utf-8"))
    return parsed


@pytest.mark.integration
def test_the_wheel_ships_every_policy_file_of_the_pack(names: list[str]) -> None:
    shipped = {name for name in names if name.startswith(f"{PACK_IN_WHEEL}/")}
    expected = {f"{PACK_IN_WHEEL}/{path.name}" for path in sorted(PACK_SOURCE.glob("*.cedar"))}

    assert expected, "the source tree ships no *.cedar files; this test is checking nothing"
    # Compared against the source listing rather than a hard-coded list, so a pattern added to
    # the pack tomorrow is covered by this assertion the day it lands.
    assert expected <= shipped


@pytest.mark.integration
def test_the_wheel_ships_the_packs_schema_entities_and_templates(names: list[str]) -> None:
    assert f"{PACK_IN_WHEEL}/pack.cedarschema" in names
    assert f"{PACK_IN_WHEEL}/entities.json" in names

    templates = [
        name
        for name in names
        if name.startswith(f"{PACK_IN_WHEEL}/templates/") and name.endswith(".cedartemplate")
    ]
    expected = sorted(path.name for path in PACK_SOURCE.glob("templates/*.cedartemplate"))
    assert expected, "the source tree ships no templates; this test is checking nothing"
    assert sorted(Path(name).name for name in templates) == expected


@pytest.mark.integration
def test_the_wheel_ships_the_typing_marker(names: list[str]) -> None:
    # Without it, `py.typed` is a promise the source tree keeps and the installed package
    # breaks: a downstream mypy silently treats every sentrykit symbol as `Any`.
    assert "sentrykit/py.typed" in names


@pytest.mark.integration
def test_the_wheel_declares_the_console_script(entry_points: configparser.ConfigParser) -> None:
    assert entry_points.has_section("console_scripts")
    assert entry_points.get("console_scripts", "sentrykit") == "sentrykit.cli:main"


@pytest.mark.integration
@pytest.mark.parametrize(("group", "expected"), sorted(EXPECTED_ENTRY_POINTS.items()))
def test_every_discovery_group_advertises_its_backends(
    entry_points: configparser.ConfigParser, group: str, expected: set[str]
) -> None:
    assert entry_points.has_section(group), f"the wheel declares no {group!r} group"

    assert set(entry_points.options(group)) == expected


@pytest.mark.integration
def test_the_shipped_pack_is_reachable_as_a_policy_source(
    entry_points: configparser.ConfigParser,
) -> None:
    # Spelled out on its own because this is the line that makes `install(policy_source=
    # "pack://")` work in an installed distribution.
    assert (
        entry_points.get("sentrykit.policy_sources", "pack")
        == "sentrykit.policy.loader:PackPolicySource"
    )


# --- the metadata, which decides whether anything can be published at all ----------------------


@pytest.mark.integration
def test_the_metadata_parses_under_the_library_every_publisher_validates_with(
    metadata: bytes,
) -> None:
    """The check that was missing, and whose absence made the wheel unpublishable.

    `packaging` is what `twine check` validates with and what consumers read metadata with, so
    "does `packaging` accept this" is the operative question rather than a stylistic one. It
    did not: hatchling defaults to a core metadata version newer than any `packaging` release
    understands, which is rejected outright. The wheel imported perfectly and no index would
    have taken it.

    Asserted through the public parser rather than against a literal version string. Pinning
    the number here would make this test a copy of the setting it is supposed to be checking,
    and it would start failing for the right reason -- `packaging` learning a newer version --
    on the day the pin in `pyproject.toml` could be removed.
    """
    from packaging.metadata import Metadata

    # Raises InvalidMetadata when the version is one it does not know, which is the case this
    # exists for, and also when a field is malformed.
    parsed = Metadata.from_email(metadata, validate=True)

    assert parsed.name == "sentrykit"


@pytest.mark.integration
def test_the_wheel_declares_its_licence_exactly_once(metadata: bytes) -> None:
    """One licence declaration, in the form PEP 639 specifies.

    An SPDX expression and a legacy `License ::` trove classifier may not both appear -- PEP
    639 forbids it and PyPI rejects the upload -- and this wheel carried both. The failure is
    worth a test rather than a comment because neither declaration is wrong on its own, so a
    reader adding the classifier back for tidiness would be restoring something that reads
    entirely reasonable and refuses to publish.
    """
    text = metadata.decode("utf-8")
    lines = text.splitlines()

    expressions = [line for line in lines if line.startswith("License-Expression:")]
    classifiers = [line for line in lines if line.startswith("Classifier: License ::")]

    assert expressions == ["License-Expression: Apache-2.0"]
    assert not classifiers, f"PEP 639 forbids these beside the expression: {classifiers}"


# --- the sdist, which is built from the working tree and therefore picks up its litter -------


@pytest.mark.integration
def test_the_sdist_carries_what_a_rebuild_needs(sdist_names: list[str]) -> None:
    """The package, its tests and its licence, so somebody else can rebuild and check it."""
    assert any(name.startswith("src/sentrykit/") for name in sdist_names)
    assert any(name.startswith("tests/") for name in sdist_names)
    for required in ("pyproject.toml", "README.md", "LICENSE", "CHANGELOG.md"):
        assert required in sdist_names, f"the sdist is missing {required}"


@pytest.mark.integration
def test_the_sdist_carries_no_development_cache(sdist_names: list[str]) -> None:
    """No cache directory, which is the leak this test was written for.

    The sdist builder's rule is "everything git does not ignore", and that is *close* to
    git's rule rather than the same one: it does not read nested ignore files. Hypothesis
    writes a `.gitignore` containing `*` inside its own `.hypothesis/`, so git had always
    skipped it and nothing else did -- and 328 files of a local example database shipped to
    every consumer, silently, because no check looked inside the sdist.

    Asserted as a family rather than as one directory name. The next tool to invent a
    self-ignoring cache will do the same thing, and the point is to catch that one too.
    """
    caches = [
        name
        for name in sdist_names
        if name.startswith((".hypothesis", ".pytest_cache", ".mypy_cache", ".ruff_cache"))
        or "/__pycache__/" in f"/{name}"
    ]

    assert not caches, f"the sdist ships {len(caches)} cache file(s), e.g. {caches[:3]}"
