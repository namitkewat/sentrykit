"""The core imports no web framework and no agent SDK, and one module imports a cloud SDK.

Checked *statically*. Walking ``sys.modules`` would pass vacuously — nothing imports FastAPI
in a unit run whether or not the core would — so every core source file is parsed with
``ast`` and its ``import`` statements are read directly. The file list is discovered from the
installed package directory, so a core module added tomorrow is covered without editing this
test; only ``sentrykit/integrations/`` is excluded, because framework imports are exactly
what lives there.

The second half is the same scan with a different list. Nothing shipped opens a connection to
a service except the one adapter that exists to: ``sentrykit/remote/s3.py`` may import
``boto3`` and ``botocore``, and no other file under ``src/`` — the integrations included, and
the provider-neutral ``remote/objectstore.py`` beside it — may import a cloud SDK or a network
library at all.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import sentrykit

PACKAGE_ROOT = Path(sentrykit.__file__).parent
INTEGRATIONS_DIR = "integrations"
FORBIDDEN_PACKAGES = frozenset({"fastapi", "flask", "starlette", "mcp", "pydantic_ai"})

S3_ADAPTER = "remote/s3.py"
"""The one file that may import an SDK, and only the one it is an adapter for."""

S3_SDK = frozenset({"boto3", "botocore"})

NETWORK_PACKAGES = frozenset(
    {
        # Cloud SDKs, and what they are built on.
        "boto3",
        "botocore",
        "aiobotocore",
        "aioboto3",
        "s3transfer",
        "s3fs",
        "fsspec",
        "azure",
        "google",
        "gcsfs",
        "oci",
        # Clients for a service somebody runs.
        "redis",
        "valkey",
        "pymongo",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "pymysql",
        "kafka",
        "pika",
        "grpc",
        # HTTP and sockets, from the standard library and outside it.
        "requests",
        "httpx",
        "aiohttp",
        "urllib3",
        "websockets",
        "socket",
        "ssl",
        "http",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "socketserver",
    }
)
"""Top-level packages that open a connection to something, or exist to.

``urllib`` is absent on purpose: ``urllib.parse`` is how a DSN is unquoted and opens nothing,
so it is ``urllib.request`` that is looked for, by its full name, in the test below.
"""

DOCUMENTED_CORE_MODULES = frozenset(
    {
        "__init__.py",
        "cedar.py",
        "config.py",
        "constraints.py",
        "context.py",
        "decorator.py",
        "engine.py",
        "envelope.py",
        "errors.py",
    }
)


def _core_sources() -> list[Path]:
    """Every ``.py`` file shipped in the package except the integration adapters."""
    return sorted(
        path
        for path in PACKAGE_ROOT.rglob("*.py")
        if INTEGRATIONS_DIR not in path.relative_to(PACKAGE_ROOT).parts
    )


def _relative(path: Path) -> str:
    return path.relative_to(PACKAGE_ROOT).as_posix()


def _imported_top_level_packages(source: str) -> set[str]:
    """The top-level package name of every absolute import in ``source``."""
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    return imported


@pytest.mark.unit
@pytest.mark.parametrize("source_path", _core_sources(), ids=_relative)
def test_a_core_module_imports_no_web_framework_or_agent_sdk(source_path: Path) -> None:
    imported = _imported_top_level_packages(source_path.read_text(encoding="utf-8"))

    offenders = sorted(FORBIDDEN_PACKAGES & imported)

    assert not offenders, f"{_relative(source_path)} imports {offenders}"


@pytest.mark.unit
def test_the_scan_reaches_every_documented_core_module() -> None:
    scanned = {_relative(path) for path in _core_sources()}

    assert scanned >= DOCUMENTED_CORE_MODULES


@pytest.mark.unit
def test_the_integration_adapters_are_outside_the_scan() -> None:
    assert (PACKAGE_ROOT / INTEGRATIONS_DIR).is_dir()
    assert not any(INTEGRATIONS_DIR in path.parts for path in _core_sources())


@pytest.mark.unit
@pytest.mark.parametrize(
    "source",
    [
        "import fastapi",
        "import fastapi.responses",
        "from flask import Flask",
        "import starlette",
        "from mcp.server import Server",
        "from pydantic_ai import Agent",
        "if True:\n    import fastapi",
        "def late() -> None:\n    from flask import Flask",
    ],
)
def test_the_scanner_would_catch_a_forbidden_import_wherever_it_hides(source: str) -> None:
    assert FORBIDDEN_PACKAGES & _imported_top_level_packages(source)


def _every_source() -> list[Path]:
    """Every ``.py`` file shipped in the package, the integration adapters included."""
    return sorted(PACKAGE_ROOT.rglob("*.py"))


def _imported_modules(source: str) -> set[str]:
    """The full dotted name of every absolute import in ``source``."""
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module)
            imported.update(f"{node.module}.{alias.name}" for alias in node.names)
    return imported


def _network_imports(source: str) -> set[str]:
    """The cloud SDKs and network libraries ``source`` imports, by top-level package."""
    found = set(NETWORK_PACKAGES & _imported_top_level_packages(source))
    if any(
        name == "urllib.request" or name.startswith("urllib.request.")
        for name in _imported_modules(source)
    ):
        found.add("urllib.request")
    return found


@pytest.mark.unit
@pytest.mark.parametrize("source_path", _every_source(), ids=_relative)
def test_only_the_s3_adapter_imports_a_cloud_sdk_and_nothing_imports_a_network_library(
    source_path: Path,
) -> None:
    imported = _network_imports(source_path.read_text(encoding="utf-8"))

    allowed = S3_SDK if _relative(source_path) == S3_ADAPTER else frozenset()

    assert not imported - allowed, f"{_relative(source_path)} imports {sorted(imported - allowed)}"


@pytest.mark.unit
def test_the_s3_adapter_is_where_the_sdk_is_imported() -> None:
    """Without this the scan above could pass because nothing imports the SDK anywhere."""
    adapter = PACKAGE_ROOT / S3_ADAPTER

    assert _network_imports(adapter.read_text(encoding="utf-8")) == S3_SDK
    assert adapter in _every_source()
    assert PACKAGE_ROOT / "remote" / "objectstore.py" in _every_source()


@pytest.mark.unit
@pytest.mark.parametrize(
    "source",
    [
        "import boto3",
        "from botocore.exceptions import ClientError",
        "def late() -> None:\n    import boto3",
        "try:\n    import boto3\nexcept ImportError:\n    boto3 = None",
        "from azure.storage.blob import BlobClient",
        "from google.cloud import storage",
        "import requests",
        "import httpx",
        "import socket",
        "import http.client",
        "from urllib.request import urlopen",
        "import urllib.request",
        "from urllib import request",
    ],
)
def test_the_scanner_would_catch_an_sdk_or_a_network_library_wherever_it_hides(
    source: str,
) -> None:
    assert _network_imports(source)


@pytest.mark.unit
def test_the_scanner_does_not_mistake_parsing_a_url_for_opening_one() -> None:
    harmless = "from urllib.parse import unquote\nimport urllib.parse\nimport json\nimport sqlite3"

    assert not _network_imports(harmless)


@pytest.mark.unit
def test_the_scanner_ignores_the_packages_the_core_is_allowed_to_use() -> None:
    allowed = "import cedarpy\nfrom pydantic import BaseModel\nfrom sentrykit.cedar import Entity"

    assert not FORBIDDEN_PACKAGES & _imported_top_level_packages(allowed)
