"""Backends for instances that share no disk: grants and audit on object storage.

The stores that ship with the core keep their state in memory or in a local file, which
serves one host. This package is the layer for a deployment whose instances reach their
state over a network, and it is optional: nothing in it is imported unless a host names it.

* :mod:`sentrykit.remote.objectstore` holds everything that is not about one provider — the
  :class:`~sentrykit.remote.objectstore.ObjectStore` operations, the grant store and the
  audit sink written against them, and an in-memory store to test with. It imports no SDK.
* :mod:`sentrykit.remote.s3` is the adapter for Amazon S3, registered under the DSN scheme
  ``s3``. It is the only module in sentrykit that imports ``boto3``, and it does so when a
  store is built, so importing the module needs nothing installed. Install the SDK with the
  ``s3`` extra: ``pip install 'sentrykit[s3]'``.

The provider-neutral names are re-exported here. The S3 classes are imported from their own
module, so that an import of this package never reaches for an SDK.
"""

from __future__ import annotations

from sentrykit.remote.objectstore import (
    InMemoryObjectStore,
    ObjectAuditSink,
    ObjectGrantStore,
    ObjectStore,
    ObjectStoreError,
    StoredObject,
)

__all__ = [
    "InMemoryObjectStore",
    "ObjectAuditSink",
    "ObjectGrantStore",
    "ObjectStore",
    "ObjectStoreError",
    "StoredObject",
]
