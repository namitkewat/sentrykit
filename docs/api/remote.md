# Remote backends

Grants and audit for instances that share no disk, kept as named objects in a store every
instance reaches. The package is two layers: `objectstore` holds the grant store, the audit
sink and the five operations they are written against, and imports no SDK; `s3` performs
those operations against Amazon S3, behind the `s3` extra. See
[deployment](../deployment.md#grants-and-audit-in-a-bucket) for what the backend costs and
how a bucket has to be configured, and [plugins](../plugins.md#object-storage) for putting
another object store behind the same two backends.

## `sentrykit.remote`

```{eval-rst}
.. automodule:: sentrykit.remote
   :no-members:
```

## `sentrykit.remote.objectstore`

```{eval-rst}
.. automodule:: sentrykit.remote.objectstore
   :members:
   :show-inheritance:
```

## `sentrykit.remote.s3`

```{eval-rst}
.. automodule:: sentrykit.remote.s3
   :members:
   :show-inheritance:
```
