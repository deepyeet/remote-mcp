"""Document worker op modules (U2.1a registry contract).

Each module in this package implements one or more worker tools and
declares a literal ``OP_SPEC`` at module level::

    OP_SPEC = {"tool": "document_inspect", "slot": "light"}
    # or: OP_SPEC = [{"tool": ..., "slot": ...}, ...]

plus a ``run(ctx)`` callable. ``worker/registry.py`` discovers ops by
parsing ``OP_SPEC`` literals with ``ast`` (never importing op modules in
the supervisor); the per-request child process imports the module and
calls ``run(ctx)`` where ``ctx`` is ``worker.supervisor.OpContext``:
``tool``, ``args`` (schema-validated, defaults not applied), ``secrets``
(dict delivered via anonymous pipe FD, never on disk), ``staging_dir``,
``tmp_dir``, ``artifacts_dir``, ``models_dir``, ``cache_dir``,
``deadline_ms`` and ``progress(done, total, stage)``.

``run`` returns a dict with required ``data`` (JSON object) and optional
``produced_files`` (list of {rel_path, sha256, bytes, media_type, ...}
relative to ``staging_dir``), ``error_data`` is not returnable on
success. To fail with a structured error raise
``worker.supervisor.OpError(error_code, message, hint=...)`` using a
frozen v1 error code; any other exception becomes ``worker_crashed``
with a sanitized message (exception text never crosses the socket).

U2.1a ships no ops: requests for unimplemented tools fail closed with
``missing_dependency`` until U2.2/U2.3/U2.4/U2.5 land their modules.
Parallel op units add exactly one module here and never edit the
registry, supervisor, or Dockerfile.
"""
