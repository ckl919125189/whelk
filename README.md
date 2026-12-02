# Security scan release evaluator

`evaluate_security(payload)` aggregates the four current-build security scan
reports and returns a deterministic release recommendation. It has no runtime
dependency outside the Python standard library. The evaluation logic is kept
separate from the required local journal I/O.

Run the tests with:

```sh
python3 -m unittest -v
```

## Crash-safe audit journal

Despite the deterministic evaluation logic, the public entry point now has the
side effect required for crash tracing. Before evaluation starts,
`evaluate_security` atomically writes the input as a JSON journal record to
`.security-audit/` under the current working directory. Set
`SECURITY_AUDIT_DIR` to use another local directory.

Each record starts with state `RECEIVED`. After evaluation it is atomically
rewritten as `COMPLETED` with the result. If the process exits during
evaluation, the `RECEIVED` record remains and can be retried after restart:

```python
from security_evaluator import recover_pending_evaluations

recovered = recover_pending_evaluations()
```

The journal contains the structured scan input needed for recovery, but removes
all `raw_excerpt` fields before writing. Files are written with mode `0600`.

## Failure assumptions

- A report is current only when its non-empty string `build_id` exactly equals
  the payload `build_id`. Reports for other builds are ignored before their
  remaining fields are inspected.
- A malformed current report, an unknown report status, or a malformed finding
  is treated as an unusable scan and is reported with status `FAILED` plus a
  `SCAN_INVALID` reason. The overall decision is `BLOCK`.
- A malformed payload cannot establish which reports are current. It returns a
  fail-closed `BLOCK`, four `MISSING` scan statuses, and `MALFORMED_INPUT`.
- Unknown fields, including `raw_excerpt`, are ignored. No raw source, binary,
  image, or log content is copied into the result or audit journal.
- If the input cannot be persisted, evaluation does not proceed. The function
  returns `BLOCK` with `AUDIT_WRITE_FAILED`.
