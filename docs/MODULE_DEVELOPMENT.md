# Trusted operators and detection tests

Use data-only [plugins](PLUGIN_DEVELOPMENT.md) for changes that fit existing operators. A new trusted operator requires source review. Update Manifest and evaluate in xtraploit/engine.py, keep validation closed, use only a supplied capture, return pass, review or unknown, and cover all three outcomes in tests. Record rule versions. Preserve compatibility with snapshots held in pending jobs. Never introduce target I/O or shell commands.

## Detection test contract

The studio produces an object with platform, arch, event and marker. The heartbeat control keeps the same platform and architecture but uses event heartbeat and marker BASELINE. Each stored test records its source, simulation ID, declared ATT&CK technique, control and two booleans. Coverage is the fraction of stored tests with a positive hit and no control match. This is a fixture pass rate, not an estimate of operational effectiveness.

The Sigma subset accepts exactly this JSON structure with one or more equality fields from the sample. All fields must match. No YAML parser or Sigma backend runs.

```json
{"title":"Marker","logsource":{"product":"xtraploit"},"detection":{"selection":{"marker":"XTRAPLOIT_DEMO"},"condition":"selection"}}
```

The YARA subset accepts one bounded literal and a direct condition. The literal is searched in the sorted JSON serialization. No regular expressions, modifiers, modules or external rule code are evaluated.

```text
rule Demo { strings: $a = "XTRAPLOIT_DEMO" condition: $a }
```

Use `uv run pytest tests/test_detection.py -q` to exercise gate enforcement, unsupported syntax, the positive control and a deliberately broad selection.
