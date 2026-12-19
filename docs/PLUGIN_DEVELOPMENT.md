# Declarative plugins

Start with [the example](../examples/referrer.json). Plugin Manager accepts a JSON object. Inspect GET /api/projects/{pid}/modules for the exact schema. A plugin becomes available only to its project. The built-in web. namespace is reserved. No external code is loaded.

- Use an ID of 3–48 lowercase letters, digits, dots or hyphens starting with a letter. Include a name, author, description, three-part numeric version and actionable documentation.
- Choose headers with a lower-case header key, or tls with a days threshold from 0 to 365. Omit the other parameter. The only platform is web and the only permission is evidence.read.
- A headers check passes for any nonempty value. A tls check flags a supplied lifetime at or below the threshold. Both return unknown if their evidence type was omitted. An empty headers object asserts a complete capture with no headers.
- Install as admin. Reinstall with a higher version to upgrade. Remove through Plugin Manager. Already queued and completed jobs retain their snapshots. Removal does not cancel jobs.
- Before sharing, test positive, negative, omitted, incompatible and out-of-scope inputs. Validate the remediation separately. The application validates structure, not the author's identity or guidance.

Use `uv run pytest tests/test_registry.py -q` for the compatibility suite. A signed extension catalog and arbitrary executable plugins are outside this release.
