# Contributing to Xtraploit

Start from main. Use a short-lived branch for a focused change. The [README](README.md) lists local setup and quality commands. Reproduce issues with synthetic fixtures. Never include service tokens, real captures or confidential data.

For a new check describe its evidence contract, failure modes, remediation and expected false positives. Add compatibility and authorization tests. Keep triggered operations offline. Preserve pending job snapshots during migrations. Update the relevant manual and supply a release note in the pull request. Ask another contributor to review changes to access controls, isolation, migrations or dependency policy before merging.

The verification workflow runs on proposals to main and on version tags. A matching v-prefixed Python version tag triggers a prerelease after quality gates pass. Check the tracked file list and generated distributions before publishing. Never publish directly from an unreviewed working directory.

Follow the [Code of conduct](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md).
