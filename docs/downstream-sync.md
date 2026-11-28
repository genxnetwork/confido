# Synchronizing JAN development

GENXT's `main` branch follows `jandigitrust/confido:main`. Keep development in
JAN; independent commits in GENXT `main` can prevent synchronization. The
default `legacy` branch preserves the original prototype and hosts the
[sync workflow](../.github/workflows/sync-jan-main.yml).

The workflow checks hourly at minute 17 UTC, when its own file changes on
`legacy`, and on manual runs from **Actions → Sync JAN main → Run workflow**.
GitHub can delay scheduled runs. Run the workflow against `legacy`.

Updates are fast-forwards to the exact JAN commit, with no merge commits.
Equal revisions are a successful no-op. Divergent histories fail without
changing either branch. The workflow transfers only `main`; it does not copy
JAN tags or releases and does not change `legacy`.

## Authentication and releases

The repository secret `JAN_MAIN_SYNC_SSH_KEY` holds a dedicated write deploy
key registered only on `genxnetwork/confido`, titled `JAN main synchronization`.
This allows synchronization of workflow files without storing a personal access
token. The runner reads JAN over public HTTPS, never executes JAN code during
the sync, and removes its temporary private-key file after pushing.

An SSH push triggers the workflows present in the synchronized `main`, including
their existing build and version-based publication rules. Release automation is
owned by JAN `main`; this workflow does not introduce a separate release policy.

To rotate the credential, generate a new Ed25519 key pair, register its public
key as a write deploy key on GENXT Confido, replace `JAN_MAIN_SYNC_SSH_KEY`, run
the workflow, and remove the previous deploy key. Never commit the private key.
The pinned GitHub SSH host key must be updated here if GitHub rotates it.

## Decision

Use a scheduled workflow on `legacy` because GitHub schedules run from the
default branch. Keeping the sync outside `main` lets that branch retain exactly
the JAN history. A write deploy key is scoped to this repository and can transfer
workflow changes; the standard `GITHUB_TOKEN` cannot grant workflow-write
permission and suppresses follow-on push workflows. Stop on divergence rather
than overwriting independent work.
