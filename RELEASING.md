# Releasing Gatehouse

Gatehouse releases are driven by a version tag. Do not create or publish the
GitHub Release manually; the release workflow creates it only after crates.io
publication succeeds.

## One-time setup

Create a protected GitHub Environment named `release`. Configure required
reviewers who are authorized to approve publication, and prevent self-review.
Do not allow the environment protection rules to be bypassed.

Configure `gatehouse` on crates.io with a GitHub Trusted Publisher using:

- repository owner: `thepartly`
- repository: `gatehouse`
- workflow: `release.yml`
- environment: `release`

The workflow uses GitHub OIDC to obtain a short-lived crates.io token. It does
not use a long-lived repository secret. crates.io must require the `release`
environment claim so an equivalent job without publication approval cannot
obtain a token.

Create an active repository ruleset targeting tags that match `refs/tags/v*`.
Enable creation restrictions, and limit the bypass list to the same principals
authorized to initiate releases. This prevents other collaborators from
starting the release workflow by creating a release tag.

## Release procedure

1. Prepare and merge a release PR that updates `Cargo.toml`, `Cargo.lock`, and
   `CHANGELOG.md`.
2. Wait for the `CI` workflow on the exact `main` merge commit to pass.
3. Fast-forward local `main` and verify the commit and version:

   ```bash
   git switch main
   git pull --ff-only origin main
   git status --short --branch
   cargo audit
   cargo publish --dry-run --locked
   ```

4. An authorized release principal tags that exact commit and pushes the tag:

   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```

5. A required `release` environment reviewer other than the initiator verifies
   the candidate and approves the pending deployment. Reject the deployment if
   the tag, commit, checks, or release timing is not approved.

The release workflow refuses to publish unless the tag matches the crate
version and a successful `main` push CI run exists for the exact tagged commit.
It then audits, builds and packages the crate and waits for
protected-environment approval before requesting a crates.io credential. After
approval, a job that builds nothing publishes that commit through crates.io
Trusted Publishing, and the GitHub Release is created as the final step. The
release body comes exclusively from the matching `CHANGELOG.md` section;
GitHub-generated release notes are intentionally disabled.

If a release fails, inspect the workflow before retrying. Do not move or reuse a
published version tag, and do not manually create the GitHub Release to bypass a
failed gate.
