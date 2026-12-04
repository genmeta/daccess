# Release preparation for v0.3.0

The crate is `daccess`. Its Rust library is `access_control`.

## Scope

- Manage individual rules at `/std/acl/rules/{grantee}/{method}/{resource...}`. Bind a named subject to the verified contact in the write transaction.
- Decide an individual review at `/std/acl/review/{id}` and return the authenticated applicant's progress at `/std/acl/status/{id}`. A remembered decision requires permission to write its rule.
- Accept a host-verified scoped grant through `AccessService::auth_scoped`. Keep the real visitor, method and resource on the review and one-use approval.

## Validation

Use a checkout without ancestor Cargo path overrides and preserve the tracked registry lockfile. The existing PR workflow runs formatting, Clippy, tests and the publication dry run:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets --all-features -- --test-threads=1
cargo publish --dry-run --locked
```

## Publication

Prepared version: `0.3.0`. Planned tag: `v0.3.0`. After the PR is merged and required checks pass, create an annotated release tag; the existing tag workflow publishes the crate and GitHub Release. PR preparation does not publish or deploy.

The workflow uses `CARGO_REGISTRY_TOKEN` when configured, otherwise its existing Trusted Publishing configuration. Downstream crates use the new version or a reachable, pinned Git revision containing these changes. Publish the ACL library before switching downstream release manifests to the crates.io version.
