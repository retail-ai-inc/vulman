# Required-check verification

Temporary test pull request for the merge rules on `main`.

Required GitHub Actions checks:

- Release checks
- Analyze (swift)
- Analyze (go)
- Analyze (javascript-typescript)

Close this test PR after confirming that GitHub blocks merging while required
checks are pending and permits merging only after they all pass.

Other existing merge requirements, including approving reviews, still apply.
