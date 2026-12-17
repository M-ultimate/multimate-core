# Contributing

1. Open an issue before large changes; interfaces change in `contracts/` first.
2. `make check` must pass. Rust: `cargo fmt`, `clippy -D warnings`. Go: `gofmt`, `go vet`.
3. Contract changes: additive within a version; breaking changes need a new package version
   (`multimate.agent.v2`). `buf breaking` enforces it in CI.
4. Security-sensitive code (PKI, auth, audit, agent execution) needs a test for the refusal path,
   not only the success path.
5. Sign the Contributor Licence Agreement when the bot asks on your first pull request.
