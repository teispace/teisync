# Contributing

Thank you for helping. teisync is in its design stage, so the most useful contributions today are reviews of
[docs/design.md](docs/design.md): open an issue or a discussion.

## Rules

- **Sign off every commit** (Developer Certificate of Origin, https://developercertificate.org): `git commit -s`.
- **Conventional Commits** for messages (`feat(store): …`, `fix(proto): …`). Pull requests are squash-merged, so the
  title is the commit, and `CHANGELOG.md` is generated from those titles ([docs/releasing.md](docs/releasing.md)).
- **Pull requests** to `main`, squash-merged after review.
- Code must pass `cargo fmt`, `cargo clippy -- -D warnings`, the tests and the simulation seeds.
- No `unsafe` outside the FFI crates; no `unwrap`, `expect` or `panic` outside tests.
- Licence: your contribution is dual-licensed under Apache-2.0 and MIT, like the rest of the project.
