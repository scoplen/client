# Repository guidance

Use the [client architecture](docs/architecture.md) and [build guide](docs/development.md). Shared contract types come from [scoplen/proto](https://github.com/scoplen/proto). Keep the client independent of server implementation details.

Keep the application shell, signed desktop updates and packaging here. Shared
SSH, storage, platform and CLI behavior belongs in [scoplen/engine](https://github.com/scoplen/engine).
Pin all Engine crates to one full Git revision in `Cargo.toml` and commit
`Cargo.lock` alongside it. The frontend renders state and sends intents.
Keep credentials, cryptography and network access in Rust. This repository
forbids unsafe Rust.

## Commands

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo deny check
cargo machete
pnpm install --frozen-lockfile
pnpm lint
pnpm typecheck
pnpm test
pnpm license-check
```

Regenerate `web/app/src/ipc/bindings.ts` with `pnpm bindings` after changing a command, and the Chinese heading font with `pnpm fonts` after changing `web/app/src/messages/zh-Hans.ts`. Every commit must include a `Signed-off-by:` trailer.
