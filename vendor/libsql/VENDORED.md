# Vendored libsql 0.9.30

This is the crates.io release of [libsql](https://github.com/tursodatabase/libsql) 0.9.30 with one fix
applied, wired in through `[patch.crates-io]` in the root `Cargo.toml`.

## Why

libsql 0.9.30 closes every local connection's `sqlite3` handle twice: `LibsqlConnection::drop` calls
`disconnect()`, and the inner `Connection`'s own `Drop` calls it again. The second
`sqlite3_close_v2()` reads freed memory and can crash the process (`STATUS_ACCESS_VIOLATION` on
Windows, `SIGSEGV` elsewhere) when another thread has reused that memory. Hanagram-web opens a
connection per metadata query, so this could hit the server, not just the tests.

## The change

`src/local/connection.rs`: `disconnect()` sets the handle to null after closing it, so the second call
is a no-op. This is the fix from upstream
[tursodatabase/libsql#2261](https://github.com/tursodatabase/libsql/pull/2261), shipped in libsql 0.10.0.

`Cargo.toml` also allows the `mismatched_lifetime_syntaxes` lint, which newer compilers raise on
0.9.30's signatures, and `LICENSE.md` is upstream's MIT license (the crates.io package omits it).
Nothing else differs from the published crate.

## When to remove

Drop this directory and the patch once the project can use libsql 0.10 or newer. That is blocked on
`grammers-session`, which still depends on libsql 0.9.
