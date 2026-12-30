# Smoke: real software as the gate

- Phase 2: busybox (static) runs its own test suite; zlib, sqlite.
- Phase 3: + curl. TLS gate: curl+OpenSSL (static; dynamic from phase 4) and a
  rustls client (aws-lc-rs built against our headers) build and run, with a
  successful hybrid X25519+ML-KEM handshake against the test server.
- Phase 4: an Alpine package subset runs unmodified against our ld-musl-<arch>.so.1.

Non-host arches: qemu-user via the runners in .cargo/config.toml.
