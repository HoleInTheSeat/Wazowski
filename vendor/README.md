# Vendored dependencies

This directory contains third-party crates that are vendored (checked in) because
Wazowski needs small local modifications to them. Each crate keeps its **original
upstream license** — see the `LICENSE-APACHE` and `LICENSE-MIT` files inside each
directory. These crates are **not** covered by Wazowski's own MIT license; they
remain under their respective Apache-2.0 / MIT terms.

As required by the Apache-2.0 license (§4b), the modifications made for Wazowski
are noted below.

## `picky/` and `sspi/`

Upstream: <https://github.com/Devolutions/picky-rs> and
<https://github.com/Devolutions/sspi-rs> (dual MIT / Apache-2.0).

**Modified for Wazowski:** dependency version pins were relaxed (notably the
`curve25519-dalek` pin) so these crates build against the same crypto stack as
`russh`, resolving a version conflict. No functional/behavioural changes.

`picky` also carries two small source edits for the move to `rsa 0.10.0` (the
release patched for the Marvin attack, RUSTSEC-2023-0071):
- `src/key/mod.rs` (`generate_rsa`): `rsa` now returns RSA primes as
  `Odd<BoxedUint>`; they're unwrapped to the `BoxedUint`s `from_rsa_components`
  takes. Same values — a type adaptation only.
- `src/lib.rs`: `#![allow(deprecated)]`, since `rsa 0.10` renamed
  `RsaPrivateKey`/`RsaPublicKey` (the old names remain as aliases).
- `Cargo.toml`: enables `rsa`'s `pkcs1v15` feature, which `rsa 0.10.0` final
  added to gate the PKCS#1 v1.5 code picky uses.

## `winscard/`

Upstream: <https://github.com/Devolutions/sspi-rs> (the `winscard` crate, dual
MIT / Apache-2.0), version 0.3.3.

**Modified for Wazowski:** the exact `rsa` and `picky` version pins were relaxed
to caret ranges so the dependency tree can resolve to the patched `rsa 0.10.0`
alongside `russh 0.65.4`, and `src/lib.rs` gains `#![allow(deprecated)]` for the
same `rsa` rename. No functional/behavioural changes.

## `vnc-rs/`

Upstream: <https://github.com/HsuJv/vnc-rs> (dual MIT / Apache-2.0).

**Modified for Wazowski:** exposed `VncClient::new` and the `AuthHelper` so the
app can drive the RFB handshake itself (needed for VeNCrypt + TLS, which the
upstream crate does not implement).
