# Contributing to hwpassport

Thank you for your interest. Issues and pull requests are welcome in English or
Japanese (日本語での Issue・プルリクエストも歓迎します).

## Ground rules

hwpassport exists to make the same hardware look the same from every
environment. Changes are reviewed against these rules:

1. **OS-specific code only acquires raw data.** Parsing and normalization
   belong in `crates/core` (`no_std`, `forbid(unsafe_code)`), so that Windows,
   Linux and UEFI cannot drift apart. Do not use pre-formatted strings from
   WMI, dmidecode, lspci and similar tools.
2. **Never invent values.** A value that could not be read is `unavailable`;
   a value the hardware does not have is `absent`. Do not substitute empty
   strings or zeros.
3. **Record the source.** Every attribute has a precise `source`.
4. **Only cross-checkable data.** If an attribute can be read in one
   environment but never in another (for example the MAC of a device that one
   OS cannot see), document it instead of silently mixing it in.

## Development

```sh
cargo test                       # unit tests (no hardware needed)
cargo build --release -p hwpassport-uefi --target x86_64-unknown-uefi
```

Parsers are tested with synthetic byte sequences. The ignored test
`crates/core/tests/ca_bundle.rs` verifies every certificate of a CA bundle:

```sh
HWP_CA_DIR=/path/to/extracted/TrustedTpm cargo test -p hwpassport-core --test ca_bundle -- --ignored --nocapture
```

## Real-hardware data

Reports, SMBIOS dumps and PACCOR exports contain serial numbers, UUIDs, MAC
addresses and EK certificates.

- **Do not commit them.** `samples/` and `*.bin` are ignored on purpose.
- Test fixtures must use invented values (e.g. locally administered MAC
  addresses such as `02:00:5e:…`, serial numbers like `TESTSN0001`).
- When a bug needs real data, describe the relevant bytes or redact
  identifiers before sharing.

## Pull requests

- One topic per pull request; include tests for parser or comparison changes.
- If you verified on real hardware, say which OS / firmware and what was
  compared (e.g. `diff` verdict, PACCOR output).
- Update `CHANGELOG.md` for user-visible changes.

By contributing, you agree that your contribution is licensed under
MIT OR Apache-2.0, as described in the README.
