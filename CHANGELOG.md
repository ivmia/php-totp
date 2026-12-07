# Changelog

## 1.1.0

- Recovery codes are stored as salted password hashes: `recoveryStore()` and `recoveryFind()`.
- `recoveryHash()` is deprecated. It still works, so codes stored by 1.0 can be checked; issue new ones when convenient.
- New guide: [seven mistakes the test vectors don't catch](docs/two-factor-mistakes.md).

## 1.0.0

- First release.
