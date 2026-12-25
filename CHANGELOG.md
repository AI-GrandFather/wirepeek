# Changelog

## 1.1.0 (2026-12-26)

- **Security:** recorded traces mask credentials by default and are readable only by you. Use `--record-secrets` for the old behaviour.
- Redaction covers form-encoded bodies and keeps JSON value types, so generated types stay accurate.
- Runs without cloning: `npx github:AI-GrandFather/wirepeek`.

## 1.0.0 (2026-12-25)

- First release.
