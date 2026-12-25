# Contributing to wirepeek

Thank you for your interest in contributing to `wirepeek`.

## Design Constraints

- **Zero external dependencies**: Only Node.js built-in modules (`node:http`, `node:https`, `node:net`, `node:tls`, `node:zlib`, `node:fs`, etc.).
- **Node 20+ ESM**: Clean, modular `.mjs` files with JSDoc types.
- **No CDN assets**: The local browser inspector UI must work completely offline.
- **Clean shutdown**: All servers and sockets must close deterministically with zero hanging handles.

## Running Tests

```bash
npm test
```

## Pull Requests

1. Fork the repository and create a focused branch.
2. Add or update end-to-end tests in `test/run.mjs` covering your change.
3. Run `npm test` and confirm 100% pass with exit code 0.
4. Open a pull request describing the problem and verification steps.
