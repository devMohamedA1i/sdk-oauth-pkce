# sdk-oauth-pkce

Pure-TypeScript OAuth 2.0 PKCE helpers: verifier/challenge (S256), state guard, authorize-URL builder, and a token-refresh lock. Written in TypeScript for TypeScript SDK primitives, auth, telemetry, and developer tooling, it runs locally and is fully testable offline with Vitest.

## Problem

Public OAuth clients need PKCE to bind authorize and token calls. This kit generates verifiers, derives S256 challenges, guards state, and dedupes refreshes.

## Quickstart

1. Install:

```bash
npm install
```

2. Use it:

```ts
import { createPkcePair, buildAuthorizationUrl } from './src/index';
const pair = createPkcePair();
```

3. Run checks:

```bash
npm run lint && npm test && npm run build
```

## Architecture

Challenges use SHA-256 over the verifier (base64url, RFC 7636). State comparison is constant-time; RefreshLock coalesces concurrent refresh promises into one flight.

## Usage

```ts
import { RefreshLock } from './src/index';
const lock = new RefreshLock();
const token = await lock.run(() => refreshToken());
```

## License

Apache-2.0. See [LICENSE](LICENSE).
