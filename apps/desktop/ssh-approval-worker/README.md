# SSH approval Worker

This standalone Cloudflare Worker serves a small WebAuthn approval page and transports short lived SSH approval requests between the Bitwarden desktop Mac flow and a browser. It does not receive request-specific display text, application names, SSH key names, host fingerprints, vault data, raw approval tokens, or device secrets.

The page always displays this warning before the controls:

> This page does not show which app or SSH key is requesting approval. Approve only if you just started an SSH action on your Mac.

## Security boundaries

- `deviceId`, request IDs, approval tokens, and device secrets must be 32 bytes from a cryptographically secure random generator, encoded as unpadded base64url. The Worker validates the device ID and request ID lengths. It stores only SHA-256 hashes of device secrets and approval tokens.
- Device enrollment is the only unauthenticated write. `POST /api/device` binds a device ID to one device-secret hash once; duplicate registration returns `409`.
- Mac calls after enrollment use both `Authorization: Bearer <deviceSecret>` and `X-Device-Id: <deviceId>`. The ID routes to its Device Durable Object; the supplied secret hash is compared in constant time.
- The public approval token is sent in the URL fragment, which the browser removes from history before making a request. The browser sends the token only in the Authorization header. The Worker stores only its hash.
- All user-visible request detail remains on the Mac. The browser and Worker transport WebAuthn challenges, assertions, and (for pairing) registration data only.
- The Worker does not decide whether a WebAuthn assertion is valid. The Mac must locally verify the assertion challenge, exact origin, RP ID hash, user-presence/user-verification flags, and signature before acting on an approval. For pairing it must also validate the create `clientDataJSON` and `authenticatorData`, compare the locally verified public-key fingerprint with the one being saved, and require the user to confirm that fingerprint locally. The local confirmation acknowledges the displayed key; it is not independent authentication.
- Pairing uses a trust-on-first-use boundary: the user must trust the approval page served by their own Worker during enrollment. A compromised Worker could replace that page and cause it to create an attacker-controlled credential. The Mac-side verification and fingerprint confirmation do not prove that the intended iPhone created the key.
- Each request is stored in a SQLite-backed Durable Object and deleted at its expiration alarm. The result is available only until the request's `expiresAt`; the Mac should poll promptly and frequently enough to receive a response before then.
- The public API returns the same empty `410` response for a bad token, unknown request, or expired request. No request bodies, IDs, tokens, SSH details, or assertions are logged.

SHA-256 here is used only to store and compare authentication tokens. The Worker contains no encryption logic.

## API

All request and response bodies are JSON except empty error responses. Responses include `Cache-Control: no-store` and the configured security headers. Request JSON bodies are limited to 32 KiB.

### Enroll a device

`POST /api/device` is the initial unauthenticated registration call.

```json
{
  "deviceId": "<32 random bytes, base64url>",
  "deviceSecret": "<32 random bytes, base64url>"
}
```

The Worker hashes `deviceSecret` and stores the hash once in the Device Durable Object keyed by `deviceId`. It returns `201` on first registration and `409` if that ID was already registered. The raw secret is never stored. A Cloudflare Rate Limiting binding allows approximately 10 enrollment requests per 60 seconds per client IP at each Cloudflare location; the limit is eventually consistent and is abuse friction, not a strict global quota.

### Create a request from the Mac

`POST /api/requests` requires `Authorization: Bearer <deviceSecret>` and `X-Device-Id: <deviceId>`.

```json
{
  "requestId": "<32 random bytes, base64url>",
  "tokenHash": "<lowercase hex SHA-256 of a separate 32-byte random token>",
  "expiresAt": 1796500000000,
  "challenge": "<WebAuthn challenge, base64url>",
  "mode": "approve",
  "credentialId": "<optional base64url credential ID>"
}
```

`expiresAt` must be in the future and no more than two minutes away. `challenge` must contain 16 to 64 bytes. `mode` is `approve` or `pair`. For `pair`, send a distinct `pairAssertionChallenge` (also 16 to 64 bytes) for the second WebAuthn assertion:

```json
{
  "requestId": "<32 random bytes, base64url>",
  "tokenHash": "<lowercase hex SHA-256>",
  "expiresAt": 1796500000000,
  "challenge": "<create challenge, base64url>",
  "mode": "pair",
  "pairAssertionChallenge": "<distinct assertion challenge, base64url>"
}
```

The Worker sets `rpId` from its `RP_ID` configuration; callers cannot select it. Request IDs are unique. A successful creation returns `202`.

### Load the public page and request details

The Mac opens `/r/<requestId>#token=<base64url-token>`. The static page removes the fragment from browser history, then calls:

`GET /api/requests/<requestId>` with `Authorization: Bearer <token>`.

A successful response contains:

```json
{
  "mode": "approve",
  "challenge": "<base64url>",
  "rpId": "approve.taiyang.eu.org",
  "credentialId": "<optional base64url>",
  "expiresAt": 1796500000000
}
```

Pair requests also return `pairAssertionChallenge`. The page displays only generic fixed copy and the warning above; it does not receive request-specific display content. Approve mode calls `navigator.credentials.get()` with the supplied challenge and optional credential ID. Pair mode calls `navigator.credentials.create()` and then `navigator.credentials.get()` with the separate pairing assertion challenge and the newly created credential ID. Denial sends `{ "decision": "deny" }`.

Bad tokens, unknown IDs, and expired requests all return an empty `410` response.

### Submit a browser answer

`POST /api/requests/<requestId>` uses the same bearer token.

Approve mode requires an assertion; it cannot be approved with a decision flag:

```json
{
  "assertion": {
    "credentialId": "<base64url>",
    "authenticatorData": "<base64url>",
    "clientDataJSON": "<base64url>",
    "signature": "<base64url>",
    "userHandle": "<optional base64url>"
  }
}
```

Pair mode requires both the create result and the second assertion:

```json
{
  "registration": {
    "credentialId": "<base64url>",
    "publicKey": "<base64url DER SubjectPublicKeyInfo>",
    "publicKeyAlgorithm": -7,
    "clientDataJSON": "<base64url from the create response>",
    "authenticatorData": "<base64url from the create response>"
  },
  "assertion": {
    "credentialId": "<base64url>",
    "authenticatorData": "<base64url>",
    "clientDataJSON": "<base64url>",
    "signature": "<base64url>",
    "userHandle": "<optional base64url>"
  }
}
```

The Mac verifies the create ceremony's type, challenge, exact origin, RP ID hash and verification flags, then verifies the second assertion signature against that public key and challenge. It must prompt for local fingerprint confirmation before storing or using a paired credential. These checks do not remove the trust-on-first-use limitation described above. The Worker validates payload shape and size, atomically accepts only one answer, and forwards the answer to the Mac; it does not authorize the result.

### Poll or cancel from the Mac

`GET /api/requests/<requestId>/result` requires the device Authorization and `X-Device-Id` headers. It returns one of:

```json
{ "status": "pending" }
{ "status": "answered", "assertion": { "credentialId": "...", "authenticatorData": "...", "clientDataJSON": "...", "signature": "..." } }
{ "status": "denied" }
{ "status": "expired" }
{ "status": "cancelled" }
```

A pairing result includes both `registration` and `assertion`. Unknown or already-expired storage is reported as `expired` after device authentication.

`POST /api/requests/<requestId>/cancel` requires the same device headers. It cancels a pending request and is idempotent for a request already cancelled, completed, or expired.

## Local verification

From this directory:

```sh
npm ci
npm run types
npm run typecheck
npm run deploy:dry-run
npm run dev -- --local --var RP_ID:localhost
```

The local WebAuthn RP ID is `localhost`; production uses `approve.taiyang.eu.org`. Local Durable Object data is stored in `.wrangler/` and excluded from Git. The dry run packages the Worker and static page without deploying it.

## Workers Builds

This package is intentionally outside the repository's npm workspaces. For Workers Builds, connect the repository and set the project root directory to `apps/desktop/ssh-approval-worker`. Set the branch to `ssh-approval-worker`; use a watch path of `apps/desktop/ssh-approval-worker/**` so changes elsewhere in the monorepo do not trigger a build. Use the build command `npm ci && npm run types && npm run typecheck` and the deploy command `npx wrangler deploy`. Preview builds are off because the Worker disables preview URLs. Each push to `ssh-approval-worker` that touches this folder deploys to `approve.taiyang.eu.org`.

<!-- Workers Builds root directory: apps/desktop/ssh-approval-worker; watch path: apps/desktop/ssh-approval-worker/** -->
