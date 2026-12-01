# fayda-demo

A lightweight Go implementation demonstrating Ethiopia's Fayda National ID OIDC authentication flow ("Sign in with Fayda"), built with the standard `net/http` package.

![Sign in with Fayda demo](docs/demo.png)
<!-- TODO: add a short screen recording. Blur the name, email and sub. -->

## What it does

1. Redirects the user to Fayda with PKCE (S256), `state` and `nonce`
2. Handles the callback and checks `state`
3. Exchanges the authorization code using a private-key JWT client assertion
4. Verifies the ID token signature, issuer, audience, expiry and `nonce`
5. Fetches the user info and verifies its signature
6. Shows the verified name, email and `sub`

This is a learning and demo project, not production code. It targets the Fayda sandbox.

## Run it

You need Go 1.22 or later.

1. Get the sandbox test client credentials from [partner.fayda.et/docs](https://partner.fayda.et/docs).
2. Copy `.env.example` to `.env` and fill in the values:

   | Variable | Meaning |
   |---|---|
   | `CLIENT_ID` | OIDC client ID |
   | `REDIRECT_URI` | `http://localhost:3000/callback` for Test Client 1 |
   | `AUTHORIZATION_ENDPOINT` | Fayda authorization endpoint |
   | `TOKEN_ENDPOINT` | Fayda token endpoint (also used as the assertion `aud`) |
   | `USERINFO_ENDPOINT` | Fayda user info endpoint |
   | `PRIVATE_KEY` | Base64-encoded private JWK |
   | `ISSUER` | Expected `iss`: `https://esignet.ida.fayda.et/v1/esignet` |
   | `DISCOVERY_URL` | Optional. Overrides the derived discovery address |

3. Start the server:

   ```
   go run .
   ```

4. Open http://localhost:3000, click **Sign in with Fayda**, enter a test FAN and the sandbox OTP, and accept the consent screen. Select **Full Name** and **Email Address** on the consent screen, or the demo will show them empty.

Run the tests with `go test ./...`.

## Project layout

| File | Purpose |
|---|---|
| `main.go` | Server and routes |
| `config.go` | Loads and validates environment variables |
| `pkce.go` | Verifier, challenge, random values |
| `session.go` | In-memory store for one sign-in attempt |
| `login.go` | Builds the authorization URL and starts the flow |
| `assertion.go` | Parses the private key and signs the client assertion |
| `callback.go` | Callback handler and token exchange |
| `discovery.go` | Discovery document and JWKS loading |
| `verify.go` | ID token and user info verification |

## What I learned: Go vs. the Node and Python examples

The official examples are in Node and Python. Go's stricter libraries surfaced several details:

- **RSA key consistency.** Go rejected the sandbox JWK with `invalid CRT coefficient`. The key is now rebuilt from `n`, `e`, `d`, `p` and `q`, and Go recomputes the rest.
- **Client assertion header.** TODO: confirm what fixed `invalid_client` for you, for example "the assertion was only accepted after removing the `kid` header", then say so here.
- **JWKS certificates.** The key set contains an `x5c` certificate with a negative serial number. Go's x509 parser rejects it, so `x5c` is ignored and only the public key (`n`, `e`) is used.
- **Token algorithm.** The docs say RS256, but the ID token and user info are signed with PS256. Both are accepted. Never accept `none` or symmetric algorithms.
- **Issuer.** The token's `iss` is `https://esignet.ida.fayda.et/v1/esignet`, which doesn't match the issuer in the discovery document, so the expected issuer is configured explicitly.
- **Empty user info fields.** Name and email came back empty until I selected them on the consent screen. The optional claims are only shared if the user selects them.
- **Single-use everything.** The authorization code and the sign-in session can only be used once, so every retry has to start from the home page. Refreshing the callback URL always fails.
- **Errors without a body.** The user info endpoint explains failures in the `WWW-Authenticate` response header, not in the body, so the code logs that header.

## Limitations

- Encrypted user info (JWE) is not implemented
- Sessions live in memory and are lost on restart
- The cookie has no `Secure` flag (add it behind HTTPS)
- The key set is fetched on every login (no caching)
- Sandbox only

## Security notes

- Never commit `.env`. It holds a private key.
- Tokens and keys are never logged.
- The authorization code and the sign-in session are single use.

## Reference

- [Fayda partner portal](https://partner.fayda.et/docs)
- [RFC 7636: PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)

## License

MIT