# Identity Provider (IdP): Developer Guide

This document provides a detailed technical overview of the integrated Identity Provider in Nauthilus, covering OIDC,
SAML2, and the modern HTMX-based frontend. It is intended for developers who want to understand the internal signal
flows, component interactions, and the overall design of the IdP.

Related architecture and flow documents:

1. [Browser session contract](development/browser_session_contract.md)
2. [IdP and MFA flow](development/idp-mfa-flow.md)
3. [SAML SLO test strategy](saml_slo_test_strategy.md)
4. [Multiple HTTP listeners, tenants and domains](multi_tenancy.md)

## 1. High-Level Architecture

The Nauthilus IdP is designed as a modular, lightweight, and built-in Identity Provider. It is
fully integrated into the Nauthilus core, leveraging existing authentication and backend logic.

### Core Philosophy

- **Modular**: Protocol-specific logic (OIDC, SAML2) is separated from core identity management.
- **Backend-Agnostic**: Works with LDAP, Lua, or any future backend through the `BackendManager` interface.
- **Modern UI**: Uses a "no-build" frontend stack (HTMX, Tailwind CSS, DaisyUI) for a responsive and maintainable user
  experience.
- **GitOps-Ready**: Configuration is stored in the main `nauthilus.yaml`, allowing for declarative management of clients
  and service providers.

### Component Map

- **`server/core/cookie/`**: The canonical browser-session boundary. It validates or creates the opaque v1 envelope,
  loads the typed `SessionAnchor`, rotates session handles after authentication, and performs tombstone-first
  revocation.
- **`server/sessionstate/`**: The only browser-flow persistence authority. It provides typed, revision-bound Redis
  repositories for anchors, OIDC and SAML flows, enrollment, step-up, WebAuthn ceremonies, recovery, consent grants,
  and logout indexes.
- **`server/idp/flow/`**: The protocol flow engine. `Controller`, `TypedStore`, `State`, and the transition policy move
  typed OIDC and SAML records through their allowed steps. There is no browser-cookie fallback store.
- **`server/idp/`**: The protocol and identity core. It resolves clients and service providers, performs backend-bound
  user lookup, maps claims, issues tokens, and owns the cookie-free token and device-code stores.
- **`server/core/auth_application_service.go`**: The transport-neutral authentication and identity application
  boundary. IdP adapters use its typed operations instead of constructing an independent authentication pipeline.
- **`server/core/authn_application_adapter.go`** and **`server/policy/decision/service/`**: The generation-backed
  production admission adapter and shared checkpoint runtime. Every IdP entry
  selects an exact host-owned internal caller profile and maps only protocol, transport, OIDC-client or SAML-SP,
  localization, correlation, requested-attribute, and backend-affinity facts needed by that operation.
- **`server/handler/frontend/idp/`**: The browser-facing composition layer. Its sole route registrars install canonical
  checkpoints and dispatch to canonical login, MFA, OIDC, SAML, device, consent, and logout handlers.
- **`server/handler/mfa_backchannel/`**: The separately authenticated machine MFA API under
  `/api/v1/mfa-backchannel/*`. It does not use browser session state.
- **`server/idp/redis_storage.go`**: Volatile protocol storage for authorization codes, refresh-token families, and
  other cookie-free token operations.
- **`server/core/auth.go`**: The existing authentication engine executed behind the common application boundary.

The application boundary does not own browser or protocol state. `SessionAnchor`, OIDC/SAML flow, consent, step-up,
MFA enrollment, delayed-response latch, and WebAuthn ceremony records remain in their canonical IdP/session packages.
Handlers apply the detached application outcome to those typed records after evaluation; generic target input never
captures the records themselves. Specialized ceremony and claim-release adapters are projections or side-effect
boundaries, not second policy evaluators.

The common application boundary, adapter, and Decision Service are active in one production generation. The top-level
`policy` root supplies the sole catalog and admission authority, and publication replaces the complete generation only
after preparation and validation succeed.

### Canonical Browser Session Model

The browser carries only an authenticated, opaque v1 envelope. It does not carry identity data, client IDs, scopes,
redirect URIs, MFA decisions, consent state, or protocol payloads. The envelope selects one server-side
`SessionAnchor`; every child object is a typed Redis record owned by that anchor or by an explicitly documented
long-lived identity binding.

```mermaid
flowchart LR
    B[Browser] -->|opaque v1 envelope| M[Canonical middleware]
    M --> A[(SessionAnchor)]
    M --> C{Route checkpoint}
    C -->|Protocol entry| N[Create or resume an anchor]
    C -->|Continuation| V[Require a valid existing anchor]
    N --> H[Canonical handler]
    V --> H
    H --> O[(OIDCFlow)]
    H --> S[(SAMLFlow)]
    H --> U[(StepUp or Enrollment)]
    H --> W[(WebAuthn Ceremony)]
    H --> G[(ConsentGrant or LogoutIndex)]
    H --> I[Identity and protocol services]
```

`Protocol entry` is used only where a new browser journey may legitimately begin, for example OIDC authorization,
device verification, SAML SSO, or an inbound SAML LogoutRequest. `Continuation` is used where an existing bound
session and flow must already exist. A missing, malformed, or legacy browser representation is rejected and purged
before the endpoint handler runs.

### Hard Cutover and Legacy Retirement

There is one executable browser-session architecture. The production composition root registers only the canonical
Frontend, OIDC, and SAML route families. Old browser cookies and old Redis keys are inert residue: runtime code must
never read, adopt, translate, refresh, or delete them.

```mermaid
flowchart TD
    R[Browser request] --> E{Canonical v1 envelope valid?}
    E -->|yes| H[Canonical handler]
    E -->|no, absent continuation, malformed, or legacy| P[Purge browser representations]
    P --> X[Reject and restart]
    H --> V[(Current-v1 typed Redis only)]
    L[(Legacy Redis residue)] -. never read by runtime .-> X
    O[Operator retirement tool] -->|dry-run by default; explicit apply| L
```

The fixed-allowlist operator tool under `contrib/session-keyspace-retirement` is the only permitted legacy-key
retirement path. It is not imported by the server and does not turn legacy records into current-v1 sessions.

### Verification and Management Backchannels

The browser-session cutover does not remove authenticated management APIs. In
particular, `DELETE /api/v1/cache/flush` and
`DELETE /api/v1/cache/flush/async` remain cookie-free backchannels protected by
the required administration or security scope. They do not read the canonical
browser envelope and never fall back to a legacy cookie manager.

The split identity-proxy proof under `contrib/identity-proxy-e2e` is the
executable integration contract. Its `smoke` target validates profile
invariants, gRPC authority operations, generated OpenAPI cache-flush bindings,
Redis isolation, browser OIDC/device/MFA journeys, SAML, and post-browser
single-use state:

```console
contrib/identity-proxy-e2e/scripts/run.sh profile-check
contrib/identity-proxy-e2e/scripts/run.sh smoke
```

For split edge/authority deployments, the additive gRPC `AuthResponse` fields
also carry the canonical identity material required after primary
authentication: unique identity reference, display name, groups, group DNs,
and the TOTP-recovery attribute name. The edge combines these with the opaque,
authority-bound backend reference; it does not reconstruct identity or backend
selection from browser state.

For an interactive loopback-only browser check, the companion
`nauthilus-tests` repository contains `local-browser.yml` and
`scripts/local-browser.sh`. That profile uses only the in-memory test backend,
a dedicated Redis prefix, public fixture credentials, and the current sibling
Nauthilus source tree; it does not include the nested Kubernetes repository.
Besides the basic consent journey, `scripts/local-browser.sh delayed-url`
selects a TOTP-required `delayed_response` client for an interactive
fail-latched check.

## 2. Signal Flow Diagram

The following diagram shows the production convergence contract. The application and protocol-state path enters the
same active Decision Service generation used by the Policy transports.

```mermaid
sequenceDiagram
    participant B as Browser
    participant M as Canonical middleware
    participant A as SessionAnchor
    participant H as Canonical handler
    participant F as Typed flow store
    participant I as IdP core
    participant P as Auth application
    participant D as Shared Decision Service
    participant E as Selected backend
    B->>M: Request plus opaque envelope
    alt permitted protocol entry without an envelope
        M->>A: Create current-v1 anchor
    else continuation
        M->>A: Validate envelope and load anchor
    end
    M->>H: Dispatch only after the checkpoint succeeds
    H->>F: Start or load a revision-bound typed record
    H->>I: Map protocol operation and explicit facts
    I->>P: Authenticate or look up identity
    critical Active generation-backed policy evaluation
        P->>D: Admit exact internal caller and open shared checkpoints
        D-->>P: Admitted checkpoint session
    end
    P->>E: Execute with explicit backend affinity
    E-->>P: Identity and attributes
    critical Active generation-backed policy evaluation
        P->>D: Complete final checkpoint with detached outcome
        D-->>P: Terminal decision
    end
    P-->>I: Typed application outcome
    I-->>H: Protocol projection
    H->>F: CAS transition or atomic consume
    H->>A: Commit identity, assurance, indexes, or revocation
    H-->>B: Render, redirect, token, assertion, or terminal result
```

## 3. Detailed Signal Flows

### 3.1 OIDC Authorization Code Flow

This is the primary flow for modern applications. It ensures that user credentials never touch the client application.

**Security Note:** The authorization request is stored only in typed Redis state. The browser receives an opaque flow
ticket in local continuation URLs, but the ticket has no authority without the matching canonical envelope,
`SessionAnchor`, record ownership, revision, and request bindings. Validated client redirect targets are never accepted
from an untrusted continuation parameter.

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as OIDC Handler
    participant F as Frontend Handler
    participant I as IdP Core
    participant R as Redis
    participant P as Auth Application
    participant D as Shared Decision Service
    Note over B, D: Initial Authorization Request
    B ->> H: GET /oidc/authorize?client_id=...&scope=openid...
    H ->> I: FindClient(clientID)
    I -->> H: Client Config
    H ->> H: Validate Redirect URI
    H ->> R: Start typed OIDCFlow and index it in SessionAnchor
    H ->> B: 302 Redirect to /login?flow=opaque-ticket
    Note over B, D: Authentication Phase
    B ->> F: GET /login
    F ->> R: Load bound OIDCFlow through typed store
    F -->> B: Render idp_login.html (HTMX)
    B ->> F: POST /login (username, password)
    F ->> R: Reload revision-bound OIDCFlow
    F ->> I: Authenticate with typed protocol context
    I ->> P: Authenticate(AuthInput, OIDC internal profile)
    critical Active generation-backed policy evaluation
        P ->> D: Admit and run shared authn checkpoints
        D -->> P: Terminal auth decision
    end
    P -->> I: Typed password outcome plus selected backend affinity
    Note right of I: Delayed response may defer a normal password failure when a bound factor exists
    I -->> F: Success, terminal failure, or fail-latched candidate
    F ->> R: Commit identity on success, or create an unauthenticated fail-latched StepUp
    F ->> B: 302 Redirect to /login/totp?flow=opaque-ticket
    B ->> F: POST /login/totp (code)
    F ->> R: Verify and atomically complete or consume StepUp
    F ->> R: Advance parent OIDCFlow
    F ->> B: 302 Redirect to /oidc/authorize?flow=opaque-ticket
    Note over B, D: Consent & Code Issuance
    B ->> H: GET /oidc/authorize?flow=opaque-ticket (user now logged in)
    H ->> R: Check identity-client-scope-bound ConsentGrant
    H ->> B: 302 Redirect to /oidc/consent?flow=opaque-ticket when needed
    B ->> F: GET /oidc/consent?flow=opaque-ticket
    F -->> B: Render idp_consent.html
    B ->> F: POST /oidc/consent (Accept plus flow ticket)
    F ->> R: Persist ConsentGrant and single-use authorization code
    F ->> R: Consume typed OIDCFlow
    F ->> B: 302 Redirect to client_redirect_uri?code=...
    Note over B, D: Token Exchange
    B ->> H: POST /oidc/token (code, client_secret)
    H ->> R: GetSession(code)
    R -->> H: sessionData
    H ->> I: IssueTokens(ctx, sessionData)
    I ->> I: Sign JWTs (RS256)
    I -->> H: {access_token, id_token, refresh_token, expires_in}
    H ->> R: DeleteSession(code)
    H -->> B: 200 OK (JSON Tokens)
    Note over B, D: Refresh Token Flow
    B ->> H: POST /oidc/token (grant_type=refresh_token, refresh_token=...)
    H ->> R: GetRefreshToken(rt)
    R -->> H: sessionData
    H ->> I: ExchangeRefreshToken(ctx, rt)
    I ->> R: DeleteRefreshToken(rt)
    I ->> I: IssueTokens(ctx, sessionData)
    I ->> R: StoreRefreshToken(new_rt, sessionData)
    I -->> H: {access_token, id_token, refresh_token, expires_in}
    H -->> B: 200 OK (JSON Tokens)
```

### 3.1.1 Canonical Envelope and Typed Redis State

The browser envelope and the server-side flow ticket solve different problems:

| Object | Location | Purpose | Contains business state |
| --- | --- | --- | --- |
| Canonical v1 envelope | Browser cookie | Authenticated reference to one browser session and key epoch | No |
| `SessionAnchor` | Redis | Identity, backend affinity, assurance, expiry, and bounded child indexes | Yes |
| Flow ticket | Local URL parameter | Opaque selector for one child record | No |
| Typed child record | Redis | OIDC/SAML request binding, step-up, enrollment, ceremony, or recovery state | Yes |
| `ConsentGrant` | Redis | Identity-client-scope-bound remembered consent | Yes |
| `LogoutIndex` | Redis | Bounded set of issued OIDC client sessions for this browser session | Yes |

Every mutation is revision-bound. Terminal operations atomically consume a record and remove its anchor index where
required, so a replay cannot issue a second code, assertion, device authorization, or MFA completion. No active browser
path reads `cookie.Manager`, legacy session keys, `ReferenceAdapter`, or `HybridStore`.

```mermaid
stateDiagram-v2
    [*] --> Start
    Start --> Login
    Login --> Enrollment: required method missing
    Enrollment --> Login: method registered
    Login --> StepUp: assurance required
    StepUp --> Consent: proof accepted
    Login --> Consent: assurance already sufficient
    Consent --> Callback: approved
    Consent --> Denied: denied
    Callback --> Consumed: atomic terminal consume
    Consumed --> [*]
    Denied --> [*]
```

### 3.1.2 Target Identity and MFA Identity Are Separate

The canonical anchor distinguishes the identity that receives the OIDC or SAML result from the identity whose factor
is verified. For an ordinary login both projections are identical. For a formatted Master-User login, however, the
target account remains the claim and assertion subject while TOTP, WebAuthn, or recovery-code verification uses the
Master User's separately bound MFA identity and backend capability.

Both projections are published atomically after a successful password authentication. A factor verifier never derives
its principal from the submitted login string, from browser data, or from a legacy session manager. OIDC claims, SAML
attributes, consent, and logout continue to use only the target identity; MFA verification uses only the bound MFA
identity and MFA backend affinity.

The MFA self-service portal refuses formatted Master-User logins. The portal manages the second factors of one
account, and a Master-User login would separate that account from the one proving MFA. The attempt fails as an
ordinary invalid login before any password check, and the server logs `Refused master-user login on the self-service
portal`. The passwordless portal login refuses Master Users as well (with a decoy ceremony, like OIDC and SAML).

An OIDC or SAML session of a formatted Master-User login cannot open the portal either. The session names the target
account, but the Master User proved its second factor, so the portal entry and every protected self-service route
answer HTTP 403 with the page "Self-Service Not Available" instead of showing or changing the target's factors. The
Master User manages its own factors through a plain login with its own account name.

A `require_mfa` policy is checked against the factors of the MFA identity, so a Master-User login needs the Master
User's enrolled factors. A Master-User session never enrolls a factor: the factor would belong to the Master User
while the session belongs to the target. A missing required factor therefore ends the login with the page
"Authentication method unavailable" (HTTP 409) before any enrollment record is written.

```mermaid
flowchart LR
    P[Successful password authentication] --> C[Atomic canonical login completion]
    C --> T[Target identity and backend affinity]
    C --> M[MFA identity and MFA backend affinity]
    T --> O[OIDC claims, SAML assertion, consent, logout]
    M --> F[TOTP, WebAuthn, or recovery verification]
    F --> A[Canonical assurance for the target browser session]
```

### 3.1.3 Delayed Response Without Premature Authentication

`delayed_response` remains supported, but it no longer depends on a legacy pre-authentication cookie. Static OIDC
clients and SAML service providers enable it per client; dynamic clients inherit it from the registration profile,
which `NauthilusIDP.IsDelayedResponse` resolves authoritatively. A normal password
failure may proceed to a factor challenge only when the selected backend returned a bounded identity snapshot and at
least one usable factor. The browser anchor remains unauthenticated and has assurance level zero throughout that
challenge.

In a split edge/authority deployment, a password-failure snapshot is treated as partial even when it already contains
an account name. The edge performs an explicit identity lookup and then loads only the authority's public MFA summary
through the returned opaque backend reference. TOTP secrets, recovery codes, and private WebAuthn material never cross
that boundary.

The pending identity, selected backend affinity, parent flow, allowed factor methods, and `fail_latched` outcome live in
one revision-bound `StepUpRecord`. A valid factor proof consumes that record exactly once and returns the original
authentication failure. It never promotes the pending identity into the `SessionAnchor`, never creates assurance, and
never issues an OIDC code or SAML assertion. Brute-force, environment, policy-terminal, unknown-user, and no-factor
failures are not deferred.

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Canonical frontend
    participant A as Selected authority or backend
    participant R as Typed Redis state
    B->>F: Password login
    F->>A: Authenticate with typed protocol context
    A-->>F: Normal password failure plus bounded known identity
    alt delayed_response enabled and a bound factor exists
        F->>R: Mark parent fail_latched
        F->>R: Create parent-bound StepUp with pending identity and backend affinity
        F-->>B: Redirect to the allowed MFA method
        B->>F: Submit factor proof
        F->>A: Verify against the same backend affinity
        A-->>F: Factor accepted
        F->>R: Atomically consume StepUp
        Note over F,R: Anchor stays unauthenticated and assurance stays zero
        F-->>B: Generic authentication failure (HTTP 401)
    else no safe delayed path
        F-->>B: Generic authentication failure
    end
```

Focused handler contracts prove fail-latched TOTP, WebAuthn, and recovery-code completion, including unauthenticated
anchor state, one verifier call, terminal consume, parent-flow latching, and replay rejection. The split identity-proxy
browser suite additionally exercises all three factor types with ordinary and Master-User identities, plus no-factor
`delayed_response` rejection.

### 3.1.3a Passwordless Login With a Security Key

A passwordless login replaces the password with a user-verified WebAuthn assertion: the user enters only the account
name, clicks **Sign in with a security key**, and confirms with the registered security key and its PIN or biometric.
Credentials are those registered for WebAuthn MFA; no discoverable credential (passkey autofill) is required.

The login is opt-in. `identity.mfa.webauthn.passwordless_login` sets the default (`false`), a tenant overrides it with
`tenants.<name>.identity.webauthn.passwordless_login`, and OIDC clients, SAML service providers, and the dynamic client
registration profile set their own `passwordless_login`; unset peer settings inherit the effective default. The login of
the MFA self-service portal has no peer and follows the effective default directly. The login form offers the button
only when all of these hold, and `POST /login/passwordless` refuses the start otherwise:

- the flow belongs to an OIDC client or SAML service provider that allows passwordless login, or it is the
  self-service portal login and the effective default allows it;
- the flow is no OIDC device verification (its completion path is separate);
- the serving tenant has a WebAuthn relying party;
- the flow's MFA policy accepts the method `passwordless` at its required level (at least 1): a set `supported_mfa`
  names `passwordless`, and `mfa_policy.levels.passwordless` is not below `required_mfa_level`. The portal's policy
  is its entry confirmation: any method of level 1 or more under the identity-wide `mfa_policy.levels`.

The configuration loads without these: a client with `passwordless_login: true` whose policy does not accept
`passwordless` simply shows no button, and its starts answer HTTP 403.

```yaml
identity:
  mfa:
    webauthn:
      passwordless_login: false     # default for clients and service providers; the self-service portal follows it
  oidc:
    clients:
      - client_id: webmail
        passwordless_login: true
        supported_mfa: [ totp, webauthn, passwordless, recovery_codes ]
```

**Assurance.** A completed passwordless login earns the method `passwordless` with the default level 4, above
`webauthn` (3). When only `passwordless` reaches the required level of a step-up after a password login, the WebAuthn
challenge requires user verification and earns `passwordless` as well, so `required_mfa_level: 4` is reachable there
too. A `passwordless` proof also satisfies a `supported_mfa` list that names only `webauthn`. `required_mfa_level: 4` leaves users without a
security key no method. Custom `mfa_policy.levels` keep `passwordless: 4` unless they set it, also when they raise
`webauthn` above it. `passwordless` is valid in `supported_mfa` and `mfa_policy.levels`, not in `require_mfa`:
enrollment stays `require_mfa: [webauthn]`. The passwordless proof of an OIDC or SAML login is scoped to its client or
service provider; MFA self-service still requires its own `self-service` step-up. A passwordless login to the
self-service portal earns its proof in the `self-service` scope instead: it is the portal's entry confirmation, so the
portal opens without a second key prompt, and changes need no further step-up while the proof is fresh (ten minutes),
as after any other portal confirmation.

**Flow.** The start creates a `passkey_pending` step-up bound to the parent flow, which waits with the outcome
`passkey_pending`. The security-key page runs a ceremony that requires user verification. Its success rotates the
session once, publishing the identity and the `passwordless` assurance together, and returns the browser to the login
page of the flow, which resumes it like after a password login; the self-service portal login opens the portal
directly. **Use password instead** (`POST
/login/passwordless/cancel`), any later submission on the flow, and the fifth rejected security key release the flow
back to the password form.

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Canonical frontend
    participant A as Selected authority or backend
    participant R as Typed Redis state
    B->>F: POST /login/passwordless (username)
    F->>A: Passkey identity lookup (entry point idp-passkey-identity)
    alt account can sign in with a security key of this relying party
        F->>R: Create passkey_pending StepUp with pending identity
    else unknown account or no usable security key
        F->>R: Create decoy StepUp under a pseudonymous subject
    end
    F-->>B: Redirect to /login/webauthn
    B->>F: Begin and finish a user-verified assertion
    alt real StepUp and verified assertion
        F->>R: One rotation with identity and passwordless assurance
        F-->>B: Redirect to the flow's login page (resumes OIDC or SAML) or to the self-service portal
    else rejected key or decoy
        F->>R: Count the failure, release the flow on the fifth
        F-->>B: Generic rejection (HTTP 400; the fifth answers 401 with a redirect to the password form)
    end
```

**Account enumeration.** Accounts that cannot sign in this way get a decoy step-up that behaves like a real one and
never completes. Every allow list is padded to at least three entries with filler credential IDs derived by HKDF from
the envelope key, per relying party and lowercased account name, and ordered by ID. Fillers use the ID lengths
16, 20, 32, and 64 bytes. They announce the transports of the account's first real credential; a decoy uses one of
the transport sets `nfc+usb`, `usb`, or `hybrid+internal` per account name. Known residuals:

- Answer time still tells existing from unknown accounts, as on the password path.
- An allow list tells a real account when its credentials were stored without transports or with a combination
  outside the three decoy sets, have an ID length outside the filler set, number more than three, or announce
  different transports.
- Rotating the envelope key changes every filler but no real credential ID.
- Fillers of a real account follow its backend account name; fillers of a decoy follow the typed name, so aliases
  give different lists for decoys only.

**Limits.** Starts are limited per client IP (burst 5, 0.2 per second) and so are passwordless ceremonies; both
limiters are local to one instance. The fifth rejected security key of a step-up releases the flow. Passwordless failures do not
enter the account-wide MFA attempt budget or the brute-force buckets, so a stranger who knows a user name cannot
exhaust them. In a split edge/authority deployment the authority rewrites remote lookups to the backchannel MFA
backend entry point, so only edge-side policy sees `idp-passkey-identity`; carrying it to the authority would be a
protocol change.

**Events.** Verification events of a passwordless login carry `method: passwordless`. They keep `factor_role:
second_factor` so that support history and its API read them like other verification events; the reserved role
`primary` is not written yet.

### 3.1.4 CSRF Protection

All IdP frontend pages use CSRF protection via a custom middleware (`server/middleware/csrf`). The CSRF token is:

- Generated server-side via `csrf.Token(ctx)` (double-submit cookie pattern with masked tokens)
- Passed to templates as `{{ .CSRFToken }}`
- Sent as `X-CSRF-Token` header for HTMX and fetch() requests
- Validated on unsafe methods (POST, PUT, DELETE, PATCH) by comparing the masked request token against the cookie token

**Protected endpoints:**

- Login pages (`/login`, `/login/:languageTag`)
- MFA pages (`/login/totp`, `/login/webauthn`, `/login/mfa`, `/login/recovery`)
- Consent pages (`/oidc/consent`, `/oidc/consent/:languageTag`)
- Device consent pages (`/oidc/device/consent`, `/oidc/device/consent/:languageTag`)
- Device verification pages (`/oidc/device/verify`, `/oidc/device/verify/:languageTag`)
- Registration pages (`/mfa/totp/register`, `/mfa/webauthn/register`)
- 2FA Home (`/mfa/register/home`)
- Forced MFA registration (`/mfa/register/continue`, `/mfa/register/cancel`)
- Device management (`/mfa/webauthn/devices`)

**HTMX requests:**

```html
<button hx-delete="/mfa/totp" 
        hx-headers='{"X-CSRF-Token": "{{ .CSRFToken }}"}'>
```

**JavaScript fetch() requests:**

```javascript
const response = await fetch("/mfa/webauthn/register/finish", {
    method: "POST",
    headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": "{{ .CSRFToken }}"
    },
    body: JSON.stringify(data)
});
```

### 3.1.4 Redirect URI Validation Rules

Nauthilus validates `identity.oidc.clients[].redirect_uris` with strict matching plus controlled wildcard and loopback rules:

- Exact string matching is the default.
- A trailing wildcard (`*`) is supported only at the end of the configured URI and only when the configured URI does
  not contain a query (`?`).
- For wildcard matches, query and fragment parts of the requested `redirect_uri` are ignored during prefix matching.
- A full wildcard (`*`) is accepted and matches any `http`/`https` redirect URI. This is strongly discouraged in
  production.
- For native app compatibility, `http` loopback redirect URIs (`127.0.0.1`, `localhost`, `::1`) allow dynamic ports.
  Example: configured `http://127.0.0.1/callback` matches request `http://127.0.0.1:51208/callback`.
- Dynamic loopback port matching is intentionally limited to `http` loopback redirects and does not apply to
  non-loopback
  hosts.

Security hardening notes:

- Wildcard matching is disabled when the incoming `redirect_uri` contains user-info (`user@host`) or unsafe path
  traversal segments (`/../`, including encoded variants).
- Prefer specific redirect URIs over broad wildcard patterns.
- `post_logout_redirect_uri` remains an exact-match check against `post_logout_redirect_uris`.

### 3.1.5 Frontend Security Headers & CSP Nonce

Frontend routes support strict configurable browser security headers via:

- `identity.frontend.security_headers`

Default behavior:

- Headers are enabled when omitted.
- A per-request CSP nonce is generated.
- `{{nonce}}` in `content_security_policy` is replaced with the generated nonce.
- Templates use `nonce="{{ cspNonce . }}"` for inline scripts.

Example:

```yaml
identity:
    frontend:
        security_headers:
            enabled: true
            # Legacy full-string form is still supported.
            # Recommended structured form:
            content_security_policy:
                connect-src:
                    - "'self'"
                    - "https://api.example.test"
                frame-src:
                    - "'self'"
                    - "https:"
                    - "https://widgets.example.test"
                form-action:
                    - "'self'"
                form_action_optional_uris:
                    - "https://idp.example.test"
                    - "http://localhost:8080"
            content_security_policy_report_only: false
            strict_transport_security:
                max_age: 31536000
                include_subdomains: true
                preload: false
            x_content_type_options: "nosniff"
            x_frame_options: "DENY"
            referrer_policy: "no-referrer"
            permissions_policy:
                features:
                    geolocation: "()"
                    microphone: "()"
                    camera: "()"
                    payment: "()"
                    usb: "()"
            cross_origin_opener_policy: "same-origin"
            cross_origin_resource_policy: "same-origin"
            cross_origin_embedder_policy: "unsafe-none"
            x_permitted_cross_domain_policies: "none"
            x_dns_prefetch_control: "off"
```

Type support and composition rules:

- `content_security_policy` accepts either a single `string` or an `object`.
- `permissions_policy` accepts either a single `string` or an `object`.
- `strict_transport_security` accepts either a single `string` or an `object`.
- In CSP object mode, `form_action_optional_uris` extends `form-action`.
- Other security headers in this section remain single-string settings.
- Legacy list syntax for these three headers (`[]string`) is still accepted for backward compatibility.

Merge and precedence behavior:

- If a header is configured as a single string, it is used as-is.
- If a header is configured as an object, Nauthilus composes the final header from secure defaults plus object
  overrides.
- For `content_security_policy` object entries, sources may be configured as one space-separated `string` or as
  `[]string`.
- `content_security_policy` supports the following object keys (complete list):
- `default-src`
- `script-src`
- `style-src`
- `img-src`
- `font-src`
- `connect-src`
- `frame-src`
- `object-src`
- `base-uri`
- `frame-ancestors`
- `form-action`
- `form_action_optional_uris` (appended, deduplicated, to `form-action`)
- `directives` (optional object containing any of the directive keys listed above)
- Missing CSP directives keep secure defaults.
- For `permissions_policy` object entries:
- `features` is a mapping (`feature: value`).
- Direct `feature: value` keys at object root are also supported.
- Missing features keep secure defaults.
- For `strict_transport_security` object entries:
- `max_age` overrides the default max-age.
- `include_subdomains` controls `includeSubDomains` (default remains `true`).
- `preload` toggles `preload`.
- `extra_tokens` appends custom tokens.
- If you need full manual control for any of these headers, use the single-string form.

Defaults and omitted partials:

- If a setting is omitted entirely, secure defaults are applied.
- If object mode is used and some entries are omitted, those entries fall back to secure defaults.

Validation and error handling:

- Invalid types (for example non-string directive sources) fail configuration loading.
- Unknown object keys in `content_security_policy` and `strict_transport_security` fail configuration loading.
- Unknown CSP directives fail configuration loading.
- Invalid `permissions_policy` feature values fail configuration loading.
- Errors are returned during config validation before serving requests.

Backward compatibility:

- Existing configurations that already use full header strings continue to work without changes.

The security-header middleware appends `IDPSection.NativeLoopbackFormActionSources()` to the rendered
`form-action` directive (unless it is `'none'`): wildcard-port loopback sources for dynamic registration and for
static clients with `http` loopback redirects, because RFC 8252 native apps listen on a runtime-chosen port. IPv6
literals are not valid CSP host sources, so `[::1]` redirects are not covered. The login and consent pages of a flow that
ends in a private scheme add that scheme for their own answer only (`securityheaders.AllowFormAction`).

Default `form-action` is `form-action 'self' https:` when no `form_action_optional_uris` are set.
If `form_action_optional_uris` is set, implicit default `https:` is removed and only explicit entries are appended.
If full control is required, set `form-action` directly.

The placeholder `{{nonce}}` is replaced per request. Inline script tags in templates are emitted with this nonce.

### 3.1.6 Central CORS (`runtime.servers.http.cors`)

Cross-origin behavior is configured centrally under `runtime.servers.http.cors` and is independent from frontend security headers.

```yaml
runtime:
    servers:
        http:
            cors:
                enabled: true
                policies:
                    - name: "oidc_discovery"
                      enabled: true
                      path_prefixes: ["/.well-known/"]
                      allow_origins: ["https://app.example.com"]
                      allow_methods: ["GET", "OPTIONS"]
                      allow_headers: ["Authorization", "Content-Type"]
                      expose_headers: []
                      allow_credentials: false
                      max_age: 600
```

Policies are evaluated in order. The first active policy with a matching `path_prefixes` entry is used.
Use explicit origin lists in production.

### 3.1.7 Resource Indicators (RFC 8707) and Delegated User-Token Introspection

A protected resource such as a mail server authenticates as its own confidential static client and introspects
the user access tokens that other clients present to it. Two explicitly configured ways allow this; both live in
the `token_introspection` block of the resource server's client entry (see
[Resource servers introspecting user tokens](#resource-servers-introspecting-user-tokens)):

- **Allowlist.** `clients` names static clients, `dynamic_client_profiles` names dynamic client registration
  profiles (`mail-client-v1`, `open-client-v1`; each must be accepted by the registration), and `managed_clients: true` admits every managed client of the tenant
  (see [Managed OIDC clients](managed_oidc_clients.md)). Plain user tokens of these issuers, obtained without a
  resource indicator, are visible to the resource server.
- **Resource indicators.** `resources` lists the RFC 8707 resource indicators the resource server owns. A resource
  has exactly one owner across all clients. The same allowlist decides which clients may request the resource.

**Token content.** Every user access token (JWT and opaque) carries the issuer-owned claim `azp` with the client
id it was issued to; custom claim mappings cannot set `azp`. Service tokens keep `client_id` and receive no `azp`.
Without resources the audience stays the plain client id string. With resources the audience becomes an array of
the client id followed by the resources, for example `["roundcube-app", "https://mail.example.org/jmap"]`. ID
tokens are unchanged.

**Authorization request.** `GET /oidc/authorize` accepts the multi-valued `resource` parameter. Every value must be
an absolute URI without fragment, registered by a resource server, and requestable by the client; duplicates are
removed. Any other value rejects the request with `invalid_target` (a redirect to the validated redirect URI for
dynamic clients, a plain `400` for static clients). The validated resources travel through the typed flow state
(`resource` metadata), survive login, MFA, and consent resumes, are bound to the consent record, and end up in the
authorization-code session.

**Token endpoint.**

| Grant                | `resource` parameter                                                                                    |
|----------------------|---------------------------------------------------------------------------------------------------------|
| `authorization_code` | Optional subset of the granted resources; narrows only the issued access token.                         |
| `refresh_token`      | Optional subset of the stored grant; narrows only the new access token, the stored grant never changes. |
| `device_code`        | Optional subset of the resources of the device authorization request.                                   |
| `client_credentials` | Not supported; any value returns `invalid_target`.                                                      |

A token request without `resource` receives the full granted resource set; it does not mean "no resources". A
value outside the grant returns `invalid_target`. Issuance also re-checks every resource the access token will
carry against the current configuration: after an operator withdraws the client from the owner's allowlist, code
and refresh exchanges of grants carrying that resource fail with `invalid_target` until the client authorizes
again without it. At the authorization-code exchange these checks run before the code is consumed, so a rejected
`resource` leaves the code redeemable once.

**Readers.** Several servers can need the same token: a proxy checks it and the product behind the proxy checks it
again. A resource still has one owner. Any other confidential client of the file lists the resource in
`token_introspection.reads` and may then introspect its tokens with its own credentials. A reader has no say in who
may request the resource, sees no plain tokens, and gains nothing for other resources. Every entry must be a resource
that another client of the file owns, or, while managed clients are on, any valid indicator. The management API does
not offer the setting.

**Published resources.** `token_introspection.published` lists own resources, and `hosted_resources[].published: true`
marks a hosted one, that the provider metadata names as `protected_resources` (RFC 9728, section 4). A program can then
check that a resource and its login server name each other. Nothing is published by default, because the list tells
everybody which services exist. A published resource must be an `https` address or a bare host name.

**Consent.** A remembered consent is keyed by identity, client, and scopes only; it does not cover resources. The
owner's allowlist in `token_introspection` is the gate for resources, so adding a resource to a request does not
show the consent page again when the scopes are already covered.

**Introspection decision.** `POST /oidc/introspect` keeps its existing rules: a token whose audience contains the
caller's client id is active, and a caller with `allow_backchannel_introspection` may see `nauthilus:backchannel`
service tokens. For a caller with a valid `token_introspection` block, a user access token (token type
`access_token`, no `client_id` service discriminator, no `nauthilus:` audience) is additionally active when:

1. The issuing client is taken from `azp`; a legacy token without `azp` falls back to a single-string audience.
2. The resource audiences are the audience entries other than the issuing client.
3. With resource audiences, the caller must own at least one of them or list it in `reads`. The allowlist does not apply, so a resource
   token for another resource server stays inactive even if its issuer is allowlisted.
4. Without resource audiences, the issuing client of the file or managed client must be listed in `clients`, the
   issuing dynamic client (resolved authoritatively) must have a profile listed in `dynamic_client_profiles`, or
   the issuing client must be a managed client while `managed_clients` is on. A dynamic client is never matched
   by `clients`. An issuing client that cannot be resolved, such as a deleted managed client, denies the request.

Everything else answers `{"active": false}`. The response is unchanged apart from the new claims (`azp`, array `aud`).
JWT access tokens of dynamic clients are revalidated against their client through `azp`, so an array audience
never bypasses the dynamic-client checks; a user token without resolvable issuing client that could belong to a
dynamic client is rejected.

## 4. MFA Interfaces

Browser MFA enrollment and management use the canonical `/mfa/*` HTML flows.
They are bound to the canonical browser envelope and typed Redis state. The old
session-cookie JSON routes below `/api/v1/mfa/*` are retired and are not a
compatibility surface.

Machine-to-machine MFA operations use the scoped
`/api/v1/mfa-backchannel/*` API with Basic or Bearer authentication. They never
consume browser-session state. The target identity belongs to the pinned tenant of
the listener (`tenant`), which ignores the tenant header; otherwise to the tenant
named by the tenant header (`auth.request.headers.tenant`, default
`X-Nauthilus-Tenant`), else to the listener `default_tenant`, else to `default`; an
unknown tenant gets 400. The `backend` field selects `lua` (default), `ldap` or
`plugin`. Native plugin backends create TOTP secrets and recovery codes themselves: `POST /totp` and
`POST /totp/recovery-codes` answer 409 for them; enrol through the IdP portal
instead. Deleting TOTP and recovery codes and all WebAuthn operations work for
every backend kind.

### 4.1 WebAuthn Devices Portal

The IdP includes a dedicated view for managing registered WebAuthn devices:

- **`GET /mfa/webauthn/devices`**:
    - Renders an overview of all registered security keys.
  - Displays the device name, device ID, and the "Last Used" timestamp.
  - Allows users to add new devices, rename, or delete specific ones.
- **`DELETE /mfa/webauthn/device/:id`**:
    - Deletes a specific device.
- **`POST /mfa/webauthn/device/:id/name`**:
    - Updates the device name for a specific device.

The "Last Used" timestamp is updated automatically upon every successful WebAuthn login and stored in the persistent
backend (LDAP, Lua or a native plugin). With several tenants the portal shows passkeys of other relying parties
read-only; see `multi_tenancy.md`.

### 4.2 WebAuthn Device Administration API

Operators manage the devices of one identity through the backchannel, without a browser session:

- **`POST /api/v1/mfa-backchannel/webauthn/devices/list`** (scope `nauthilus:webauthn_read` or `nauthilus:admin`)
  returns `{"username": ..., "devices": [...]}`. Each device carries `id`, `name`, `rp_id` (the relying party it was
  registered for; absent for older devices), `last_used` (absent when never used), `sign_count`, `aaguid`, `attestation_type`, `transports`, `backup_eligible`, `backup_state` and
  `clone_warning`. Key material is never returned.
- **`DELETE /api/v1/mfa-backchannel/webauthn/devices`** (scope `nauthilus:webauthn_write` or `nauthilus:admin`)
  deletes one device (`"device_id": "<id>"`) or every device (`"all": true`) and answers
  `{"status": "ok", "deleted": <n>}`. The request must name exactly one of both, so a missing device ID never
  deletes every device. Every stored version of a device ID is removed. An unknown device ID answers 404. If the
  backend fails, the 500 response reports the devices deleted before the failure.

After any removal the cached WebAuthn user of the identity is dropped in every tenant and its positive cache is
purged, so a removed device stops working at the next login instead of after `positive_cache_ttl`. The older
`/api/v1/mfa-backchannel/webauthn/credential` mutations invalidate the same way. An unsupported `backend` type or
an unknown tenant answers 400. An identity that cannot be admitted, or that resolves to another backend than the
requested one, answers 500.

Both take the identity in the JSON body (`username`, optional `backend` `lua`/`ldap`/`plugin` and `backend_name`), so it
never appears in URLs or access logs. The identity is admitted through the same application lookup as the other
MFA backchannel operations, and the operation runs only against the exact backend that admitted it. The device
ID is the unpadded base64url encoding of the WebAuthn credential ID, the same ID the browser portal shows. The
standalone admin client wraps both as `mfa webauthn list` and `mfa webauthn delete`.

### 4.3 App Password Administration API

[App passwords](app_passwords.md) of one account are managed through three operations. The account travels in the JSON
body as `username`, and no answer may be cached.

- **`POST /api/v1/app-passwords/list`** (scope `nauthilus:app_password_read` or `nauthilus:admin`) returns
  `{"username": ..., "app_passwords": [...]}` with `id`, `name`, `areas`, `created` and, if set, `expires`. Hashes are
  never returned.
- **`POST /api/v1/app-passwords`** (scope `nauthilus:app_password_write` or `nauthilus:admin`) takes `name`, `areas`
  and optionally `expires`. The 201 answer contains the password; it cannot be read again.
- **`DELETE /api/v1/app-passwords`** (scope `nauthilus:app_password_write` or `nauthilus:admin`) takes exactly one of
  `"id": "<id>"` and `"all": true`.

An account or ID that does not exist answers 404. A name that matches several accounts, a full account, disabled app
passwords and a backend without storage answer 409.

App passwords stay valid when the main password changes. A tool that resets the password of an account should therefore
also delete all of its app passwords.

## 5. Protocol-Specific Flows

RFC 7662 allows clients to query the IdP to determine the active state of an OAuth 2.0 token and to determine
meta-information about this token.

```mermaid
sequenceDiagram
    participant B as Client Application
    participant H as OIDC Handler
    participant I as IdP Core
    B ->> H: POST /oidc/introspect (token, client_id, client_secret)
    H ->> H: Authenticate Client
    H ->> I: ValidateToken(ctx, token)
    I -->> H: Claims (if valid)
    H ->> H: Verify audience / authorization
    H -->> B: 200 OK {active: true, scope: "...", sub: "...", ...}
```

### 3.1a Authorization Server Metadata, Issuer Identification, and Hosted Resources

The provider metadata is served at `/.well-known/openid-configuration` and, unchanged, as RFC 8414 authorization
server metadata at `/.well-known/oauth-authorization-server` (for an issuer with a path also at the path-insertion
location `/.well-known/oauth-authorization-server/<issuer path>`, which answers 404 for any other path). Every
authorization response, code or error, carries the RFC 9207 `iss` parameter
(`authorization_response_iss_parameter_supported: true`).

`identity.oidc.hosted_resources` declares protected resources that Nauthilus serves itself, such as the read-only MCP
support endpoint. A hosted resource admits only its `static_clients`, clients of the file or managed clients (never
a dynamic client), requires the user right
from directory groups at authorization, forces a new login after `max_authentication_age`, caps access-token lifetime,
is never combined with another resource in one grant, and is never granted through the device flow. See
[support_mcp.md](support_mcp.md).

### 3.2 Restricted Native Dynamic Client Registration

When `identity.oidc.dynamic_client_registration.enabled` is true, the OIDC handler exposes `POST /oidc/register` and
adds `registration_endpoint` to discovery. `profile` names the rules of new registrations: `mail-client-v1` (the default,
described here) or `open-client-v1` (section 3.2.1). `accepted_profiles` names further profiles whose registered clients
stay valid, so an operator can change `profile` without ending existing logins; a client keeps the rules of the profile
it was registered under.

The `mail-client-v1` profile accepts public native clients with literal IPv4 or IPv6 loopback redirects (with or without a path), Authorization Code, PKCE S256, no client
authentication, RS256 ID tokens, and access tokens of at most 15 minutes. Access tokens are opaque unless the profile
sets `access_token_type: jwt`.

The registration handler delegates decoding and policy enforcement to `server/idp/dcr`. Unrecognized RFC 7591
metadata is ignored, while understood metadata outside the profile is rejected. Redis creation atomically enforces
source/global rate limits and the active-client quota. Dynamic-client resolution always uses the authoritative Redis
write handle; unavailable or corrupt state fails closed. Every dynamic authorization requires interaction and consent
unless the profile sets `skip_consent`; dynamic clients never consult remembered consent grants.

`dcr.RuntimePolicy.Resolve` materializes the current profile on every use: token format, `skip_consent`,
`delayed_response`, profile-wide `id_token_claims`/`access_token_claims` mappings, and `implied_scopes` restricted to
the scopes the client registered.
Operator changes therefore apply to existing dynamic clients without re-registration. JWT access tokens whose
audience is a dynamic client are re-validated by `validateDynamicJWTAccessToken` against the authoritative client,
its current scopes, and the current lifetime ceiling. JWTs carry no MFA level, so the MFA ceiling is enforced at
authorization and re-checked against the stored session on refresh (`validateDynamicSessionPolicy`). Refresh rotation denylists the
previous JWT using the resolved client, so dynamic and static clients share one invalidation path. When a client omits both `scope`
and `grant_types`, `BuildEffectiveMetadata` registers the profile `default_scopes` and pairs a default
`offline_access` with the `refresh_token` grant. Attempt budget rejections wrap `ErrRateLimited` with a classified
cause (`source_window_limit`, `source_daily_limit`, `global_window_limit`) that is written to the registration audit.

Refresh support is opt-in per registration and requires both `grant_types` containing `refresh_token` and `scope`
containing `offline_access`, either explicitly or through the profile defaults described above. Refresh families rotate with an atomic Redis consume-and-issue transition. Reuse of a
consumed ancestor revokes the active family descendant.

The `mail-client-v1` profile covers the RFC 8252 loopback behavior in sections 7.3, 8.3, and 8.4. It does not implement claimed HTTPS
redirects, private-use URI schemes, RFC 7592 management credentials, or a general-purpose public registration service.

#### 3.2.1 Open Profile for Mail, Calendar and Contacts Programs

`open-client-v1` follows draft-ietf-mailmaint-oauth-public-08, which lets any native program sign in at any mail,
calendar or contacts service without prior arrangement. It is never the default. Its rules are in
`server/idp/dcr/open_profile.go` and `server/idp/open_client_tokens.go`:

- **Metadata.** `client_name`, `redirect_uris`, `scope`, `token_endpoint_auth_method: none`, both grant types and the
  response type `code` are required. `client_uri`, `logo_uri`, `tos_uri` and `policy_uri` must be HTTPS addresses.
  Scopes the profile does not offer are left out of the registration instead of refusing it; at least one offered scope
  must remain. `offline_access` is always added.
- **Redirects.** Literal loopback addresses with a path and without a port (the login request may add any port), or a
  private scheme that contains a period (`com.example.app:/callback`). Claimed HTTPS redirects are refused.
- **Requests.** `scope`, `state` and PKCE S256 are required.
- **Consent.** `skip_consent` is refused by the configuration check. The page shows the name and the addresses the
  program registered, states that nobody has verified them, and never loads the logo. The private scheme of the
  redirect is added to the `form-action` directive of this one answer.
- **Tokens.** Access tokens are opaque and live between ten minutes and one hour. Token answers name the granted scopes.
- **Rotation.** Every renewal gives a new refresh token. A program that never received an answer may repeat its request
  with the old token: until the new refresh token or the new access token is used, for at most seven days, it gets the
  same new refresh token. After that the old token ends the whole authorization including its access tokens, also when
  the trace of that token has expired (the refresh token names its family after a period; Redis keys carry only a
  digest of the name). The traces of a family live one hour longer than its last refresh token, so that this holds for
  every access token.
- **Unknown clients.** The token endpoint answers `400 invalid_client` for a `dcr_` client that no longer exists, so the
  program registers again. As long as `open-client-v1` is accepted, this holds for an expired `mail-client-v1`
  registration too, which otherwise gets `401`.
- **Ending a login.** Deleting one of its sessions in the session management ends the whole authorization.

Known differences from the draft: a registration ends after `lifecycle.maximum_ttl` (at most one year), an unused login
ends after `refresh_token_lifetime` (at most 30 days), and there is no revocation endpoint, which the draft leaves
optional.

```yaml
identity:
  oidc:
    dynamic_client_registration:
      enabled: true
      profile: open-client-v1
      accepted_profiles: [mail-client-v1]
      required_scopes: [openid]           # only needed while mail-client-v1 is accepted
      optional_scopes: [offline_access, "urn:ietf:params:oauth:scope:mail"]
      allow_refresh_tokens: true
      access_token_lifetime: 1h
```

### 3.2a Managed OIDC Clients

A tenant with `identity.oidc.managed_clients.enabled` accepts a third kind of client besides those of the
configuration file and dynamic registrations: clients that are written through the management API and kept in
the managed resource store. [`managed_oidc_clients.md`](managed_oidc_clients.md) is their operator page; for the
code:

- `server/idp/managedclient` holds the resource, the rules that bound it (`Rules`, applied at the write and at
  every read of the store), the kind the store decodes records with, the `Source` the client registry resolves
  from memory, and the `Service` behind the API.
- The client registry resolves in the order file, managed, dynamic (`newClientResolver`). Readers that used to
  know file clients only (logout lookups, the client name of a page, the form-action sources of the content
  security policy) ask `deps.FindOperatorClient` and `deps.FormActionSources`, which include managed clients and
  never touch Redis.
- Nothing is deleted from Redis when a client is deleted. `validateManagedClientState` and
  `OIDCClient.OwnsStateFrom` refuse what was issued to a client that no longer resolves or is younger than the
  state: a user access token of either form, a refresh grant, an authorization code and an open consent (each
  through `OIDCSession.GrantedAt`), a remembered consent, and the token hint of a logout. The logout index of
  a browser session (`sessionstate.LogoutIndex.OIDCClientRecordedAt`, written by
  `CanonicalSession.RecordOIDCClient`) keeps the time a client was recorded and renews it only when it is
  older than the client that holds the identifier now. `oidcLogoutParticipants` resolves each client once and
  leaves a managed client out of the logout fan-out when its recording is older than the client. Service
  tokens follow the rule as well (`validateManagedJWTAccessToken`, `validateManagedSessionState`): a JWT names
  its client in `client_id`, an opaque token in its session. `markClientSource` marks every session of a
  managed client at issuance; its access tokens carry the reserved claim `nauthilus_client_source: managed`
  (`definitions.ClaimClientSource`), and an instance without a managed client source refuses what carries it,
  since it cannot tell a live managed client from a deleted one.
- A managed client may sign in with `private_key_jwt`. Its record carries the public key inline
  (`Resource.ClientPublicKey`); `parsePrivateKeyJWTClientAuthRequest` looks the client up with
  `FindOperatorClient`, so file and managed clients share the assertion path and a dynamic client never reaches
  it. `signing.NewPublicKeyVerifier` is the one mapping from an algorithm name to a verifier: the configuration
  check, the rules of managed clients and the token endpoint all use it.
- Privileges follow the operator, not the file: `OIDCClient.IsOperatorOwned` (file or managed) gates
  introspection authority (`authenticateIntrospectionClient`, `accessTokenIntrospectionPolicy`,
  `hasConfidentialOperatorAuth`), and the client credentials grant, the device endpoints, combined refresh
  client authentication and the logout target look clients up with `FindOperatorClient`. A dynamically
  registered client holds none of them.
- A resource server accepts user tokens of managed clients through `token_introspection.managed_clients` or its
  `clients` list (`OIDCTokenIntrospection.AllowsIssuingClient`); a managed client never carries the identifier
  of a client of the file, which wins.
- `dispatchOIDCTokenGrant` holds every client that is not file-owned to the grant types of its record. The
  rules of managed clients (`managedclient.Rules.Check`) apply the per-client rules of the file through
  `IDPSection.ManagedClientProblems`, and `Rules.CheckAuthority` lets a caller hand on only the scopes of
  Nauthilus it holds (`managedresource.AuthorityRules`, answered as `ProblemForbidden`).

### 3.2b Managed SAML Service Providers

A tenant with `identity.saml.managed_service_providers.enabled` accepts service providers that are written
through the management API and kept in the managed resource store, beside those of the configuration file.
[`managed_saml_service_providers.md`](managed_saml_service_providers.md) is their operator page; for the code:

- `server/idp/managedsp` holds the resource, the rules that bound it, the kind the store decodes records with,
  and the `Service` behind the API. A record is stored under `managedsp.ID`, the SHA-256 of
  `config.CanonicalSAMLEntityID`, so every spelling of an entity ID a login accepts names one record.
- `server/idp/managedresource` holds the lifecycle both managed kinds share: writes, revisions, tombstones,
  history, export and import. `server/handler/api/v1/managed_api.go` is the handler layer both APIs share.
- Every reader of service providers asks `deps.FindServiceProvider`, which looks at the file first and then at
  the managed copy, so the login, the logout in both directions and the pages treat both owners alike.
- `Rules.Build` gives a managed service provider without `allowed_attributes` the list of the file, never every
  attribute of the backend.

### 3.3 OIDC Logout (Front-channel and Back-channel)

Nauthilus supports both Front-channel and Back-channel logout to ensure that users are logged out from all Relying
Parties (RPs) when they end their session at the IdP.

#### Signal Flow

1. **Logout Initiation**: The user or an RP redirects the browser to `/oidc/logout`.
2. **Validation**: If an `id_token_hint` and `post_logout_redirect_uri` are provided, the IdP validates them against the
   client configuration.
3. **Session Identification**: The current-v1 `LogoutIndex` stores a bounded, identity-bound list of OIDC clients in
   Redis. The canonical envelope contains no RP list.
4. **Back-channel Logout**: For all RPs that have a `backchannel_logout_uri` configured, the IdP asynchronously sends a
   POST request with a signed `logout_token` (JWT).
5. **Front-channel Logout**: If any RPs have a `frontchannel_logout_uri`, the IdP renders a page
   (`idp_logout_frames.html`) containing hidden iFrames for each RP. This allows the browser to trigger logout at the
   RPs directly.
6. **Local Logout**: The IdP first tombstones the `SessionAnchor`, then removes its indexed current-v1 children and
   purges both browser representations. Revocation failure is terminal and cannot fall back to legacy state.
7. **Redirection**: Finally, the user is redirected to the `post_logout_redirect_uri` or back to the login page.

### 3.4 SAML 2.0 SSO Flow (Redirect/POST Binding)

Nauthilus supports the Identity Provider initiated and Service Provider initiated SSO.

```mermaid
sequenceDiagram
    participant B as Browser
    participant H as SAML Handler
    participant F as Frontend Handler
    participant I as IdP Core
    participant R as Redis
    participant P as Auth Application
    participant D as Shared Decision Service
    Note over B, D: Initial SSO Request
    B -> H: GET /saml/sso?SAMLRequest=...
    H -> I: getSAMLIdP(ctx)
    H -> H: Validate SAML Request
    H -> R: Start typed SAMLFlow with request ID, digest, RelayState, and destination
    H -> B: 302 Redirect to /login?flow=opaque-ticket
    Note over B, D: Authentication Phase (Shared with OIDC)
    B -> F: GET /login
    F -> R: Load anchor-owned SAMLFlow through typed store
    F -> B: Render Login UI
    B -> F: POST /login
    F -> I: Authenticate with SAML SP and transport facts
    I -> P: Authenticate(AuthInput, SAML internal profile)
    critical Active generation-backed policy evaluation
        P -> D: Admit and run shared authn checkpoints
        D -->> P: Terminal auth decision
    end
    P -->> I: Detached identity and backend-affinity outcome
    Note over B, D: SAML Response Generation
    B -> H: GET /saml/sso with canonical envelope and flow ticket
    H -> I: GetUserByUsernameForSAMLCanonical(...)
    I -> P: LookupIdentity(AuthInput, SAML claim-release profile)
    critical Active generation-backed policy evaluation
        P -> D: Admit and run shared identity checkpoint
        D -->> P: Terminal identity decision
    end
    P -->> I: Detached attributes and groups
    H -> H: Create SAML Session & Assertion
    H -> R: Advance to callback and atomically consume SAMLFlow
    H -> B: 200 OK (SAMLResponse via POST Binding)
```

1. **Metadata**: The SP fetches `/saml/metadata` to obtain the IdP's entity ID and public signing certificate.
2. **SSO Request**: The SP redirects the user to `/saml/sso` with a `SAMLRequest`.
3. **Flow Initialization**: The SAML handler validates the request and signature, hashes the validated XML, and stores
   entity ID, request ID, digest, RelayState, destination, and original URL in one typed `SAMLFlow`. The browser sees
   only the canonical envelope and an opaque local flow ticket.
4. **Authentication**: If not already logged in, the user is sent to the `/login` page (shared with OIDC).
5. **SAML Response**: After authentication and any required assurance, the IdP generates the signed assertion,
   prepares the POST binding, advances the flow to callback, atomically consumes it, persists the SLO participant, and
   only then renders the response. Replay cannot publish a second assertion.

### 3.5 SAML 2.0 SLO (Single Logout)

Nauthilus stellt einen protokollbewussten SAML-SLO-Endpunkt unter `/saml/slo` bereit, inklusive:

1. Eingangsrouting fuer `LogoutRequest` und `LogoutResponse` (Redirect/POST).
2. Signatur- und Protokollvalidierung vor jeder Statusaenderung.
3. Lokalem Cleanup plus orchestriertem Fanout (Front-Channel, optional Back-Channel).
4. Korrelation ueber Transaktions- und Request-IDs.

#### SLO-001 Domainmodell (Lifecycle + Korrelation)

Als Grundlage fuer die naechsten SLO-Schritte definiert Nauthilus ein dediziertes Domainmodell unter
`server/idp/slo`:

- `SLOTransaction`: End-to-end Logout-Transaktion.
- `SLOParticipant`: Ein betroffener Service Provider innerhalb einer Transaktion.
- `SLOStatus`: Lebenszyklusstatus der Transaktion.
- `SLOBinding`: Verwendetes SAML Binding (`redirect`, `post`).
- `SLODirection`: Richtung der Initiierung (`sp_initiated`, `idp_initiated`).

Die Request-Korrelation ist explizit festgelegt:

- `TransactionID`: Eindeutige interne ID pro Logout-Lauf.
- `RootRequestID`: Eingehende SAML LogoutRequest-ID, die die Transaktion startet.
- `SLOParticipant.RequestID`: Pro Teilnehmer eindeutige ausgehende Request-ID (innerhalb derselben Transaktion).

Der erlaubte Status-Lifecycle ist streng und wird durch Code und Tests erzwungen:

`received -> validated -> local_done -> fanout_running -> done | partial | failed`

#### SLO-002 Session/Participant-Registry fuer SAML

Um SLO-Fanout vorzubereiten, persistiert Nauthilus beim erfolgreichen SAML-SSO pro Account und SP eine
Teilnehmer-Session in Redis:

- `account`
- `sp_entity_id`
- `name_id`
- `session_index`
- `authn_instant`
- TTL auf Basis der SAML Session-Laufzeit (`default_expire_time` bzw. Assertion-Expire-Time)

Redis-Key-Schema:

- Prefix: `<redis_prefix>idp:saml:slo`
- Account-Index: `...:index:<url-escaped-account>`
- Teilnehmer-Sessions: `...:participant:<url-escaped-account>:<sha256(sp_entity_id)>`

Cleanup-Strategie:

- Bei SAML-Logout (`/saml/slo`) werden alle Teilnehmer-Sessions des Accounts aktiv entfernt.
- Bei Session-Ablauf erfolgt Cleanup automatisch ueber Redis-TTL (inkl. Index-Handling).

#### SLO-003 Eingangsrouter fuer SLO-Nachrichten

Der Endpunkt `/saml/slo` unterscheidet nun explizit zwischen SAML-`LogoutRequest` und SAML-`LogoutResponse`
anstatt nur einen lokalen Logout auszufuehren:

- `GET` wird als Redirect-Binding behandelt.
- `POST` wird als Form-POST-Binding behandelt.
- Der Handler dispatcht verbindlich auf `handleLogoutRequest` bzw. `handleLogoutResponse`.

Validierungsregeln fuer eingehende Parameter:

- Genau einer von `SAMLRequest` oder `SAMLResponse` muss vorhanden sein.
- Beide gleichzeitig werden als inkonsistent mit `400 Bad Request` abgewiesen.
- Fehlende Payloads werden mit `400 Bad Request` abgewiesen.
- Doppelte oder leere kritische Parameter (`SAMLRequest`, `SAMLResponse`, `RelayState`) werden mit `400 Bad Request`
  abgewiesen.

Der bisherige lokale Logout-Cleanup bleibt als Fallback in den Dispatch-Handlern erhalten, bis die naechsten
SLO-Schritte (`SLO-004+`) Signatur- und Protokollvalidierung sowie Response-Erzeugung aktivieren.

#### SLO-004 Signaturvalidierung fuer eingehende LogoutRequest(s)

Eingehende `LogoutRequest`-Nachrichten werden nun vor jedem lokalen Logout-Cleanup auf gueltige Signaturen
geprueft:

- Redirect-Binding:
    - Strikte Pruefung der signierten Query-Basis `SAMLRequest` + optional `RelayState` + `SigAlg`.
    - `Signature` und `SigAlg` muessen konsistent gemeinsam vorhanden sein.
    - Doppelte kritische Query-Parameter (`SAMLRequest`, `RelayState`, `SigAlg`, `Signature`) werden verworfen.
- POST-Binding:
    - XML-Signaturpruefung gegen vertrauenswuerdige SP-Zertifikate.
    - Zertifikate werden pro `Issuer` aus der SP-Konfiguration (`identity.saml.service_providers[*].cert|cert_file`)
      geladen.
- SHA-1 bleibt auf beiden Pfaden blockiert:
    - Redirect: SHA-1 `SigAlg` wird als unsupported abgelehnt.
    - POST: SHA-1 XML SignatureMethod wird als unsupported abgelehnt.

Fehlschlaege in der Signaturvalidierung werden mit `400 Bad Request` beantwortet; ein lokaler Logout wird dann
nicht ausgefuehrt.

#### SLO-005 Protokollvalidierung fuer eingehende LogoutRequest(s)

Nach erfolgreicher Signaturvalidierung folgt nun eine verbindliche SAML-Protokollpruefung vor jedem Logout-Cleanup:

- Gepruefte Pflichtfelder:
    - `ID`
    - `Issuer`
    - `Destination`
    - `IssueInstant`
- Optional geprueft:
    - `NotOnOrAfter` (falls vorhanden)
- `NameID` ist fuer die Session-Korrelation erforderlich.

Validierungslogik:

- `Destination` muss exakt zur konfigurierten IdP-SLO-Endpoint-URL passen.
- `IssueInstant` darf nicht zu alt sein (`MaxIssueDelay`) und nicht unzulaessig in der Zukunft liegen
  (`MaxClockSkew`).
- `NotOnOrAfter` wird inklusive Clock-Skew-Toleranz auf Ablauf geprueft.
- `NameID` plus optionaler `SessionIndex` werden gegen die SAML-SLO-Participant-Registry in Redis korreliert:
    - `LookupParticipants(NameID)`
    - Match auf `sp_entity_id == Issuer`
    - Falls `SessionIndex` gesetzt ist, zusaetzlich exakter Match auf `session_index`.
- Replay-Schutz:
    - Jede verarbeitete `LogoutRequest.ID` wird per `SETNX` im Redis-Prefix
      `<redis_prefix>idp:saml:slo:replay:<sha256(request_id)>` gespeichert.
    - Bereits bekannte IDs werden als Replay mit `400 Bad Request` verworfen.

Fehlschlaege in der Protokollvalidierung werden mit `400 Bad Request` beantwortet; ein lokaler Logout wird dann
nicht ausgefuehrt.

#### SLO-009 Front-Channel Orchestrierung (Browser)

Fuer IdP-initiiertes Logout wurde die Browser-Orchestrierung fuer mehrere Front-Channel-Teilnehmer vervollstaendigt.

Umsetzung:

- OIDC Front-Channel-RPs und SAML-SLO-Fanout-Teilnehmer werden als einheitliche Logout-Tasks modelliert.
- SAML-Dispatches unterstuetzen beide Browserpfade:
    - Redirect-Binding (`GET` URL)
    - POST-Binding (HTML-Form-Payload, im versteckten iFrame ausgefuehrt)
- Die Logout-Seite (`idp_logout_frames.html`) fuehrt Tasks sequenziell aus und zeigt pro Teilnehmer den Laufstatus.
- Definierte Retry/Timeout-Policy:
    - Timeout pro Task: `4s`
    - Retries pro Task: `1` zusaetzlicher Versuch
- Ergebniserfassung pro Teilnehmer: `success`, `timeout`, `error` (zusaetzlich `skipped` fuer nicht ausfuehrbare Tasks).
- Klarer Abschlusszustand in der UI:
    - Fortschrittsanzeige (`x / n`)
    - Ergebnisliste pro Teilnehmer
    - Finales Summary (`done` oder `partial`)
    - anschliessender Redirect zum validierten Logout-Ziel.

#### SLO-012 Observability, Audit, Security-Hardening

Die SLO-Verarbeitung ist mit dedizierter Betriebsbeobachtung und Security-Haertung instrumentiert:

- Metriken:
    - `idp_saml_slo_requests_total{binding,message_type,outcome}`
    - `idp_saml_slo_validation_errors_total{binding,message_type,stage}`
    - `idp_saml_slo_terminal_status_total{direction,status}` (u. a. fuer Partial-Logout-Rate)
    - `idp_saml_slo_duration_seconds{binding,message_type,outcome}`
    - `idp_saml_slo_abuse_rejections_total{reason,binding}`
- Audit-Logs:
    - Einheitliche Audit-Events auf Info-Level mit Korrelationsfeldern:
      `transaction_id`, `request_id`, `sp_entity_id`.
    - Erfasst werden u. a. Validierungsfehler, Local-Cleanup, Fanout-Abschluss und Response-Verarbeitung.
- Security-Hardening:
    - Endpoint-spezifischer IP-Rate-Limiter fuer `/saml/slo` (zusatzlich zu globalen Guards).
    - Groessenlimits fuer `SAMLRequest`/`SAMLResponse` sowie POST-Body-Limit am Endpunkt.

#### SLO-013 Konfigurationsoberflaeche

Die SLO-Konfiguration ist unter `identity.saml.slo` gebuendelt und steuert Endpunkt-Verhalten,
Front-/Back-Channel-Fanout sowie Schutzlimits:

```yaml
identity:
    saml:
        slo:
            enabled: true
            front_channel_enabled: true
            back_channel_enabled: false
            request_timeout: 3s
            max_participants: 64
            back_channel_max_retries: 1
```

Defaults:

- `identity.saml.slo.enabled`: `true`
- `identity.saml.slo.front_channel_enabled`: `true`
- `identity.saml.slo.back_channel_enabled`: `false`
- `identity.saml.slo.request_timeout`: `3s`
- `identity.saml.slo.max_participants`: `64`
- `identity.saml.slo.back_channel_max_retries`: `1`

Validierungsregeln:

- `identity.saml.slo.request_timeout >= 0` (`0` bedeutet: Default verwenden)
- `identity.saml.slo.max_participants >= 0` (`0` bedeutet: Default verwenden)
- `identity.saml.slo.back_channel_max_retries >= 0` (`0` bedeutet: Default verwenden)
- Wenn `identity.saml.slo.enabled=false`, sind `front_channel_enabled` und `back_channel_enabled` wirkungslos.
- Back-channel SLO delivery does not follow HTTP redirects. Configure each service provider
  `slo_back_channel_url` to the final HTTPS endpoint; a `3xx` response is treated as a failed delivery
  and can fall back to front-channel fanout when that channel is enabled.

#### SLO-014 Teststrategie und Interop-Abnahme

Die Teststrategie fuer SAML-SLO ist nun als eigene Matrix dokumentiert:

- Dokument: `server/docs/saml_slo_test_strategy.md`
- Abgedeckte Ebenen:
    - Unit (`Parser`, `Validator`, `Replay`, `Fanout-StateMachine`)
    - Integration (`/saml/slo` End-to-End mit signierten Test-SP-Nachrichten)
    - Interop (reale SP-Abnahme-Szenarien fuer Zabbix und Nextcloud)

Ergaenzte automatische Nachweise in der Codebasis:

- Parser-/Decoder-Unit-Tests fuer Redirect/POST Payload-Decoding, Strict-Query-Parsing und Flate-Limits.
- Fanout-StateMachine-Unit-Tests fuer Guard-Conditions, Pre-Counts und Terminalstatus-Aggregation.
- Integrationsfall fuer eingehende `LogoutResponse` im POST-Binding (`/saml/slo`) inkl. Fanout-Korrelation.

Die Exit-Kriterien fuer SLO-014 sind in der Matrix als DoD verankert:

1. Unit-Matrix gruen.
2. Integrationsmatrix gruen.
3. Interop-Szenarien mit Evidenz dokumentiert (`passed`).

## 3.6 Forced MFA Registration Flow (`require_mfa`)

Nauthilus supports per-client enforcement of MFA registration. When an OIDC client or SAML2 service provider has a
`require_mfa` list configured, the IdP checks whether the user has all required MFA methods registered before
completing the authorization flow. If any methods are missing, the user is sent through a forced-registration flow.

### Configuration

The `require_mfa` field accepts a list of MFA method identifiers. Valid values are `totp`, `webauthn`, and
`recovery_codes`. Unknown and duplicate entries in `require_mfa` and `supported_mfa` are rejected for static OIDC
clients, SAML service providers, and the dynamic client registration profile alike; static clients and service
providers that an earlier release accepted with such entries must be corrected before the upgrade. `passwordless` is
not an enrollment method: a passwordless login uses the credential registered for
`webauthn` (see section 3.1.3a).

**OIDC client example:**

```yaml
identity:
    oidc:
        clients:
            -   client_id: "secure-app"
                require_mfa:
                    - totp
                    - webauthn
                    - recovery_codes
```

**SAML2 service provider example:**

```yaml
identity:
    saml:
        service_providers:
            -   entity_id: "https://sp.example.com"
                authn_requests_signed: true
                logout_requests_signed: true
                logout_responses_signed: true
                require_mfa:
                    - totp
                    - recovery_codes
```

If `logout_requests_signed` or `logout_responses_signed` are omitted, both default to `false`.

### Signal Flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Frontend Handler
    participant A as SessionAnchor
    participant R as Typed Redis stores
    Note over B, R: After successful first-factor authentication
    F ->> F: Resolve policy from the parent OIDCFlow or SAMLFlow
    F ->> R: Compare required and registered methods
    alt Missing MFA methods
        F ->> R: Begin parent-bound Enrollment record
        R ->> A: Add bounded enrollment index
        F ->> B: 302 Redirect to registration target with opaque ticket
        B ->> F: Complete registration
        F ->> R: Commit ceremony or recovery result
        B ->> F: GET /mfa/register/continue with ticket
        F ->> R: Advance or consume Enrollment record
        alt More methods pending
            F ->> B: 302 Redirect to next registration page
        else All methods registered
            F ->> R: Resume the exact parent protocol flow
            F ->> B: 302 Redirect to bound authorize or SSO continuation
        end
    else All methods already registered
        F ->> R: Continue parent protocol flow
        F ->> B: 302 Redirect to bound authorize or SSO continuation
    end
```

### Endpoints

| Endpoint                              | Method | Description                                                      |
|---------------------------------------|--------|------------------------------------------------------------------|
| `/mfa/register/continue`              | GET    | Advances to the next required MFA registration or completes flow |
| `/mfa/register/continue/:languageTag` | GET    | Same, with language override                                     |
| `/mfa/register/cancel`                | GET    | Cancels the forced registration and denies the client            |
| `/mfa/register/cancel/:languageTag`   | GET    | Same, with language override                                     |

### Behavior Details

- **Sequential registration**: If multiple methods are required, the typed `EnrollmentRecord` owns the bounded pending
  method list and the parent-flow binding. `/mfa/register/continue` advances that record and redirects to the next
  registration target.
- **Cancel path**: The user can cancel via `/mfa/register/cancel`; the enrollment and parent relationship are
  terminalized without consulting browser-carried business state. Like a denied consent, the refusal ends only this
  login: the single sign-on session and the other applications it serves stay signed in, since no protocol ties an
  error response to a logout. The client then learns of the refusal: an OIDC client is redirected with
  `error=access_denied`, `state` and `iss` (RFC 6749 section 4.1.2.1), a SAML service provider receives a signed
  Response with `Responder`/`RequestDenied` and no assertion, and the device of a device authorization receives
  `access_denied` on its next poll while the browser shows the denied device page. When no answer reaches the client,
  the browser shows a page saying the login was canceled.
- **Device authorization**: A device login that needs a registration or a factor proof returns to the login page
  afterwards, which authorizes the device in place.
- **UI indicators**: During the forced-registration flow, the registration pages display an informational banner
  explaining that the application requires the MFA method, along with a cancel button.
- **Recovery codes detection**: Registered methods are resolved through the selected backend affinity and typed
  canonical identity. There is no browser-session flag that can assert registration.
- **Template state**: Registration pages are rendered from the validated enrollment selection and its typed parent
  binding.
- **Cleanup**: Terminal enrollment operations use revision checks and remove the anchor index. Full browser-session
  revocation deletes every explicitly indexed current-v1 child after the anchor tombstone is published.

### Configuration Field Reference

| Field         | Type       | Default | Description                                                                                  |
|---------------|------------|---------|----------------------------------------------------------------------------------------------|
| `require_mfa` | `[]string` | `[]`    | MFA methods the user must have registered (`totp`, `webauthn`, `recovery_codes`), per client |
| `passwordless_login` | `bool` | inherited | Offers the security-key login without a password for this client or service provider (section 3.1.3a) |

## 4. Core Components & Logic

### 4.1 IdP Core (`server/idp/`)

The `NauthilusIdP` struct is the central orchestrator. It holds references to:

- **Dependencies**: For accessing configuration and logging.
- **Key Manager**: Handles OIDC signing keys, supporting both static configuration and automatic rotation.
- **Token Storage**: The Redis interface for session management.

Key Methods:

- `Authenticate`: Maps protocol input to the common `AuthApplicationService` operation and its exact internal caller
  profile. Admission and checkpoints run through the same active Decision Service generation used by other
  authentication entry paths.
- `LookupIdentity`: Resolves identity and backend affinity through the same application boundary for claim release,
  SAML, delayed-response, device-code, and MFA-related lookups that require authentication-domain data.
- `IssueTokens`: Generates ID tokens and Access tokens. It performs **Claim Mapping** by taking raw backend attributes
  and transforming them according to the client's configuration (e.g., mapping LDAP groups to the `groups` claim).
- `ValidateToken`: Decodes and verifies the signature of an access token.

These methods return detached outcomes. Browser session, protocol-flow, MFA, WebAuthn, consent, and claim-release
lifecycle state remains owned by the IdP/frontend packages and typed Redis repositories; it is not embedded in generic
Decision Service input.

### 4.2 Frontend & MFA Self-Service

The `FrontendHandler` uses **HTMX** to provide a single-page-application (SPA) feel while keeping logic on the server.

- **OIDC Authorization Code Flow**: The handler manages the login redirect, session establishment, and code generation.
  It supports **Delayed Response** by hiding authentication failures until after the MFA step. If `/login` is called
  without a protocol-specific context, it redirects to the MFA portal after successful authentication.
- **Device Code Flow MFA**: The user code is atomically claimed, and a typed OIDC device-code flow binds its digest,
  device code, client, scopes, and parent session. Login, assurance, claims hydration, consent, and terminal device CAS
  use that server-side state only.
- **Multi-Factor Authentication (MFA)**:
    - **TOTP**: Uses the `otp` package for generation and validation. Secrets are stored in the backend (LDAP or Lua).
      Verification is integrated into the login flow (`/login/totp`).
    - **WebAuthn**: Implements the FIDO2 standard. Registration and authentication flows are handled via
      `/webauthn/register` and `/webauthn/login`.
- **Step-up Authentication**: Security-sensitive actions use an indexed `StepUpRecord` and the assurance embedded in
  the `SessionAnchor`. The record binds scope, level, supported method, parent flow or self-service operation, and
  expected revision.

### 4.3 Redis Storage & Key Schema

Browser-flow and token state is transient and stored in Redis, but the ownership models are deliberately separate.

| Record family | Ownership | Purpose |
|:---|:---|:---|
| `SessionAnchor` | Canonical browser handle | Identity, backend affinity, assurance, expiry, and bounded child indexes |
| `OIDCFlow`, `SAMLFlow` | Anchor plus flow handle | Validated protocol request and lifecycle state |
| `EnrollmentRecord`, `StepUpRecord` | Anchor plus operation handle | Required registration and assurance operations |
| WebAuthn ceremony, TOTP recovery | Anchor plus operation handle | Single-use challenge and recovery state |
| `ConsentGrant` | Identity plus OIDC client | Remembered, scope-bounded consent |
| `LogoutIndex` | Canonical browser handle | Bounded issued-client inventory for logout fanout |
| Authorization code and refresh family | Protocol storage | Cookie-free token exchange and rotation |

Repository keys are derived from owner and typed references; handlers do not assemble or scan legacy browser-session
keyspaces.

## 5. Observability & Debugging

### Metrics (Prometheus)

- `idp_logins_total`: Track success/failure of logins.
- `idp_tokens_issued_total`: Monitor how many tokens are issued per client.
- `idp_token_introspections_total{client_id, outcome}`: Count token introspections by calling client and outcome:
  `active`, `missing_token`, `invalid_token`, `not_access_token`, `not_permitted`, `unavailable` or
  `invalid_client`. Like the token metric, all managed clients share the client label `managed`, and a caller
  that fails to authenticate is counted as `N/A`.
- `idp_mfa_operations_total`: Track registration and deactivation of TOTP/WebAuthn.

### Logs

Every token introspection ends in one notice with `idp_flow=introspect`, the calling client in `oidc_cid` and the
outcome in `introspection_outcome`, with the same values as the metric. For a refused caller the notice names the client
identifier it presented in `client_id` or Basic authentication, so that a misconfigured resource server can be
found; a refused `private_key_jwt` caller without `client_id` shows as `N/A`. It never carries the token or its
claims.

### Tracing (OpenTelemetry)

Spans are created for:

- Protocol requests (OIDC Authorize/Token).
- Backend authentication calls.
- JWT signing operations.

### Debugging

Enable the `idp` debug module in the configuration to see detailed logs of the internal state transitions and protocol
interactions:

```yaml
observability:
  log:
    debug_modules:
      - idp
```

## 6. Implementation Details: Claim Mapping

Nauthilus supports dynamic claim mapping. ID token and access token claims are configured separately per client, using
the same mapping schema:

```yaml
# nauthilus.yaml example
identity:
  oidc:
    clients:
      - client_id: my-app
        id_token_claims:
            mappings:
                -   claim: "email"
                    attribute: "mail"         # Map LDAP 'mail' to OIDC 'email'
                    type: "string"
                -   claim: "groups"
                    from: "groups"                   # Use groups from the resolved identity outcome
                    type: "string_array"
        access_token_claims:
            mappings:
                -   claim: "billing.roles"
                    attribute: "roles"
                    type: "string_array"
```

The mapping logic handles:

- **Direct mapping**: String attributes (e.g., `email`, `name`, `preferred_username`).
- **Arrays**: Multi-valued attributes like `groups`.
- **Custom Claims**: Any claim name can be mapped from a backend attribute.
- **Complex Types**: Booleans (e.g., `email_verified`) and structured objects (e.g., `address`).
- **Default types**: If `type` is omitted, the claim's default type (standard or custom scope) is used when available.

Mapping source options:

- `attribute`: read claim values from backend attributes.
- `from`: read built-in runtime sources (`groups`, `group_dns`).

When groups are enabled in LDAP/Lua backends, the common identity outcome carries dedicated `groups` and `group_dns`
fields. Claim mappings can consume them via `from: "groups"` and `from: "group_dns"`. Claim release projects that
already resolved outcome; it does not run a second evaluator or copy consent/protocol state into a generic request.

Role claims are mapped from backend attributes directly (for example LDAP `roles`) using `attribute: "roles"`.

### 6.1 Scope-based Claim Filtering

The IdP automatically filters claims based on the scopes requested by the client. Standard OIDC scopes are supported:

- **`profile`**: Includes `name`, `family_name`, `given_name`, `middle_name`, `nickname`, `preferred_username`,
  `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`, and `updated_at`.
- **`email`**: Includes `email` and `email_verified`.
- **`address`**: Includes `address`.
- **`phone`**: Includes `phone_number` and `phone_number_verified`.
- **`groups`**: Includes `groups`.

If a client requests specific scopes, only the claims associated with those scopes (and any requested custom scopes)
will be included in the ID token and access token claim sets. If no specific scopes are requested (legacy behavior),
all configured mappings for the client are included.

### 6.2 Custom Scopes

The IdP supports custom scopes. A custom scope declares a scope of the deployment: its name and the text shown on the
consent page. It can additionally list the custom claims it releases; `claims` is optional. A scope without claims only
authorizes, for example at a resource server that checks the `scope` claim of the access token:

```yaml
identity:
  oidc:
    custom_scopes:
      - name: "mail:diagnose"
        description: "Read mail store diagnostics (read-only)"
```

Declaring a scope does not allow any client to request it. A client may request the scopes listed in its own
`scopes`; the custom scope supplies the consent text and, when it lists claims, the claim release.

Custom scopes are defined globally and can group one or more custom claims:

```yaml
identity:
  oidc:
    custom_scopes:
      - name: "nauthilus"
        description: "Special access scope"
        claims:
          - name: "custom_claim_1"
            type: "string"
          - name: "custom_claim_2"
            type: "string"
```

Clients can optionally define `custom_scopes` as an override layer:

```yaml
identity:
  oidc:
    clients:
      - client_id: "my-client"
        custom_scopes:
          - name: "nauthilus"
            description: "Client-specific nauthilus scope"
            claims:
              - name: "custom_claim_3"
                type: "string"
```

Merge behavior is deterministic:

- Global scopes from `identity.oidc.custom_scopes` are the base.
- Client scopes from `identity.oidc.clients[].custom_scopes` are applied on top.
- If a scope name matches, the client scope fully replaces the global scope definition.
- Client-only scope names are appended.
- OIDC Discovery (`scopes_supported`) remains global and is not customized per client.

To use these, the client must have a mapping for the claim names (in `id_token_claims` and/or `access_token_claims`):

```yaml
identity:
  oidc:
    clients:
      - client_id: "my-client"
        id_token_claims:
            mappings:
                -   claim: "custom_claim_1"
                    attribute: "someBackendAttribute"
                    type: "string"
                -   claim: "custom_claim_2"
                    attribute: "anotherBackendAttribute"
                    type: "string"
```

A mapped claim is only written to a token when a requested scope releases it: its standard scope (for example `groups`
for the `groups` claim) or a custom scope that lists the claim. A client that requests only resource scopes therefore
gets `groups` in its access token only if one of those scopes lists `groups` under `claims`.

When the OIDC issuer is enabled, the configuration is checked for three inconsistencies at load. Each is logged as a
warning and never fails the load, because a scope may be defined by a component the configuration does not describe:

| Warning | Meaning |
|---|---|
| `OIDC claim mapping is never released: no scope allowed for the client releases the claim` | A claim in `id_token_claims` or `access_token_claims` has no releasing scope among the scopes of that client. The mapping is skipped for every request that names a scope. Add the claim to a custom scope the client may request, or allow the standard scope. |
| `OIDC custom scope is not allowed for any client` | No client lists the scope in `scopes`, and dynamic client registration does not offer it. Without `client_id` the warning names a global custom scope, otherwise a custom scope of that client. |
| `OIDC client scope is neither built in nor declared in custom_scopes or by a hook` | A scope in `scopes` or `implied_scopes` of the client is defined nowhere: it is not built in, not a custom scope, and not required by a Lua hook or a native plugin hook. This is usually a typing error. Declare the scope as a custom scope when another component defines it. |

### 6.3 Token Lifetime Configuration

The lifetime of access tokens and refresh tokens can be configured per client:

```yaml
identity:
  oidc:
    revoke_refresh_token: true
    clients:
      - client_id: my-app
        access_token_lifetime: 1h
        refresh_token_lifetime: 30d
        revoke_refresh_token: false
```

- **`access_token_lifetime`**: Duration of validity for access tokens and ID tokens (default: 1h).
- **`refresh_token_lifetime`**: Duration of validity for refresh tokens (default: 30d). Refresh tokens are only issued
  if the `offline_access` scope is requested.
- **`revoke_refresh_token`**: Enables one-time-use refresh token rotation (default: `true`). When set to `false`,
  Nauthilus keeps the same refresh token valid across refresh requests and omits `refresh_token` from refresh responses,
  which is useful for clients that need stable refresh token reuse semantics.

### 6.4 Implied Scopes (Compatibility)

For compatibility scenarios, clients can define `implied_scopes`. These scopes are added to the effective scope set even
when they are not explicitly requested by the incoming authorization request.

```yaml
identity:
  oidc:
    clients:
      - client_id: "opencloud-desktop"
        scopes:
          - openid
          - profile
          - email
          - offline_access
          - roles
        implied_scopes:
          - offline_access
          - roles
```

Behavior:

- Requested scopes are filtered against the configured `scopes` allow list.
- `implied_scopes` are appended afterward in stable order and deduplicated.
- Implied scopes not present in the client's `scopes` allow list are ignored.
- The resulting effective scope set is used for consent evaluation, claim filtering, and token issuance.

### 6.5 SAML Attribute Mapping

Unlike OIDC, which uses a per-client mapping configuration, the SAML 2.0 implementation in Nauthilus currently includes
all attributes retrieved from the user backend directly into the SAML assertion.

The attributes included are determined by the backend configuration (e.g., the `ldap.search.mapping` section). Each
attribute from the backend becomes a `<saml:Attribute>` in the assertion, with the backend attribute name as the
`Name` and the first value as the `AttributeValue`.

```mermaid
sequenceDiagram
    participant B as Backend (LDAP/Lua)
    participant I as IdP Core
    participant S as SAML Handler
    B -->> I: User Attributes {mail: "user@example.com", groups: ["users"]}
    I -->> S: User Object
    S -> S: Iterate over attributes
    S -->> S: Create saml:Attribute (Name="mail", Value="user@example.com")
```

## 7. Backend & LDAP Interaction

The IdP core interacts with user backends (LDAP or Lua) through the `BackendManager` interface. This abstraction ensures
that protocol handlers remain independent of the underlying storage technology.

### 7.1 Authentication Flow

1. **User Lookup**: The system performs an LDAP search using the configured `user_filter` to find the user's
   Distinguished Name (DN) and retrieve basic attributes (e.g., display name, unique ID).
2. **Credential Verification**:
    - **Password**: A second connection attempt (LDAP Bind) is performed using the user's DN and the provided password.
    - **MFA (TOTP)**: If password authentication succeeds and TOTP is enabled, the system retrieves the encrypted shared
      secret from the attribute defined in `totp_secret_field`.
    - **MFA (WebAuthn)**: If the user has WebAuthn credentials registered, the system performs a FIDO2 assertion (
      Login). Nauthilus supports multiple security keys.
3. **Delayed Response**: If enabled, a normal password failure may proceed to a bound TOTP, WebAuthn, or recovery-code
   challenge only when the selected backend returned a bounded known identity and at least one usable registered factor.
   Accepting that factor still returns the generic authentication failure and never authenticates the browser session;
   see [Delayed Response Without Premature Authentication](#313-delayed-response-without-premature-authentication).

### 7.2 MFA Storage in LDAP

Nauthilus stores second-factor metadata directly in the user's LDAP entry or in child entries, avoiding the need for a
separate database.

- **TOTP**: The shared secret is stored as a plain string in a single attribute (e.g., `nauthilusTotpSecret`).
- **WebAuthn (FIDO2)**: Nauthilus supports two modes of LDAP storage:
    1. **JSON Mode (Recommended)**: Multiple credentials are stored as serialized JSON strings in a multi-valued
       attribute (e.g., `nauthilusFido2Credential`). This is the most flexible approach and easily supports multiple
       devices per user.
        - During the login ceremony, Nauthilus verifies the signature and checks that the `SignCount` provided by the
          device is greater than the one stored in the backend.
        - After a successful login, Nauthilus automatically updates the `SignCount` in the backend (LDAP or Lua) to
          prevent replay attacks and ensure compliance with the WebAuthn specification.
    2. **Individual Attributes**: Credential details (ID, Public Key, Sign Count, etc.) are mapped to individual LDAP
       attributes.

### 7.3 Dynamic Claim Retrieval

During OIDC token issuance or SAML assertion generation, the IdP performs a "Profile Refresh" by querying the backend
for all attributes requested by the client mapping.

```mermaid
sequenceDiagram
    participant I as IdP Core
    participant B as BackendManager
    participant L as LDAP Server
    I ->> B: GetUserByUsername(username, attributes)
    B ->> L: LDAP Search (Filter: (uid=...))
    L -->> B: LDAP Entry {mail: "...", memberOf: [...]}
    B -->> I: User Object with Attributes
    I ->> I: Apply OIDC/SAML Claim Mapping
    I -->> I: Sign JWT / XML
```

### 7.4 Configuration Example (LDAP)

To enable full IdP support with LDAP, ensure your `nauthilus.yaml` includes the relevant mappings. Below is an example
using the recommended JSON mode for WebAuthn. Optional `*_object_class` settings tell Nauthilus which `objectClass` to
auto-add for MFA/WebAuthn writes. If these settings are omitted, the object classes must already exist on the user
entries.

```yaml
auth:
  backends:
    ldap:
      search:
        - protocol: ["oidc", "saml"]
          base_dn: "ou=users,dc=example,dc=com"
          filter:
              user: "(uid=%{username})"
          mapping:
            account_field: "uid"
            display_name_field: "cn"
            totp_secret_field: "nauthilusTotpSecret"
            totp_object_class: "nauthilusMfaAccount"
            # JSON mode: Use the field that stores all credentials
            webauthn_credential_field: "nauthilusFido2Credential"
            webauthn_object_class: "nauthilusFido2Account"
          groups:
              # member_of | search | hybrid
              strategy: "hybrid"
              # Used by member_of and hybrid
              attribute: "memberOf"
              # Used by search and hybrid (defaults shown)
              base_dn: "ou=groups,dc=example,dc=com"
              scope: "sub"
              # Macros use Nauthilus syntax (LDAP-escaped automatically):
              # %{user_dn}, %{account}, %{username}, %{tenant}, ...
          filter: "(|(member=%{user_dn})(uniqueMember=%{user_dn})(memberUid=%{account}))"
          name_attribute: "cn"
          recursive: true
          max_depth: 4
```

### 7.5 FIDO2 LDAP Schema & LDIF Examples

For a clean integration, Nauthilus provides a dedicated LDAP schema.

#### Adding the Schema (olc / cn=config)

Save the following as `nauthilus.ldif` and import it into your LDAP server:

```ldif
dn: cn=nauthilus,cn=schema,cn=config
objectClass: olcSchemaConfig
cn: nauthilus
olcAttributeTypes: ( 1.3.6.1.4.1.31612.1.5.1.1 NAME 'nauthilusFido2Credential'
  DESC 'Serialized WebAuthn credential (JSON)'
  EQUALITY caseIgnoreMatch
  SUBSTR caseIgnoreSubstringsMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )
olcAttributeTypes: ( 1.3.6.1.4.1.31612.1.5.1.2 NAME 'nauthilusTotpRecoveryCode'
  DESC 'One-time use recovery codes for TOTP'
  EQUALITY caseIgnoreMatch
  SUBSTR caseIgnoreSubstringsMatch
  SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )
olcObjectClasses: ( 1.3.6.1.4.1.31612.1.5.2.1 NAME 'nauthilusFido2Account'
  DESC 'Auxiliary object class for FIDO2 WebAuthn credentials'
  SUP top
  AUXILIARY
  MAY ( nauthilusFido2Credential ) )
olcObjectClasses: ( 1.3.6.1.4.1.31612.1.5.2.2 NAME 'nauthilusMfaAccount'
  DESC 'Auxiliary object class for MFA settings'
  SUP top
  AUXILIARY
  MAY ( nauthilusTotpRecoveryCode ) )
```

#### Multi-Device Support in LDAP

To support multiple FIDO2 devices for a single user, simply add multiple values to the `nauthilusFido2Credential`
attribute. Each value contains a self-contained JSON representation of a device.

**Example user entry with two devices:**

```ldif
dn: uid=jdoe,ou=users,dc=example,dc=com
objectClass: inetOrgPerson
objectClass: nauthilusFido2Account
uid: jdoe
cn: John Doe
sn: Doe
nauthilusFido2Credential: {"credentialID":"abc...","publicKey":"def...","signCount":123,...}
nauthilusFido2Credential: {"credentialID":"xyz...","publicKey":"ghi...","signCount":456,...}
```

### 7.6 TOTP Backup / Recovery Codes

Nauthilus allows users to generate a set of one-time use recovery codes. These codes can be used instead of a standard
TOTP code during the 2FA phase.

- **Generation**: Users can generate a new set (default 10 codes) in the 2FA settings. Generating new codes invalidates
  all previous ones.
- **Storage**: Codes are stored as plain strings in a multi-valued LDAP attribute (e.g., `nauthilusTotpRecoveryCode`) or
  via the Lua backend.
- **Consumption**: When a recovery code is used, it is immediately and permanently removed from the backend.
- **Validation**: The validation logic (`server/core/totp.go`) checks the user's recovery codes before attempting
  standard TOTP verification.

**Configuration Example (LDAP):**

```yaml
auth:
  backends:
    ldap:
      search:
        - protocol: ["oidc", "saml"]
          mapping:
            totp_recovery_field: "nauthilusTotpRecoveryCode"
            totp_recovery_object_class: "nauthilusMfaAccount"
```

## 8. Token Endpoint Client Authentication and Client Credentials Grant

OIDC token requests have two separate layers:

1. **Client authentication** proves which configured OIDC client is calling the endpoint.
2. **Grant processing** handles the requested `grant_type` after the client has been authenticated.

Nauthilus authenticates the client at `/oidc/token` before dispatching by `grant_type`. Therefore
`client_secret_basic`, `client_secret_post`, `private_key_jwt`, and `none` are token endpoint client authentication
methods. They are not specific to the Client Credentials Grant. The same authentication layer is used before
`authorization_code`, `refresh_token`, `client_credentials`, and device-code token handling.

The Client Credentials Grant (RFC 6749 §4.4) is one grant handled after successful client authentication. It allows
machine-to-machine (M2M) authentication where the client itself is the resource owner. It needs a confidential
client (`OIDCClient.HasConfidentialClientAuth`): one that signs in with its secret, or with a registered key through
`private_key_jwt`; a public client (`none`) is refused at load, in the token handler and in the issuer. Unlike the Authorization Code
Grant, no user interaction is involved and only an access token is returned (no ID token, no refresh token).

### 8.1 Architecture Overview

```mermaid
sequenceDiagram
    participant C as Client
    participant T as Token Endpoint
    participant I as NauthilusIdP

    C ->> T: POST /oidc/token<br/>grant_type=...<br/>+ client authentication
    T ->> T: Authenticate client<br/>(client_secret, private_key_jwt, or none)
    T ->> T: Dispatch by grant_type
    alt authorization_code
        T ->> I: IssueTokens(session)
        I -->> T: id_token + access_token + optional refresh_token
    else refresh_token
        T ->> I: ExchangeRefreshToken(refresh_token, clientID)
        I -->> T: refreshed tokens
    else client_credentials
        T ->> I: IssueClientCredentialsToken(clientID, scopes)
        I -->> T: access_token + expires_in
    else device_code
        T ->> I: Issue device-code tokens after user authorization
        I -->> T: id_token + access_token
    end
    T -->> C: Token response or OAuth error
```

### 8.2 Signing Abstraction

Token signing uses an OOP abstraction (`server/idp/signing`) that supports multiple algorithms via the `Signer` and
`Verifier` interfaces. Token issuance and `private_key_jwt` client assertion verification share this abstraction, but
they use different keys and directions: Nauthilus signs issued tokens with its IdP signing key, while it verifies client
assertions with each client's configured public key.

**Supported algorithms:**

| Algorithm | Type    | Status    | Use Case                           |
|-----------|---------|-----------|------------------------------------|
| RS256     | RSA     | Mandatory | Server-side token signing, default |
| EdDSA     | Ed25519 | Optional  | Client assertion verification      |

Automatic key rotation generates RSA keys of 3072 bits; `--gen-oidc-key` prints 4096-bit keys by default
(`--key-bits`). Configured static keys keep their size. Use at least RSA-3072 for new static keys and prefer RS256
over EdDSA, because current US government guidance on cryptography flags 256-bit elliptic curves, Ed25519 included,
and names RSA-3072 or P-384 as the base size for signing roots.

**Key interfaces:**

```go
// Signer signs JWT tokens.
type Signer interface {
    Sign(claims jwt.MapClaims) (string, error)
    Algorithm() string
    KeyID() string
    PublicKey() crypto.PublicKey
}

// Verifier verifies JWT tokens.
type Verifier interface {
    Verify(tokenString string) (jwt.MapClaims, error)
    Algorithm() string
}
```

The `MultiVerifier` tries multiple verifiers in order, enabling key rotation and multi-algorithm support.

### 8.3 Client Authentication Methods

A shared secret is verified by the client itself (`config.OIDCClient.VerifyClientSecret`), which is the one place
that compares client secrets. Assertion-based authentication is abstracted via the `ClientAuthenticator` interface
(`server/idp/clientauth`), which `private_key_jwt` implements:

```go
type ClientAuthenticator interface {
    Authenticate(request *AuthRequest) error
    Method() string
}
```

#### 8.3.1 client_secret_basic / client_secret_post

The client sends its `client_id` and `client_secret` either via HTTP Basic Authentication or as POST form parameters.
The examples below use `client_credentials`, but the same authentication envelope is valid for other token endpoint
grants supported by the configured client.

With Basic, RFC 6749 (section 2.3.1) has the client form-encode both values before it builds the header, and the
server decodes them that way: a `+` in an unencoded secret arrives as a space, and `%41` as `A`. `curl -u` does not
encode, and neither does `curl -d` for the POST form, where `--data-urlencode` does. A secret of letters and digits,
such as a hexadecimal one, is the same in both forms.

```bash
# Basic Auth
curl -X POST https://issuer.example.com/oidc/token \
  -u "my-client:my-secret" \
  -d "grant_type=client_credentials" \
  -d "scope=api.read api.write"

# POST body
curl -X POST https://issuer.example.com/oidc/token \
  -d "grant_type=client_credentials" \
  -d "client_id=my-client" \
  -d "client_secret=my-secret" \
  -d "scope=api.read api.write"
```

**Keeping only a digest of the secret.** No flow needs the client secret in plain text on the server; it is only
compared with what the client presents. A client may therefore carry `client_secret_digest` instead of
`client_secret`: the string `sha256:` followed by the 64 hexadecimal digits of the SHA-256 digest of the secret.
Nothing changes for the client, which keeps sending the secret itself.

The admin client prints the value for the key. It asks for the secret twice without echo, or reads it from a file
or standard input, and computes the digest locally:

```bash
contrib/client/nauthilus-admin.py oidc clients digest
```

Without the client, a shell does the same:

```bash
# Read the secret without echo and without leaving it in the shell history, then print the value for the key.
# printf, not echo: a trailing newline would become part of the digest. On macOS use "shasum -a 256".
IFS= read -rs CLIENT_SECRET
printf 'sha256:%s\n' "$(printf %s "$CLIENT_SECRET" | sha256sum | cut -d' ' -f1)"
unset CLIENT_SECRET
```

```yaml
oidc:
  clients:
    - client_id: "m2m-service"
      client_secret_digest: "sha256:6f1a…"   # 64 hexadecimal digits
      token_endpoint_auth_method: client_secret_basic
```

- A client carries one form or none. A document that sets both `client_secret` and `client_secret_digest` for one
  client does not load, and neither does a value of another form or the digest of an empty secret.
- A client with a digest is a confidential client in every respect: it is not a public client, it may use the
  `client_credentials` grant, and it may hold introspection authority.
- A plain SHA-256 digest protects copies of the configuration, such as backups or a repository, only if the secret
  is long and random; a secret that can be guessed can be found from its digest offline. Generate the secret, for
  example with `openssl rand -hex 32`.
- The digest is redacted in configuration dumps and logs like a secret.
- Environment expansion works for the key as for every other value (`client_secret_digest: "${M2M_SECRET_DIGEST}"`).

#### 8.3.2 private_key_jwt (RFC 7523)

The client signs a JWT assertion with its private key and sends it as `client_assertion`. Nauthilus verifies the
assertion using the client's pre-registered public key before it processes the requested grant. This method does not use
mTLS and does not require a shared client secret to be stored by the server.

**JWT assertion requirements (per RFC 7523):**

| Claim | Value                                                                                         |
|-------|-----------------------------------------------------------------------------------------------|
| `iss` | Must match the `client_id`                                                                    |
| `sub` | Must match the `client_id`                                                                    |
| `aud` | Must be the endpoint URL that receives the assertion (`/oidc/token` or `/oidc/introspect`)    |
| `exp` | Expiration time; assertions should be short-lived, for example one to five minutes            |
| `jti` | Unique assertion identifier; required for one-time replay protection                          |

Nauthilus validates the assertion signature, `iss`, `sub`, `aud`, `exp`, `iat` and `nbf` when present, and `jti`. Client
assertions are one-time use within their validity window. Reusing the same `(client_id, audience, jti)` tuple fails as
`invalid_client`; a token-endpoint assertion and an introspection-endpoint assertion remain independent because the
endpoint audience is part of the replay scope. Replay markers are stored in Redis under the configured Redis prefix with
hashed keys, so raw client identifiers, endpoint URLs, and `jti` values are not embedded in Redis key names.

Assertion replay protection fails closed. If Redis is unavailable or the replay marker cannot be written, Nauthilus
rejects `private_key_jwt` client authentication with `invalid_client`. Assertions must have a short lifetime: the fixed
maximum is five minutes, with a 30 second clock-skew allowance. If `iat` is omitted, the remaining `exp` lifetime must
still fit within that bound.

`private_key_jwt` is a client authentication method, not a grant type. It is independent from PKCE; public-client PKCE
requirements still apply wherever Nauthilus classifies the client as public.

```bash
curl -X POST https://issuer.example.com/oidc/token \
  -d "grant_type=authorization_code" \
  -d "code=SplxlOBeZQQYbYS6WxSbIA" \
  -d "redirect_uri=https://app.example.com/callback" \
  -d "client_id=my-client" \
  -d "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  -d "client_assertion=eyJhbGciOiJSUzI1NiIs..."
```

For M2M clients the same authentication method can be used with the Client Credentials Grant:

```bash
curl -X POST https://issuer.example.com/oidc/token \
  -d "grant_type=client_credentials" \
  -d "client_id=m2m-service-pki" \
  -d "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  -d "client_assertion=eyJhbGciOiJSUzI1NiIs..." \
  -d "scope=api.read"
```

Client-credentials access tokens issued by Nauthilus are resource-bound to exactly one protected API. Scope-family
classification happens before any token, session, or flow write:

| Requested scope family | Issued audience | Result |
| --- | --- | --- |
| One or both Policy-family scopes (`nauthilus:policy_evaluate`, `nauthilus:policy_diagnostics`) and no backchannel scope | Exact single audience `nauthilus:policy` | Policy token |
| No Policy scope, including an empty request or only existing non-Policy service scopes | Exact single audience `nauthilus:backchannel` | Backchannel token |
| Either Policy scope plus any backchannel scope | None | `invalid_scope`; nothing is persisted |

If client filtering would remove or replace an explicitly requested resource family, the request also fails with
`invalid_scope` before token generation or persistence. It cannot silently receive the other resource's audience. An
empty request may still receive configured implied scopes because it did not select a conflicting resource family.

JWT access tokens carry `token_type=access_token`, the classified resource audience, and the issuer-owned `client_id`;
opaque validation and introspection produce the same claims. The classified audience is persisted as an explicit
token/session property and is not inferred from scopes after issuance.

Policy HTTP and gRPC endpoints require the normalized audience set to be exactly `{nauthilus:policy}`. They identify
the service client only by the issuer-validated `client_id`; missing or ambiguous values fail authentication, with no
fallback to `sub`, `azp`, or `iss`. Existing authentication, identity, management, and MFA backchannel routes retain
their backchannel contract and reject Policy tokens. Backchannel HTTP and gRPC also require the issuer-owned non-empty
`client_id` emitted for a service token; a browser access token with a colliding client audience is rejected. Policy
endpoints reject backchannel tokens. External issuers must honor the same separation, and clients that need both
resources must request, cache, and rotate two independent tokens.

The `openid` scope is not valid for `client_credentials`; requests that include it fail with `invalid_scope` because
service tokens do not represent an end-user identity and cannot receive ID tokens or UserInfo claims. Resource-bound
issuance remains separate from Policy caller admission. The active top-level `policy` generation does not grant a
backchannel token Policy authority or a Policy token backchannel authority.

### 8.4 Configuration

#### Dedicated backchannel introspection clients

A static confidential OIDC client can set `allow_backchannel_introspection: true`
to inspect other clients' service access tokens for exactly `nauthilus:backchannel`.
The default is `false`; this permission grants neither API access nor token issuance.
See the [configuration reference and 60-identity.yml example](../../docs/oidc-introspection.md)
for authentication requirements, response claims, and opaque-token migration details.

#### Resource servers introspecting user tokens

A static confidential client (the same authentication requirements as for `allow_backchannel_introspection`) can
declare a `token_introspection` block. It lets the client introspect user access tokens issued to other clients and
registers the RFC 8707 resource indicators it owns (see
[section 3.1.7](#317-resource-indicators-rfc-8707-and-delegated-user-token-introspection)):

```yaml
identity:
  oidc:
    clients:
      - name: shardpost-introspection
        client_id: shardpost-introspection
        client_secret: "${SHARDPOST_INTROSPECTION_SECRET}"
        token_endpoint_auth_method: client_secret_basic
        token_introspection:
          resources: ["https://mail.example.org/jmap"]
          clients: ["roundcube-app"]
          dynamic_client_profiles: ["mail-client-v1"]
          managed_clients: true
```

Configuration validation rejects the block for public, dynamic, or incompletely authenticated clients; resources
that are not absolute URIs, contain a fragment or whitespace, use the reserved `nauthilus:` scheme, equal a
configured `client_id`, or are already owned by another client; `clients` entries that are unknown or name the
client itself; `dynamic_client_profiles` entries other than the configured registration profile or while dynamic
client registration is disabled; `managed_clients` while `identity.oidc.managed_clients.enabled` is off; and
`resources` without any entry in `clients` or `dynamic_client_profiles` and without `managed_clients`.

`managed_clients` is a statement of trust in whoever may create clients: with it, a caller that holds
`nauthilus:config_write` can create a client whose user tokens this resource server accepts and which may ask
for its resources. Turn it on for resource servers that are meant to serve every application of the tenant.

#### Client with client_secret authentication for client_credentials

```yaml
oidc:
  clients:
    - client_id: "m2m-service"
      client_secret: "super-secret-value"
      grant_types:
        - client_credentials
      scopes:
        - api.read
        - api.write
      access_token_lifetime: 1h
      token_endpoint_auth_method: client_secret_basic
```

#### Authorization Code client with private_key_jwt authentication (RS256)

```yaml
oidc:
  clients:
    - client_id: "web-app-pki"
      grant_types:
        - authorization_code
        - refresh_token
      redirect_uris:
        - "https://app.example.com/callback"
      scopes:
        - openid
        - profile
        - email
      require_pkce: true
      access_token_lifetime: 1h
      token_endpoint_auth_method: private_key_jwt
      client_public_key_algorithm: RS256
      client_public_key: |
        -----BEGIN PUBLIC KEY-----
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A...
        -----END PUBLIC KEY-----
```

#### Client Credentials client with private_key_jwt authentication (EdDSA / Ed25519)

```yaml
oidc:
  clients:
    - client_id: "m2m-service-eddsa"
      grant_types:
        - client_credentials
      scopes:
        - api.read
      access_token_lifetime: 1h
      token_endpoint_auth_method: private_key_jwt
      client_public_key_algorithm: EdDSA
      client_public_key_file: /etc/nauthilus/keys/client-ed25519.pub
```

#### Configuration fields reference

| Field                                         | Type       | Default                | Description                                                                                  |
|-----------------------------------------------|------------|------------------------|----------------------------------------------------------------------------------------------|
| `grant_types`                                 | `[]string` | `[authorization_code]` | Allowed grant types for this client                                                          |
| `token_endpoint_auth_method`                  | `string`   | (any secret method)    | `client_secret_basic`, `client_secret_post`, `private_key_jwt`, or `none`                    |
| `require_pkce`                                | `bool`     | `false`                | Require PKCE with `S256`; always required for public clients                                 |
| `client_secret`                               | `string`   | —                      | Shared secret in plain text for `client_secret_basic` and `client_secret_post`               |
| `client_secret_digest`                        | `string`   | —                      | `sha256:` plus the hexadecimal SHA-256 digest of the secret, instead of `client_secret`      |
| `client_public_key`                           | `string`   | —                      | PEM-encoded public key (inline) for `private_key_jwt`                                        |
| `client_public_key_file`                      | `string`   | —                      | Path to PEM file containing the public key                                                   |
| `client_public_key_algorithm`                 | `string`   | `RS256`                | Algorithm for the client's public key (`RS256` or `EdDSA`)                                   |
| `allow_backchannel_introspection`             | `bool`     | `false`                | Let this confidential client introspect `nauthilus:backchannel` service tokens               |
| `token_introspection.resources`               | `[]string` | `[]`                   | RFC 8707 resource indicators this client owns; each has exactly one owner                    |
| `token_introspection.published`               | `[]string` | `[]`                   | Own resources that the provider metadata names in `protected_resources` (RFC 9728)           |
| `token_introspection.reads`                   | `[]string` | `[]`                   | Resources of other clients whose user tokens it may introspect as well                       |
| `token_introspection.clients`                 | `[]string` | `[]`                   | File or managed clients whose plain user tokens it may introspect and request its resources  |
| `token_introspection.dynamic_client_profiles` | `[]string` | `[]`                   | Accepted dynamic client registration profiles treated like `clients`               |
| `token_introspection.managed_clients`         | `bool`     | `false`                | Treat every managed client of the tenant like an entry of `clients`                          |

### 8.5 Token Response

The Client Credentials Grant returns only an access token (per RFC 6749 §4.4.3):

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

No `id_token` or `refresh_token` is included in the response.

### 8.6 Package Structure

```
server/idp/
├── signing/
│   ├── signer.go           # Signer/Verifier interfaces, RS256 + EdDSA implementations
│   └── signer_test.go      # Unit tests for all signing/verification paths
├── clientauth/
│   ├── authenticator.go    # ClientAuthenticator interface, PrivateKeyJWT
│   └── authenticator_test.go # Unit tests for all authentication methods
└── nauthilus_idp.go         # IssueClientCredentialsToken method
```

## 9. Device Authorization Grant (RFC 8628)

The Device Authorization Grant (also known as "Device Code Flow") enables OAuth 2.0 authorization on input-constrained
devices that cannot use a browser directly — such as CLI tools, smart TVs, IoT devices, or headless servers.

### 9.1 Overview

The flow delegates user authentication to a separate device with a full browser. The input-constrained device displays a
short user code and a verification URL. The user opens that URL on another device (e.g., smartphone or laptop), enters
the code, and authenticates. Meanwhile, the original device polls the token endpoint until authorization is complete.

**Key benefits:**

- No credential entry on the constrained device itself
- MFA-compatible (authentication happens in a full browser)
- Ideal for CLI-based OAuth2 authentication (e.g., `nauthilus-client`)
- Enables XOAUTH2/OAUTHBEARER for mail clients without embedded browsers

### 9.2 Signal Flow

```mermaid
sequenceDiagram
    participant D as Device / CLI
    participant AS as Authorization Server
    participant F as Frontend Handler
    participant A as Auth Application
    participant P as Shared Decision Service
    participant U as User (Browser)
    Note over D, U: Phase 1: Device Authorization Request
    D ->> AS: POST /oidc/device (client_id, scope)
    AS -->> D: device_code, user_code, verification_uri, expires_in, interval
    Note over D, U: Phase 2: User Verification
    D ->> D: Display user_code and verification_uri to user
    U ->> AS: POST /oidc/device/verify (user_code)
    AS ->> AS: Atomically claim code and consume user-code index
    AS ->> AS: Start typed device flow bound to code digest, client, and scopes
    AS ->> U: 303 Redirect to /login?flow=opaque-ticket
    U ->> F: Submit credentials through canonical login
    F ->> A: Authenticate(AuthInput, device internal profile)
    critical Active generation-backed policy evaluation
        A ->> P: Admit and run shared authn checkpoints
        P -->> A: Terminal auth decision
    end
    A -->> F: Detached identity and backend-affinity outcome
    alt Assurance Required
        F ->> U: Redirect to typed TOTP, WebAuthn, or recovery StepUp
        U ->> F: Submit proof with the same bound flow
        F ->> F: Atomically complete StepUp
    end
    F ->> U: Redirect to /oidc/device/consent?flow=opaque-ticket
    U ->> AS: POST consent decision and optional scopes
    AS ->> A: LookupIdentity(AuthInput, device claim-release profile)
    critical Active generation-backed policy evaluation
        A ->> P: Admit and run shared identity checkpoint
        P -->> A: Terminal identity decision
    end
    A -->> AS: Detached claims input
    AS ->> AS: Terminal device CAS
    AS ->> AS: Persist grant and consume typed browser flow
    AS -->> U: Render authorized or denied terminal page
    Note over D, U: Phase 3: Token Polling
    D ->> AS: POST /oidc/token (grant_type=device_code, device_code, client_id)
    AS -->> D: { "error": "authorization_pending" }
    Note right of D: Wait interval seconds...
    D ->> AS: POST /oidc/token (grant_type=device_code, device_code, client_id)
    AS -->> D: { access_token, id_token, token_type, expires_in }
```

### 9.3 Endpoints

#### 9.3.1 Device Authorization Endpoint

**`POST /oidc/device`**

The device initiates the flow by requesting a device code and user code.

**Request parameters:**

| Parameter   | Required | Description                                                                                            |
|-------------|----------|--------------------------------------------------------------------------------------------------------|
| `client_id` | Yes      | The registered client ID                                                                               |
| `scope`     | No       | Space-separated list of scopes                                                                         |
| `resource`  | No       | RFC 8707 resource indicator; may repeat. Stored with the device request and bound to the issued tokens |

**Response (200 OK):**

```json
{
    "device_code": "2jGkLr1YKz8mN4pQwXvB...",
    "user_code": "ABCD-EFGH",
    "verification_uri": "https://issuer.example.com/oidc/device/verify",
    "expires_in": 600,
    "interval": 5
}
```

**Error responses:**

| HTTP Status | Error Code            | Condition                                                                       |
|-------------|-----------------------|---------------------------------------------------------------------------------|
| 400         | `invalid_request`     | Missing `client_id`                                                             |
| 401         | `invalid_client`      | Unknown client                                                                  |
| 400         | `unauthorized_client` | Client does not have `device_code` grant type                                   |
| 400         | `invalid_target`      | A `resource` value is malformed, unregistered, or not requestable by the client |

#### 9.3.2 Device Verification Endpoint

**`POST /oidc/device/verify`**

The user submits only the displayed user code. The canonical device handler claims that code exactly once and then
redirects to the shared canonical login flow. Credentials are never accepted by the device-code entry endpoint.

**Request parameters:**

| Parameter   | Required | Description                           |
|-------------|----------|---------------------------------------|
| `user_code` | Yes      | The user code displayed by the device |

**Behavior:**

The claim operation removes the user-code index and locks the pending device request in one Redis transaction. The
typed browser flow retains only a non-reversible user-code digest and the validated device/client/scope binding. The
shared login and MFA policy then establish identity and assurance before device consent can be loaded.

**Error responses:**

| HTTP Status | Error Code        | Condition                    |
|-------------|-------------------|------------------------------|
| 400         | `invalid_request` | Missing required parameters  |
| 400         | `invalid_grant`   | Invalid or expired user code |
| 400         | `expired_token`   | Device code has expired      |
| 409         | conflict          | Claimed, replayed, or mismatched code |

**Security note:** The user code is normalized (uppercased, hyphens/spaces removed) before lookup, so users can enter
it in any format (e.g., `abcd-efgh`, `ABCDEFGH`, or `ABCD EFGH`).

#### 9.3.3 Device Consent Endpoint

**`GET /oidc/device/consent`**

Renders the consent page for the device code flow. The page displays the client name and requested scopes, allowing
the user to accept or deny the authorization.

**`POST /oidc/device/consent`**

Processes the bound user's consent decision. On acceptance, optional scopes may only narrow the original scope set;
claims are hydrated through the selected backend and the terminal device CAS publishes `authorized`. On denial, the
same terminal CAS publishes `denied`. Replay is rejected.

**Request parameters:**

| Parameter        | Required | Description                                      |
|------------------|----------|--------------------------------------------------|
| `submit`         | Yes      | `allow` or `deny`                                |
| `optional_scope` | No       | Repeated checked optional scopes; cannot expand |

Remembered consent is a typed `ConsentGrant` bound to identity reference, client ID, normalized scopes, grant time,
and grant expiry. It is not browser-session data.

#### 9.3.4 Token Endpoint (Device Code Grant)

**`POST /oidc/token`**

`GET /oidc/token` is optional and disabled by default. Enable only when needed via:

```yaml
identity:
    oidc:
        token_endpoint_allow_get: true
```

The device polls this endpoint until the user completes authorization.

**Request parameters:**

| Parameter     | Required | Description                                                                                        |
|---------------|----------|----------------------------------------------------------------------------------------------------|
| `grant_type`  | Yes      | Must be `urn:ietf:params:oauth:grant-type:device_code`                                             |
| `device_code` | Yes      | The device code from the authorization response                                                    |
| `client_id`   | Yes      | The registered client ID                                                                           |
| `resource`    | No       | Subset of the device request's resources that narrows the access token; otherwise `invalid_target` |

**Polling responses (per RFC 8628 §3.5):**

| HTTP Status | Error Code              | Meaning                                  |
|-------------|-------------------------|------------------------------------------|
| 400         | `authorization_pending` | User has not yet completed authorization |
| 400         | `slow_down`             | Client is polling too frequently         |
| 400         | `expired_token`         | Device code has expired                  |
| 400         | `access_denied`         | User denied the authorization request    |

**Success response (200 OK):**

```json
{
    "access_token": "eyJhbGciOiJSUzI1NiIs...",
    "token_type": "Bearer",
    "expires_in": 3600,
    "id_token": "eyJhbGciOiJSUzI1NiIs...",
    "refresh_token": "na_rt_..."
}
```

The `id_token` is included when `openid` is in the requested scopes. The `refresh_token` is included when
`offline_access` is in the requested scopes. If `revoke_refresh_token` is disabled, refresh responses reuse the
existing refresh token and therefore do not return a new `refresh_token`.

### 9.4 Configuration

#### Client configuration for device code flow

```yaml
oidc:
    clients:
        -   client_id: "cli-tool"
            client_secret: "cli-secret"
            grant_types:
                - urn:ietf:params:oauth:grant-type:device_code
            scopes:
                - openid
                - email
                - offline_access
            redirect_uris: [ ]
            access_token_lifetime: 1h
```

#### Global device code settings

```yaml
oidc:
    device_code_expiry: 10m              # How long a device code remains valid (default: 10m)
    device_code_polling_interval: 5      # Minimum polling interval in seconds (default: 5)
    device_code_user_code_length: 8      # Length of the user code characters (default: 8)
```

#### Configuration fields reference

| Field                          | Type       | Default | Description                                     |
|--------------------------------|------------|---------|-------------------------------------------------|
| `device_code_expiry`           | `duration` | `10m`   | TTL for device codes in Redis                   |
| `device_code_polling_interval` | `int`      | `5`     | Minimum seconds between client polling attempts |
| `device_code_user_code_length` | `int`      | `8`     | Number of characters in the generated user code |

### 9.5 Discovery

The device authorization endpoint is advertised in the OpenID Connect Discovery document:

```json
{
    "device_authorization_endpoint": "https://issuer.example.com/oidc/device",
    "response_types_supported": ["code"],
    "grant_types_supported": [
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:device_code"
    ]
}
```

### 9.6 Security Considerations

- **User code charset:** Uses uppercase letters excluding visually ambiguous characters (O, I, L) and digits (0, 1) to
  reduce user input errors.
- **Polling rate limiting:** The `slow_down` error is returned when a client polls faster than the configured interval,
  per RFC 8628 §3.5.
- **One-time use:** The user-code index is consumed when the browser claims it; the device record then permits only one
  terminal pending-and-locked to authorized-or-denied CAS, and successful token polling consumes the result.
- **Encryption at rest:** Device code data in Redis is encrypted using the configured Redis security manager
  (ChaCha20-Poly1305 when an encryption secret is set).
- **Expiration:** Device codes automatically expire in Redis after the configured TTL.
- **Authentication on verification:** Verification redirects into the canonical login flow. The device entry endpoint
  itself accepts no credentials.
- **MFA enforcement:** When a user has MFA configured (TOTP or WebAuthn), the device code verification endpoint enforces
  MFA before authorizing the device. The MFA flow reuses the shared login infrastructure, ensuring consistent security
  policies across all grant types.
- **Consent enforcement:** The device code flow enforces user consent unless the client has `skip_consent` configured.
  Remembered decisions are scope-bounded typed grants, not browser cookie fields.

### 9.7 Package Structure

```
server/core/cookie/
├── envelope.go                # Authenticated opaque v1 browser envelope
├── canonical_middleware.go    # Protocol-entry and continuation checkpoints
├── runtime.go                 # SessionAnchor lifecycle and tombstone-first revocation
├── login_completion.go        # Identity publication and handle rotation
└── step_up_completion.go      # Revision-bound assurance completion
server/sessionstate/
├── contracts.go               # SessionAnchor and typed child record contracts
├── redis_store.go             # Atomic indexed commits, consumes, and revocation
├── consent_grant.go           # Identity-client-scope-bound remembered consent
└── keyspace.go                # Fixed current-v1 owner keyspace
server/idp/
├── device_code.go             # Atomic user-code claim and terminal device CAS
└── redis_storage.go           # Authorization-code and token-family storage
server/idp/flow/
├── state.go                   # Protocol-neutral state and canonical metadata bindings
├── typed_store.go             # Typed OIDC/SAML persistence and atomic consume
├── protocol_aggregate.go      # Parent-flow load and transition composition
├── controller.go              # Policy-controlled lifecycle transitions
├── policy.go                  # Allowed transitions per flow type
└── transition_audit.go        # Audit logging for state changes
server/handler/frontend/idp/
├── canonical_runtime.go       # Canonical runtime composition
├── frontend.go                # Canonical frontend route registrar and login UI
├── canonical_oidc_authorization.go # Authorize, consent, code issuance, and tracking
├── canonical_oidc_device.go   # Device verification, consent, claims, and terminal publish
├── canonical_saml.go          # SSO request binding, assertion, and single-use completion
├── canonical_mfa_selection.go # Parent-bound assurance selection
├── canonical_totp*.go         # TOTP verification and enrollment
├── canonical_webauthn*.go     # WebAuthn ceremonies and enrollment
├── canonical_recovery*.go     # Recovery verification and enrollment
├── canonical_self_service.go  # Authenticated self-service operations
├── oidc.go                    # Sole OIDC registrar plus cookie-free backchannels and logout fanout
└── saml.go                    # Sole SAML registrar, metadata, and canonical SLO
```


### Browser SSO, explicit account selection, and enrollment navigation

Without Remember me, the browser envelope is a session cookie (no Max-Age).
The server still maintains SSO state across protocol steps and browser tabs:
30 minutes idle, at most seven days without a new primary authentication.
Closing one tab does not end this session; browser session restoration may also
retain session cookies. Remember me adds cookie persistence for the configured
lifetime, capped at 30 days. Application tokens have independent lifetimes.

A fresh authorization request with `prompt=login` or `prompt=select_account`
starts an anonymous browser session and invalidates the previous browser SSO
anchor and pending operations. Existing application tokens are not revoked.
This single-account implementation presents credentials again for account
selection; pending login tabs from the previous browser session must restart.
The already bound continuation ticket prevents repeatedly restarting the same
successful login. A `login_hint` from the bound authorization request only
prefills the editable username; it never selects or authenticates an identity.
Prompt values are space-separated: `select_account consent` requests both
credentials/account choice and consent. Combining `none` with other values is
rejected before changing the session.

HTMX alone follows `HX-Redirect` after enrollment. The shared UI must not replay
that redirect, because navigating twice can interrupt or consume a single-use
recovery-code page. The deterministic JavaScript regression test runs as part
of the browser release gate. It reproduces duplicate navigation, not a specific
historic browser/network timing sequence.
