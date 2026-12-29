# Nauthilus Identity Provider (IdP) - Comprehensive User Manual

This manual describes the configuration, architecture, and usage of the integrated Identity Provider (IdP) in Nauthilus.

---

## 1. Purpose

The integrated IdP of Nauthilus was developed to provide identity services in a streamlined way.

- **All-in-one**: Authentication (LDAP/Lua), 2FA (TOTP/WebAuthn), and protocol provisioning (OIDC/SAML2) in a single
  binary.
- **GitOps-Ready**: The entire configuration (clients, service providers) is done declaratively in `nauthilus.yaml`.
- **Modern User Experience**: A lean, HTMX-based UI ensures smooth flows without unnecessary page reloads.
- **Flexibility**: Seamless integration into existing LDAP structures or fully custom logic via Lua.

---

## 2. Configuration

The Identity Provider configuration is located in the `identity` section of the `nauthilus.yaml` file.

### 2.1 Section `identity`

This is the central configuration for the Identity Provider.

- **Clients**: Are defined directly here.
- **Protocols**: OIDC and SAML2.
- **UI**: Uses the modernized templates (`idp_*.html`).

---

## 3. OIDC Configuration

Enable OIDC in the `identity` section:

```yaml
identity:
  oidc:
    enabled: true
    issuer: "https://auth.example.com"
    # Multiple keys (Key Rotation support):
    signing_keys:
      - id: "key-2025-01"
        key: |
          -----BEGIN RSA PRIVATE KEY-----
          ...
          -----END RSA PRIVATE KEY-----
        active: true
    # Auto Key Rotation (stored encrypted in Redis):
    auto_key_rotation: true
    key_rotation_interval: 24h
    key_max_age: 168h # 7 days
    # Default access token type (jwt or opaque):
    access_token_type: "jwt"
    clients:
      - client_id: "myapp"
        client_secret: "secret"
        # Overwrite access token type for this client:
        access_token_type: "opaque"
        redirect_uris:
          - "https://myapp.example.com/callback"
        scopes: [ "openid", "profile", "email", "groups" ]
        skip_consent: false
        delayed_response: true
        claims:
          name: "displayName"
          email: "mail"
          groups: "memberOf"
```

### OIDC Features:

- **Delayed-Response**: If enabled (`delayed_response: true`), the system will not immediately reveal whether login
  credentials were correct. Instead, it will always proceed to the MFA check (provided the user exists). Only at the end
  of the process is an error displayed if the original credentials were wrong. This makes account enumeration
  significantly harder.
- **Introspection**: Allows applications (clients) to check the validity of an access token directly with the IdP.
- **Discovery**: The configuration is provided at `/.well-known/openid-configuration`.
- **RS256**: Tokens are signed by default with the configured RSA key.
- **JWKS Support**: Public keys are provided for automatic verification by clients.
- **Opaque Access Tokens**: Support for opaque access tokens stored in Redis, providing enhanced security and session
  management capabilities.
- **Dynamic Mapping**: LDAP attributes or Lua results are mapped to OIDC claims at runtime.
- **Logout**: Supports RP-initiated logout as well as Front-channel and Back-channel logout.

### Authentication Boundary And Browser State

OIDC authorization-code and device-code login, SAML authentication, delayed response, and the identity lookups needed
by MFA, WebAuthn, backend affinity, and claim release use the common authentication application boundary. Each protocol
adapter selects an exact host-owned internal caller profile and maps the operation's explicit transport, OIDC-client or
SAML-SP, correlation, localization, requested-attribute, and existing backend-affinity facts. These profiles enter the
shared production Decision Service admission and checkpoint runtime through the active generation. Authentication,
identity, Policy HTTP, and Policy gRPC therefore use one catalog and one admission authority.

Browser and protocol state stays with the IdP. The browser carries only an authenticated opaque session envelope and
opaque local flow or ceremony handles. Identity, backend affinity, OIDC/SAML/device flows, delayed-response latches,
MFA assurance, enrollment, WebAuthn ceremonies, consent, and claim-release lifecycle live in their typed server-side
owners. These records are not copied into generic target evaluation; IdP handlers apply the detached authentication or
identity outcome after the application returns. The Decision Service receives none of this state.

### 3.1 Important OIDC Terms for Administrators

To configure Nauthilus optimally, you should be familiar with the following terms:

#### Introspection (Token Validation)

Imagine an application receives a key (access token) from Nauthilus. The application can then ask at the **Introspection
Endpoint** (`/oidc/introspect`): "Is this key still valid and is it allowed to access my resources?".
This is particularly useful for APIs or backend services that want to ensure a token has not expired or been revoked.

A client normally sees only tokens issued to itself. A protected resource such as a mail server can be granted more
through a `token_introspection` block on its confidential static client: `clients` and `dynamic_client_profiles`
allowlist issuers whose user tokens it may introspect, and `resources` registers RFC 8707 resource indicators it owns.
Clients on the allowlist may then request a token for such a resource with the `resource` parameter; the token carries
the resource in `aud` and only its owner may introspect it. User access tokens name the client they were issued to in
`azp`. See [docs/oidc-introspection.md](docs/oidc-introspection.md) and section 3.1.7 of
[server/docs/idp.md](server/docs/idp.md).

#### JWKS (JSON Web Key Set)

Nauthilus publishes its public keys at `/oidc/jwks`. Many modern applications automatically download this list. Using
these public keys, the application can independently verify if a token was truly signed by Nauthilus without having to
ask the server every time. This saves time and reduces the load on the IdP.

#### Opaque Access Tokens (Session Management)

By default, Nauthilus issues JWT (JSON Web Token) access tokens, which are stateless and self-contained. While
convenient, JWTs are hard to revoke before they expire.

Nauthilus now also supports **Opaque Access Tokens**. When enabled:

- Instead of a signed JWT, a high-entropy random string (32 bytes, base64url-encoded) is issued as the access token.
- Tokens use recognizable prefixes for easier identification:
    - `na_at_` for Access Tokens
    - `na_rt_` for Refresh Tokens
- The session data associated with the token is stored securely (encrypted) in Redis.
- Validation requires Nauthilus to look up the token in Redis (Introspection).
- **Session Management**: Admins can list all active sessions for a user and invalidate them immediately by deleting the
  tokens from Redis via the Backchannel API.

This can be configured globally or per client using the `access_token_type: "opaque"` setting.

Client-credentials access tokens are bound to exactly one Nauthilus resource. Nauthilus classifies the requested
scopes before writing any token, session, or flow state:

- A request containing one or both Policy-family scopes (`nauthilus:policy_evaluate` and
  `nauthilus:policy_diagnostics`) and no backchannel scope receives the single audience `nauthilus:policy`.
- A request with no Policy scope, including an empty request or one containing only existing non-Policy service scopes,
  receives the single audience `nauthilus:backchannel`.
- A request that mixes either Policy scope with any backchannel scope fails with `invalid_scope` before persistence.
- An explicit requested resource family that client filtering would remove or replace also fails with `invalid_scope`;
  it cannot silently become a token for the other resource.

JWT tokens carry `token_type=access_token`, the exact resource audience, and the issuer-owned `client_id`. Opaque-token
validation and introspection expose the same claims. Policy HTTP and gRPC endpoints require the normalized audience set
to be exactly `{nauthilus:policy}` and use only the validated `client_id` as the service-client identity; they do not
fall back to `sub`, `azp`, or `iss`. Backchannel routes reject Policy tokens, and Policy routes reject backchannel
tokens. Backchannel HTTP and gRPC additionally require the issuer-owned non-empty `client_id` emitted for service
tokens, so a browser access token with a colliding client audience is rejected. A client that needs both resources must
request, cache, and rotate two independent tokens. Audience is an
issuer-owned token/session property after issuance and is never inferred from scopes by a protected endpoint.

The `openid` scope is rejected for `client_credentials` with `invalid_scope`; service tokens do not represent an
end-user identity and cannot receive ID tokens or UserInfo claims. The active top-level `policy` generation owns Policy
caller admission independently of the backchannel authorization surface.

#### KID (Signing Key ID)

The `id` in `signing_keys` (also called KID) is simply a name for your signing key.

- **Why is this important?** If you ever want to replace your key for security reasons (Key Rotation), you can provide
  the new key with a new ID. Clients will then see both keys in the JWKS (during the transition period) and know exactly
  which one to use for verification based on the ID in the token.
- **Key Rotation in Nauthilus**: Nauthilus supports both static multi-key configuration and automatic key rotation.
    - **Static**: Define multiple keys in `signing_keys`. Only the one marked `active: true` is used for signing, but
      all are published via JWKS.
    - **Automatic**: If `auto_key_rotation` is enabled, Nauthilus generates new RSA keys at the specified
      `key_rotation_interval`. Keys are stored encrypted in Redis and automatically rotated across all Nauthilus
      instances. Old keys remain available in JWKS until they reach `key_max_age` (default 7 days). If
      `key_rotation_interval` is not shorter than `key_max_age`, keys rotate at half the maximum age instead, so the
      active key never expires before its successor.
- **Verification key cache**: Token validation keeps the public half of a Redis-held key, looked up by KID, in a
  process-local cache for at most 10 seconds and never beyond the key's expiry. Private keys and unknown KIDs are
  never cached, and rotation or cleanup in the same process drops the cache at once. Deleting a still-valid key from
  Redis by hand therefore takes up to 10 seconds to stop verification in every process, including the one that deleted it.

### 3.2 Restricted Native Dynamic Client Registration

Nauthilus can expose an anonymous RFC 7591 registration endpoint for public native mail clients. The endpoint is
disabled by default and intentionally implements a narrow profile rather than unrestricted dynamic registration:

- RFC 8252 literal loopback redirects only: `http://127.0.0.1`, `http://127.0.0.1/...`, `http://[::1]` and
  `http://[::1]/...`; the port may vary at authorization time. `localhost`, custom URI schemes, claimed HTTPS
  redirects, queries, fragments, and userinfo are rejected.
- Authorization Code flow only, with mandatory PKCE `S256`, `token_endpoint_auth_method=none`,
  `application_type=native`, `subject_type=public`, and RS256 ID tokens.
- Access tokens are opaque by default; `access_token_type: jwt` issues JWT access tokens for resource servers that
  validate tokens locally. The hard lifetime ceiling is 15 minutes.
- Refresh tokens only when registration requests both the `refresh_token` grant and the optional `offline_access`
  scope. Refresh families rotate atomically; reuse of an ancestor revokes the active descendant.
- When a client omits both `scope` and `grant_types`, the profile registers `default_scopes`. If they contain
  `offline_access` and refresh tokens are allowed, the `refresh_token` grant is registered with it. Explicit requests
  never fall back to defaults, so a client that names `offline_access` must still name the `refresh_token` grant.
- `implied_scopes` are added to every authorization of a dynamic client, but only if the client registered them.
  `offline_access` cannot be implied.
- `id_token_claims` and `access_token_claims` apply the same claim mappings as static clients to all dynamic clients.
  Claims remain gated by the scopes granted in the authorization. With `access_token_type: jwt`, the UserInfo
  endpoint returns the access-token claim set, so claims a resource server reads from UserInfo must also be mapped
  under `access_token_claims`.
- JWT access tokens of dynamic clients are validated like opaque ones at UserInfo and introspection: the client must
  still be active, the granted scopes must still be allowed, and the lifetime must not exceed the current profile.
  MFA is enforced at authorization; a raised `required_mfa_level` applies to JWTs at the next refresh.
- Every authorization requires user interaction and consent by default. Anonymous dynamic clients never inherit a
  previous consent decision. `skip_consent: true` waives the consent page for all dynamic clients, like the per-client
  option for static clients; `prompt=consent` still forces it. Enable it only when every native application that can
  register is trusted: an application registered on the user's device then obtains tokens without a consent step
  whenever the browser already holds an authenticated IdP session.
- `delayed_response: true` enables the delayed login-failure presentation for all dynamic clients, like the
  per-client option for static clients: a wrong password proceeds to the MFA step for existing users and is only
  reported at the end. The setting is applied on every use, so it also covers already registered clients.
- `require_mfa` enforces registration of **every** listed method before authorization; it is not an either/or
  selection. `supported_mfa` limits usable methods (empty means all), while `required_mfa_level` sets assurance
  strength. These are operator-owned settings, not registration request metadata. Both lists apply to existing
  registrations without re-registration. The stored minimum assurance level is never lowered; registrations whose
  effective minimum is no longer reachable through the allowed methods fail closed.
- `passwordless_login: true` offers the security-key login without a password to all dynamic clients, like the
  per-client option for static clients. A set `supported_mfa` must also name `passwordless`, or the button is not
  shown (the configuration still loads). See
  [server/docs/idp.md](server/docs/idp.md), section 3.1.3a.
- Enrollment uses the same parent-bound browser flow as static clients. `prompt=none` cannot enroll a missing factor.
  Setting an assurance level alone does not configure enrollment. Policy changes do not retroactively revoke issued
  tokens. For TOTP plus recovery enrollment, set `require_mfa: [totp, recovery_codes]` and `required_mfa_level: 2`.
- Dynamic client state, rate limits, quotas, lifecycle state, and tombstones are stored in Redis. Security-sensitive
  reads always use the authoritative primary/write handle and fail closed when Redis is unavailable.

```yaml
identity:
  oidc:
    enabled: true
    issuer: "https://auth.example.com"
    auto_key_rotation: true
    custom_scopes:
      - name: "mail:imap"
        description: "Access IMAP mail"
        claims:
          - name: "mail_access"
            type: "string"
      - name: "mail:smtp"
        description: "Submit mail through SMTP"
        claims:
          - name: "mail_submit"
            type: "string"
    dynamic_client_registration:
      enabled: true
      profile: "mail-client-v1" # or "open-client-v1", see server/docs/idp.md
      accepted_profiles: [ ] # further profiles whose registered clients stay valid
      profile_version: 1
      required_scopes: [ "openid" ]
      optional_scopes: [ "offline_access", "mail:imap", "mail:smtp" ]
      allow_refresh_tokens: true
      consent_mode: "all_or_nothing"
      require_mfa: [ ]
      supported_mfa: [ ]
      required_mfa_level: 0
      access_token_lifetime: 15m
      refresh_token_lifetime: 720h
      skip_consent: false
      delayed_response: false
      # Optional profile extensions for native applications that omit scope and grant_types.
      default_scopes: [ "openid", "offline_access", "mail:imap" ]
      implied_scopes: [ ]
      access_token_type: "opaque"
      id_token_claims:
        mappings: [ ]
      access_token_claims:
        mappings: [ ]
      source_hmac_key: "replace-with-at-least-32-random-bytes"
      limits:
        request_body_bytes: 16384
        redirect_uris: 4
        scopes: 16
        client_name_runes: 128
        string_bytes: 1024
        active_clients: 10000
        source_window: 10m
        source_registrations: 5
        source_daily_registrations: 20
        global_window: 1m
        global_registrations: 100
      lifecycle:
        unused_ttl: 24h
        inactivity_ttl: 720h
        maximum_ttl: 8760h
        tombstone_ttl: 720h
```

The mail scope names and their audience semantics are deployment-owned. They must match the protected mail resource
servers; Nauthilus does not assign IMAP or SMTP meaning to a scope name automatically.

Rejected registration attempts return a generic `429 Too Many Requests`. The structured registration audit record
names the exhausted budget in `reason`: `source_window_limit`, `source_daily_limit`, or `global_window_limit`.

Native applications such as the OpenCloud desktop client register automatically whenever discovery advertises a
registration endpoint. They send neither `scope` nor `grant_types` and request their own default scopes at
authorization time, so `default_scopes` must cover those scopes. Resource servers that assign users or roles from
token claims need matching `id_token_claims`/`access_token_claims` mappings and, where required, `implied_scopes`.

Native applications receive the authorization response on a loopback port chosen at runtime. A CSP `form-action`
source without a port only matches the default port, so the browser would block the redirect that follows the consent
form. Nauthilus therefore appends `http://127.0.0.1:*` to `form-action` when dynamic registration is enabled, and
`http://<host>:*` for every static client with an `http` loopback redirect URI on `127.0.0.1` or `localhost`. An explicit
`form-action 'none'` is left unchanged. CSP source expressions cannot contain IPv6 literals, so a redirect to
`http://[::1]:<port>` after the consent form is still blocked by browsers; native applications must use `127.0.0.1`.

When enabled, discovery advertises `registration_endpoint` as `<issuer>/oidc/register`. The endpoint accepts only
`POST` with `Content-Type: application/json`, returns `201 Created` with effective public metadata, and never returns a
client secret, registration access token, or registration management URI. RFC 7592 client-management operations are
not part of this profile.

### 3.3 OIDC Logout

Nauthilus supports both **Front-channel** and **Back-channel** logout to ensure that users are logged out of all
connected applications when they end their session at the IdP.

#### Configuration

Extend the client definition with logout parameters:

```yaml
identity:
  oidc:
    clients:
      - client_id: "myapp"
        post_logout_redirect_uris:
          - "https://myapp.example.com/logout-callback"
        backchannel_logout_uri: "https://myapp.example.com/backchannel-logout"
        frontchannel_logout_uri: "https://myapp.example.com/frontchannel-logout"
```

> [!NOTE]
> There are no default paths for `backchannel_logout_uri` or `frontchannel_logout_uri`. If these parameters are not
> provided, Nauthilus will not trigger the respective logout mechanism for that client.

#### How it works

1. **Back-channel Logout**: The IdP asynchronously sends a POST request with a signed `logout_token` directly to the
   application. This happens in the background.
2. **Front-channel Logout**: If an application requires front-channel logout, the IdP displays a logout page with hidden
   iFrames. The user's browser calls these iFrames, triggering the logout in the respective application.
3. **State Tracking**: During a session, Nauthilus automatically tracks which clients a user has logged into (
   `oidc_clients` cookie) and only triggers the corresponding mechanisms for these clients upon logout.

---

## 4. SAML2 Configuration

Nauthilus acts as a SAML 2.0 Identity Provider (IdP).

```yaml
identity:
  saml:
    enabled: true
    entity_id: "https://auth.example.com/saml/metadata"
    # Certificate (PEM or file)
    cert: |
      -----BEGIN CERTIFICATE-----
      ... (IdP Cert) ...
      -----END CERTIFICATE-----
    # OR:
    # cert_file: "/etc/nauthilus/saml.crt"

    # Private Key (PEM or file)
    key: |
      -----BEGIN RSA PRIVATE KEY-----
      ... (IdP Private Key) ...
      -----END RSA PRIVATE KEY-----
    # OR:
    # key_file: "/etc/nauthilus/saml.key"
    signature_method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" # Optional
    default_expire_time: "1h" # Optional
    name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" # Optional
    service_providers:
      - entity_id: "https://sp.example.com/metadata"
        acs_url: "https://sp.example.com/saml/acs"
        slo_url: "https://sp.example.com/saml/slo"
        # SP certificate used for assertion encryption and signature validation
        cert_file: "/etc/nauthilus/sp.crt"
        # Require signed AuthnRequests from this SP (Redirect or POST)
        authn_requests_signed: true
        # Require signed SAML LogoutRequest / LogoutResponse messages from this SP
        logout_requests_signed: true
        logout_responses_signed: true
        delayed_response: true
```

The IdP metadata can be retrieved at `https://<domain>/saml/metadata`.

### SAML2 Features:

- **Single Sign-On (SSO)**: Supports Redirect and POST bindings.
- **Single Logout (SLO)**: Enables logout from the IdP via a standardized endpoint.
- **Metadata**: IdP metadata is provided at `/saml/metadata`.
- **Dynamic Attribute Mapping**: User attributes from the backend (LDAP/Lua) are automatically included in the SAML
  assertion.
- **AuthnRequest Signature Validation**: Redirect and POST-bound AuthnRequests are validated when signed, and can be
  required per SP.
- **Per-SP SLO Signature Policy**: `logout_requests_signed` and `logout_responses_signed` allow interoperability with
  Service Providers that do not sign logout messages. If omitted, both default to `false`. Inbound Redirect-bound
  logout messages are accepted with a `SigAlg`/`Signature` query-string signature; a Redirect-bound LogoutResponse may
  alternatively carry an enveloped XML signature. SHA-1 based signatures are rejected.
- **Outbound SLO Signatures**: Nauthilus always signs the LogoutRequests and LogoutResponses it sends. With the
  HTTP-Redirect binding the signature is carried in the `SigAlg`/`Signature` query parameters and the deflated XML
  contains no `<ds:Signature>` (SAML bindings §3.4.4.1); with the HTTP-POST binding it is an enveloped XML signature.
- **Delayed-Response**: Also available for SAML Service Providers to make account enumeration harder.

### 4.1 SAML Attribute Mapping

Unlike OIDC, which uses per-client mapping configuration, Nauthilus currently automatically includes all attributes
retrieved from the user backend (LDAP or Lua) for the user in SAML assertions.

- **Configuration**: Mapping is primarily done in the backend section (e.g., under `ldap.search.mapping`).
- **Result**: Every attribute found in the backend is included as a SAML attribute in the response.

---

## 5. Generating Keys and Certificates

Nauthilus provides built-in functions to generate suitable keys and certificates for OIDC and SAML2.

### 5.1 OIDC Signing Key

Generates an RSA private key in PEM format (default 4096-bit):

```bash
./nauthilus -gen-oidc-key -key-bits 4096
```

### 5.2 SAML2 Self-Signed Certificate

Generates a self-signed certificate and the matching RSA key:

```bash
./nauthilus -gen-saml-cert "Nauthilus IdP" -key-bits 4096 -cert-years 10
```

The `-gen-saml-cert` parameter specifies the Common Name (CN) for the certificate. `-key-bits` (default 4096) controls
the key length, and `-cert-years` (default 10) the validity period.

---

## 6. Modern UI & Frontend Integration

The new user interface is accessible at `/login` and serves as a central entry point for all protocols. If a user is
already logged in, accessing `/login` without parameters will automatically redirect them to the MFA Portal.

### HTMX Workflow

Nauthilus uses [HTMX](https://htmx.org/) to update parts of the page. If you extend the UI:

- Use `hx-post`, `hx-target`, and `hx-swap` for form interactions.
- Redirects are controlled via the HTTP header `HX-Redirect`.

### Entry Points:

- **Login**: `/login` (Supports `return_to` parameter)
- **MFA Portal**: `/mfa/register/home` (User security hub)

### Frontend Security Headers (`identity.frontend.security_headers`)

The frontend can enforce strict browser security headers with configuration under `identity.frontend.security_headers`.
Defaults are strict and enabled by default.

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

Default `form-action` is `form-action 'self' https:` when no `form_action_optional_uris` are set.
If `form_action_optional_uris` is set, implicit default `https:` is removed and only explicit entries are appended.
If you need full control, set `form-action` directly.

The placeholder `{{nonce}}` is replaced per request. Inline script tags in templates are emitted with this nonce.

### Central CORS (`runtime.servers.http.cors`)

Cross-origin behavior is configured centrally under `runtime.servers.http.cors` and applies independently from frontend security
headers.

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

Policies are evaluated in order; the first active policy whose `path_prefixes` matches the request path is used.
Use explicit origins for production environments.

---

## 7. MFA Self-Service (TOTP & WebAuthn)

Users can manage their second factors themselves. This requires the backend (LDAP or Lua) to have write access to the
corresponding fields.

### 7.1 TOTP (Google Authenticator etc.)

- The user scans a QR code.
- The secret is stored in the backend (`nauthilusTotpSecret` in LDAP).

### 7.2 WebAuthn (YubiKey, FaceID, Windows Hello)

- Nauthilus supports FIDO2/WebAuthn.
- Registered credentials are stored as a JSON string in the backend.
- **Security**: After each successful login, the signature counter (`SignCount`) of the credential is updated in the
  backend. This is an important WebAuthn security mechanism to prevent replay attacks with cloned authenticators.
- Where an OIDC client or SAML service provider sets `passwordless_login: true`, users can sign in with only their
  account name and a registered security key confirmed with its PIN or biometric (method `passwordless`, level 4).
  The MFA self-service portal follows `identity.mfa.webauthn.passwordless_login`; there the security key is also the
  portal's entry confirmation, so no second prompt follows.

### 7.3 TOTP Recovery Codes (Backup Codes)

- Users can generate a set of 10 recovery codes.
- Each code is valid only once.
- When a code is used, it is immediately removed from the backend.
- Generating new codes invalidates all previous ones.
- These codes serve as emergency access if the primary 2FA device is lost.
- **LDAP Field**: `totp_recovery_field` must be mapped in the LDAP configuration.

---

## 8. Lua Backend Examples

For maximum flexibility, all backend operations can be implemented via Lua.

### 8.1 Password Verification & MFA Check

```lua
function nauthilus_backend_verify_password(request)
    local b = nauthilus_backend_result.new()
    -- ... DB query ...
    b:authenticated(true)
    b:totp_secret_field("totp_secret_db_column")
    return nauthilus_builtin.BACKEND_RESULT_OK, b
end
```

### 8.2 Loading WebAuthn Credentials

```lua
function nauthilus_backend_get_webauthn_credentials(request)
    -- request.username contains the username
    local credentials = db:query("SELECT webauthn FROM users WHERE...")
    return nauthilus_builtin.BACKEND_RESULT_OK, credentials
end
```

### 8.3 Saving/Deleting WebAuthn/TOTP

Nauthilus calls specific functions when a user changes their MFA:

- `nauthilus_backend_add_totp(request)`: save `request.totp_secret`.
- `nauthilus_backend_delete_totp(request)`: remove TOTP.
- `nauthilus_backend_save_webauthn_credential(request)`: save `request.webauthn_credential` (JSON).
- `nauthilus_backend_delete_webauthn_credential(request)`: remove WebAuthn.
- `nauthilus_backend_add_totp_recovery_codes(request)`: save `request.totp_recovery_codes` (table).
- `nauthilus_backend_delete_totp_recovery_codes(request)`: remove all recovery codes.

---

## 9. Endpoint Reference

### OpenID Connect (OIDC)

| Endpoint                            | Method   | Description                        |
|:------------------------------------|:---------|:-----------------------------------|
| `/.well-known/openid-configuration` | GET      | Discovery Document                 |
| `/oidc/authorize`                   | GET      | Authorization Endpoint             |
| `/oidc/token`                       | POST     | Token Exchange Endpoint            |
| `/oidc/introspect`                  | POST     | Token Introspection Endpoint       |
| `/oidc/userinfo`                    | GET      | User Information (Bearer Auth)     |
| `/oidc/jwks`                        | GET      | Public Keys for Token Verification |
| `/oidc/logout`                      | GET      | Logout Endpoint (RP-initiated)     |
| `/oidc/consent`                     | GET/POST | Obtaining User Consent             |

Legacy compatibility: `GET /oidc/token` can be enabled via `identity.oidc.token_endpoint_allow_get: true` (disabled by
default).

Refresh token rotation is enabled by default. Setting `identity.oidc.revoke_refresh_token: false`
keeps the same refresh token valid across refresh requests; in that mode refresh responses do not contain a new
`refresh_token`.

### SAML 2.0

| Endpoint         | Method   | Description                                |
|:-----------------|:---------|:-------------------------------------------|
| `/saml/metadata` | GET      | IdP Metadata XML                           |
| `/saml/sso`      | GET/POST | SSO Login Endpoint (Redirect/POST Binding) |
| `/saml/slo`      | GET/POST | Single Logout Endpoint                     |

### Frontend & MFA

| Endpoint                         | Method   | Description                        |
|:---------------------------------|:---------|:-----------------------------------|
| `/login`                         | GET/POST | Central Login Page                 |
| `/login/totp`                    | GET/POST | TOTP Verification during login     |
| `/login/webauthn`                | GET      | WebAuthn Verification during login |
| `/login/mfa`                     | GET      | MFA Method Selection page          |
| `/login/recovery`                | GET/POST | Recovery Code login                |
| `/mfa/register/home`             | GET      | MFA Management Overview            |
| `/mfa/totp/register`             | GET/POST | TOTP Registration                  |
| `/mfa/webauthn/register`         | GET      | WebAuthn Registration              |
| `/mfa/totp`                      | DELETE   | Deactivate TOTP                    |
| `/mfa/webauthn/devices`          | GET      | Security key management            |
| `/mfa/webauthn/device/{id}`      | DELETE   | Delete one security key            |
| `/mfa/webauthn/device/{id}/name` | POST     | Rename one security key            |
| `/mfa/recovery/generate`         | POST     | Generate new recovery codes        |

---

## 10. Data Persistence & Security (Redis)

Nauthilus uses Redis for short-term and medium-term data storage. This includes:

- **Authorization Codes**: Short-lived codes for the OIDC flow.
- **Refresh Tokens**: Used to obtain new access tokens without re-authentication.
- **Sessions**: Data about currently active OIDC/SAML sessions.

### 10.1 Security & Encryption

To protect sensitive data in Redis, Nauthilus can encrypt all session-related data before storing it.

- **Algorithm**: ChaCha20-Poly1305 (authenticated encryption).
- **Configuration**: Set a secret in the Redis configuration section:
  ```yaml
  server:
    redis:
      encryption_secret: "a-very-long-and-secure-random-string"
  ```
- **What is encrypted?** All data in the categories mentioned above (Authorization Codes, Refresh Tokens, Session Data).
- **Browser sessions**: `identity.frontend.encryption_secret` authenticates and encrypts the browser session cookie
  and must be at least 32 bytes long. Configuration validation and `--config-check` reject a shorter value, and a
  server whose enabled frontend and IdP cannot be built does not start.
- **Signing Key**: All OIDC signing keys (static and dynamic) can be published via the JWKS endpoint. Dynamically
  rotated keys are stored encrypted in Redis. Static keys from the configuration are not stored in Redis.
- **Keyed references**: Opaque tokens, refresh tokens, device codes, user codes, and authorization codes appear in Redis
  keys only as HMAC-SHA256 digests keyed with the Redis encryption secret (`storage.redis.encryption_secret`), each
  with its own domain separator. Without a secret the digests fall back to unkeyed, domain-separated SHA-256; short
  user codes can then be brute-forced offline from a key listing. Configure the secret for every IdP deployment.
- **Secret rotation**: Changing the encryption secret changes every keyed reference. Running device flows, unredeemed
  authorization codes, and all opaque access and refresh tokens become invalid. Revocation epochs and dynamic client
  records are not keyed and survive a rotation.

### 10.2 Token Storage Cutover

Opaque access tokens and refresh tokens use keyed references in an epoch-bound Redis namespace. Nauthilus does not
read the retired raw-token key schema. Upgrading from a version that issued tokens in that schema invalidates those
active tokens and requires the affected users to authenticate again.

### 10.3 Redis Cluster Key Layout

Token state, dynamic clients, device requests, and authorization codes are spread across Redis Cluster hash slots.
Every key that one Lua script or `MULTI`/`EXEC` transaction touches shares one hash tag, so no operation can fail
with `CROSSSLOT`. Bearer secrets and user-facing codes never appear in keys; keys carry digests only.

| Keys (below `server.redis.prefix`)                          | Hash tag                      | Atomic unit                                                                   |
|-------------------------------------------------------------|-------------------------------|-------------------------------------------------------------------------------|
| `oidc:subject:{<subject digest>}:<kind>[:<value>]`          | SHA-256 of the user/client ID | Revocation epoch, token indexes, token records, refresh families of a subject |
| `oidc:token:{<token reference>}:subject`                    | Keyed token reference         | None; single-key locator from a bearer token to its subject slot              |
| `oidc:dcr:client:{<client_id>}` and `...:tombstone`         | Dynamic client ID             | Record and expiry tombstone of one dynamic client                             |
| `oidc:dcr:{registry}:clients`, `oidc:dcr:{registry}:rate:*` | `registry`                    | Active-client quota index and registration rate limits                        |
| `oidc:device_code:{<device-code digest>}`                   | Keyed device-code digest      | Device request; claim and completion are single-key `WATCH` transactions      |
| `oidc:device_user_code:{<user-code digest>}`                | Keyed user-code digest        | None; single-key locator from a user code to its device request               |
| `oidc:code:<code digest>`                                   | none (single key)             | Authorization code, consumed with `GETDEL` by the token endpoint              |
| `oidc:consent:<challenge digest>`                           | none (single key)             | Pending authorization of one consent page, consumed with `GETDEL` on decision |

- The subject slot holds the revocation epoch (`epoch`), the access, static refresh, and dynamic refresh token
  records and indexes, and the refresh-family pointer, consumed, and revoked markers. Token issuance, static refresh
  consumption, dynamic refresh rotation with reuse detection, and user-wide revocation therefore stay atomic.
- The subject digest is unkeyed and domain-separated, so it keeps arbitrary user IDs out of the hash tag and does not
  move when the storage secret rotates.
- A bearer token only reveals its keyed reference, so each reference has a locator that names the subject slot. The
  locator is written next to the token state and expires with it. For rotated dynamic refresh tokens it lives as long
  as the consumed marker, so a replayed ancestor still revokes its family. Locator values that are not a subject
  digest are treated as absent.
- The dynamic-client registry deliberately stays in one slot: quota and global registration rate limits need one
  atomic counter. It is only written on registration, activity updates, and expiry; per-request client lookups read
  the client's own slot. Registry and client records are kept consistent by ordered writes and by the bounded cleanup
  after each admitted registration attempt. It expires due clients, realigns index scores with the record expiry,
  and removes index entries without a record from a small random sample.
- Device requests keep the device code inside the encrypted value, so the browser flow resolves it from the user code
  without a plaintext mapping. The lock flag in the request makes the user-code claim single-use; the user-code
  locator is removed after the claim. The locator is created with `NX`, so a user code that collides with a live one
  is regenerated instead of taking over the other request.
- Pending consent decisions live in their own key family and digest namespace (`oidc-consent-challenge`), apart from
  authorization codes (`oidc-authorization-code`). The consent challenge is visible to the user agent, so it must
  never be redeemable at the token endpoint; the token endpoint additionally rejects every code value outside the
  issued shape (unreserved URI characters, at most 256) before it reads code storage. Older releases stored the
  pending consent as `consent:<challenge>` in the code family: during a rolling update a consent page started on an
  older instance cannot be decided on a newer one, and the user starts the authorization again (at most the
  ten-minute authorization TTL); no stored value has to be migrated or removed.
- Revocation epochs have no TTL. Run the IdP Redis with `maxmemory-policy noeviction`: an evicted epoch key would fall
  back to the epoch floor and could make tokens valid again that a revocation had invalidated.
- Redis 6.2 or newer (or a compatible Valkey) is required: code redemption uses `GETDEL`, the registry repair uses
  `ZRANDMEMBER`, and device updates use `SET ... XX KEEPTTL`.
- Device requests are single-key `WATCH`/`MULTI` transitions with a bounded retry. A poll only merges its timestamp,
  so it can never overwrite a concurrent claim or completion, and no write recreates a consumed request.
- User codes are short by design. Enable the per-client-IP HTTP rate limit (`runtime.servers.http.middlewares.rate`
  with `runtime.servers.http.rate_limit.per_second` and `burst`); it covers all IdP, frontend, and UI endpoints
  including the device verification endpoint `/oidc/device/verify`, so user codes cannot be guessed online. Probes
  and `/metrics` are exempt, and on the caller-authenticated backchannel API the limit only counts failed caller
  authentications (see `server/docs/operational_security_checklist.md`).

Upgrading from a release that stored this state under the shared `{dynamic}` and `{registry}` hash tags or with raw
codes in keys is a hard cut without migration. The previous keys are not read. After the upgrade:

- all opaque access tokens and all static and dynamic refresh tokens are invalid, so users authenticate again;
- all dynamic client registrations are gone, so native clients register again. The former `{registry}:active` index
  is no longer read and does not count against the quota; the registration rate-limit counters keep their names and
  stay in effect until their windows end;
- all JWT access tokens issued before the upgrade are invalid, whether they were revoked or not. Revocation epochs
  now start at the floor `1000000000000` (a subject without an epoch key is at the floor, and every user-wide
  revocation increments from there). Former epochs were counters starting at `0` and stay far below the floor, and
  validation rejects every epoch below the floor as well as tokens without the `nauthilus_user_epoch` claim. This
  applies to user tokens and to `client_credentials` service tokens alike. Edge nodes of a split deployment replace
  their cached authority caller token on their own: the first `UNAUTHENTICATED` answer discards the cached token and
  the RPC is retried once with a freshly issued one, so the edge token cache needs no manual flush;
- running device authorization flows and unredeemed authorization codes are lost; clients start a new flow.

Most retired keys expire with their original TTLs. The former revocation epochs
(`<prefix>oidc:dcr:{dynamic}:dynamic_user_epoch:*`) and the former active-client index
(`<prefix>oidc:dcr:{registry}:active`) have no TTL and stay until an operator removes them. All former `{dynamic}`
keys share one slot, so a cursor-based scan on the master that owns it finds them, for example
`redis-cli -h <master> --scan --pattern '<prefix>oidc:dcr:{dynamic}:*' | xargs -r -n 100 redis-cli -h <master> unlink`
and `redis-cli -c unlink '<prefix>oidc:dcr:{registry}:active'`. Leave the other retired keys to their TTLs: former device
codes, user codes, and authorization codes share key prefixes with the new digest keys, so a pattern scan could
remove live state.

---

## 11. Troubleshooting

### 11.1 Common Issues

- **Redis Prefix**: If data is not found, check the `redis.prefix` in the configuration.
- **Debug Mode**: Enable the `idp` debug module to receive detailed logs:
  ```yaml
  server:
    insights:
      debug: ["idp"]
  ```

---

## 12. User Guide: MFA Registration & Management

This section provides instructions for end-users on how to set up and manage their Multi-Factor Authentication (MFA).

### 12.1 Accessing the MFA Portal

The central hub for managing your security settings is the **MFA Portal**.

- **URL**: `https://<your-domain>/mfa/register/home`
- **Requirement**: You must be logged in with your primary credentials (username and password) to access this page.

### 12.2 Registering TOTP (Authenticator App)

TOTP (Time-based One-Time Password) allows you to use apps like Google Authenticator, Authy, or Microsoft Authenticator.

1. **Open the MFA Portal** and locate the "Authenticator App (TOTP)" section.
2. Click on **Register TOTP**.
3. A QR code will be displayed on the screen.
4. **Scan the QR code** with your mobile authenticator app.
5. The app will start generating 6-digit codes.
6. **Verify the setup**: Enter the current 6-digit code from your app into the input field on the Nauthilus page.
7. Click **Submit**. If the code is correct, TOTP is now active for your account.

### 12.3 Registering WebAuthn (Security Key / Biometrics)

WebAuthn allows you to use physical security keys (like Yubico YubiKey) or biometric methods (like TouchID, FaceID, or
Windows Hello).

1. **Open the MFA Portal** and locate the "Security Key (WebAuthn)" section.
2. Click on **Register WebAuthn**.
3. Follow your browser's instructions:
    - If using a **Security Key**: Insert the key into your USB port and touch the flashing button when prompted.
    - If using **Biometrics**: Follow the prompt to scan your fingerprint or face.
4. Once the browser confirms the interaction, the registration is complete, and WebAuthn is active for your account.

### 12.4 Managing and Deactivating Factors

In the MFA Portal, you can see which factors are currently active:

- **Active Factors**: Show a "Deactivate" button. Clicking this will immediately remove the factor from your account.
- **Inactive Factors**: Show a "Register" button to start the setup process.

### 12.5 Recovery Codes

Recovery codes are emergency codes that allow you to log in if you lose access to your primary MFA device (e.g., you
lost your phone or security key).

- **Generation**: In the MFA Portal, click on **Generate new recovery codes**. This will create a list of 10 one-time
  use codes.
- **Storage**: **Copy and save these codes** in a safe place (e.g., a password manager or a printed document).
- **Usage**: If prompted for a 2FA code during login, you can click on **Recovery Code** on the MFA selection page and
  enter one of your codes.
- **Replacement**: Generating new recovery codes will automatically invalidate all previously generated codes.

### 12.6 MFA Selection & Preferred Method

If you have configured more than one second factor (e.g., both TOTP and a Security Key), Nauthilus will display a *
*selection page** after you enter your password.

- **Choose your factor**: You can decide for each login which method you want to use.
- **Recommendations**: Nauthilus remembers which method you used last and will mark it as "Recommended" for your next
  login.
- **Backup Access**: If your preferred method is unavailable, you can always choose one of your other active factors or
  use a **Recovery Code**.

### Code verification attempt budget

Canonical browser TOTP and recovery verification share a Redis-backed budget of ten admitted attempts per
stable identity in a fixed five-minute window. Reservations happen atomically before code verification and
include successful attempts. Switching IP addresses, methods, or browser challenges does not reset this budget.
Exhaustion returns HTTP 429; unavailable budget storage returns HTTP 503 without invoking the verifier.
The identity authority also enforces this budget before its direct TOTP and recovery operations. In distributed
setups the frontend and authority enforce their own identity-bound reservations; when both resolve to the same
Redis key, a verification consumes both reservations. Size deployment expectations accordingly.
