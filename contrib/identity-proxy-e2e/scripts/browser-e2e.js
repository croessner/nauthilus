#!/usr/bin/env node
'use strict';

require('./idp-redirect-test');

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const {PageAnswerGuard, RouteCoverage} = require('./e2e-guards');
const guardSelfTest = require('./e2e-guards-test');

let chromium;
try {
  ({chromium} = require('playwright'));
} catch (error) {
  console.error('Missing Playwright. Run: npm --prefix contrib/identity-proxy-e2e install');
  throw error;
}

const edgeA = process.env.NAUTHILUS_E2E_EDGE_A || 'https://split.example.test:38080';
const edgeB = process.env.NAUTHILUS_E2E_EDGE_B || 'https://split.example.test:38082';
const edgeAAPI = process.env.NAUTHILUS_E2E_EDGE_A_API || 'https://127.0.0.1:38080';
const edgeBAPI = process.env.NAUTHILUS_E2E_EDGE_B_API || 'https://127.0.0.1:38082';
// The named tenant of edge-a shares the public listener with the default tenant and is selected by its host name.
const tenantB = process.env.NAUTHILUS_E2E_TENANT_B || 'https://tenant-b.example.test:38080';
// The internal listener of edge-a serves only metrics and health over plain HTTP.
const edgeAInternal = process.env.NAUTHILUS_E2E_EDGE_A_INTERNAL || 'http://127.0.0.1:38084';
// Host names the browser and the Node-side requests resolve to the loopback-published stack.
const loopbackHosts = ['split.example.test', 'authority.example.test', 'tenant-b.example.test'];
const callbackBindHost = process.env.NAUTHILUS_E2E_CALLBACK_BIND_HOST || '127.0.0.1';
const callbackPublicHost = process.env.NAUTHILUS_E2E_CALLBACK_PUBLIC_HOST || 'split.example.test';
const callbackPort = Number.parseInt(process.env.NAUTHILUS_E2E_CALLBACK_PORT || '39094', 10);
const callbackTimeoutMS = Number.parseInt(process.env.NAUTHILUS_E2E_CALLBACK_TIMEOUT_MS || '90000', 10);
const callbackCert = process.env.NAUTHILUS_E2E_CALLBACK_CERT
  || path.join(__dirname, '..', '.work', 'certs', 'edge-http.crt');
const callbackKey = process.env.NAUTHILUS_E2E_CALLBACK_KEY
  || path.join(__dirname, '..', '.work', 'certs', 'edge-http.key');
const csrfProbeTimeoutMs = 250;
const webAuthnLoginFinishRoute = '**/login/webauthn/finish**';
const webAuthnRegistrationFinishRoute = '**/mfa/webauthn/register/finish**';
const secureDataCookieName = 'nauthilus_secure_data';
const webAuthnCeremonyCookieName = 'nauthilus_webauthn_ceremony';
const username = process.env.NAUTHILUS_E2E_USERNAME || 'split-user@example.test';
const password = process.env.NAUTHILUS_E2E_PASSWORD || 'split-password';
const mfaUsername = `${username}.mfa`;
const requiredMFAJourneyUsername = `${username}.required-mfa-journey`;
const selfServiceUsername = `${username}.self-service`;
const masterUsername = `${username}.master`;
const masterWithoutMFAUsername = `${username}.master-no-mfa`;
const masterUserLogin = `${mfaUsername}*${masterUsername}`;
const masterUserWithoutMFALogin = `${mfaUsername}*${masterWithoutMFAUsername}`;
// masterOwnSecretUsername is a master account with a password of its own, so formatted logins can prove that the
// master's password, and not the target's, unlocks the target account.
const masterOwnSecretUsername = `${username}.master-own-secret`;
const masterOwnSecretPassword = `${password}-master-own-secret`;
const masterOwnSecretLogin = `${mfaUsername}*${masterOwnSecretUsername}`;
// idpOrigins are the origins under which the stack serves the IdP, to the browser and to Node-side requests.
const idpOrigins = new Set([edgeA, edgeB, edgeAAPI, edgeBAPI, tenantB].map((base) => new URL(base).origin));
const isIdPURL = (url) => idpOrigins.has(new URL(url).origin);
// pageAnswerGuard and routeCoverage watch every browser context the E2E opens; see e2e-guards.js.
const pageAnswerGuard = new PageAnswerGuard(isIdPURL);
const routeCoverage = RouteCoverage.load(path.join(__dirname, '..', 'route-inventory.json'), isIdPURL);
const routeCoverageReport = path.join(__dirname, '..', '.work', 'route-coverage.json');
const defaultSAMLLoginURL = 'https://localhost:39095/saml/login';
const samlLoginURL = Object.prototype.hasOwnProperty.call(process.env, 'NAUTHILUS_E2E_SAML_URL')
  ? process.env.NAUTHILUS_E2E_SAML_URL
  : defaultSAMLLoginURL;

if (process.env.NAUTHILUS_E2E_STRICT_TLS !== '1') {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
}

const browserClient = {
  id: 'split-e2e-browser',
  secret: 'split-e2e-browser-secret',
};

// File client of both edges whose token_introspection block has managed_clients on.
const managedResourceServer = {
  id: 'split-e2e-managed-rs',
  secret: 'split-e2e-managed-rs-secret',
};

// Synthetic support console of edge-a; its configuration carries only the digest of this secret.
const digestClient = {
  id: 'split-e2e-support',
  secret: 'split-e2e-support-secret',
};

const mfaClient = {
  id: 'split-e2e-mfa',
  secret: 'split-e2e-mfa-secret',
};

const delayedMFAClient = {
  id: 'split-e2e-mfa-delayed',
  secret: 'split-e2e-mfa-delayed-secret',
};

const passwordlessClient = {
  id: 'split-e2e-passwordless',
  secret: 'split-e2e-passwordless-secret',
};

// passwordlessUnknownUser names no account, so a passwordless login for it runs as a decoy.
const passwordlessUnknownUser = 'passwordless-unknown-user';

const requiredMFAJourneyClient = {
  id: 'split-e2e-required-mfa-journey',
  secret: 'split-e2e-required-mfa-journey-secret',
};

const consentClient = {
  id: 'split-e2e-consent',
  secret: 'split-e2e-consent-secret',
};

const deviceAttackerClient = {
  id: 'split-e2e-device-attacker',
  secret: 'split-e2e-device-attacker-secret',
};

const deviceMFAClient = {
  id: 'split-e2e-device-mfa',
  secret: 'split-e2e-device-mfa-secret',
};

const tenantBClient = {
  id: 'tenant-b-browser',
  secret: 'tenant-b-browser-secret',
};

// Synthetic operator of the client API on both edges; it asks for the write scope of the configuration state.
const configOperator = {
  id: 'split-e2e-config',
  secret: 'split-e2e-config-secret',
};
// Synthetic administrator of app passwords on both edges.
const accountAdministrator = {
  id: 'split-e2e-accounts',
  secret: 'split-e2e-accounts-secret',
};
const appPasswordUsername = `${username}.app-passwords`;
const appPasswordsAPIPath = '/api/v1/app-passwords';
const managedClientsPath = '/api/v1/identity/oidc/clients';
const problemType = (name) => `urn:nauthilus:problem:${name}`;

async function main() {
  await guardSelfTest;

  const browser = await chromium.launch({
    headless: process.env.NAUTHILUS_E2E_HEADED !== '1',
    args: [`--host-resolver-rules=${loopbackHosts.map((host) => `MAP ${host} 127.0.0.1`).join(',')}`],
  });

  try {
    await runAuthorizationCodeFlow(browser);
    await runNegativeIDPChecks(browser);
    await runTenantIsolationChecks(browser);
    await runListenerRoleChecks();
    await runSessionlessLogout(browser);
    await runSiteRootOpensPortalLogin(browser);
    await runPublicMetadataChecks();
    await runDeviceCodeFlow(browser);
    await runDeviceRequiredMFAJourney(browser);
    await runRequiredMFADelayedResponseWrongPasswordWithoutEnrollment(browser);
    await runRequiredMFARegistrationCancel(browser);
    await runRequiredMFAJourneyStateMachine(browser);
    const mfaWebAuthnCredentials = await runRequiredMFAFlows(browser);
    const webAuthnCredentials = await runPasswordlessLoginFlows(browser, mfaWebAuthnCredentials);
    await runMultiEdgeContinuity(browser);
    await runMultiEdgeWebAuthnContinuity(browser, webAuthnCredentials);
    await runManagedClientFlows(browser);
    await maybeRunSAMLFlow(browser);
    await assertSuiteWideGuards();
  } finally {
    await browser.close();
  }
}

// assertSuiteWideGuards fails the run when any page answer of any scenario was no HTML page or became a download,
// and when a route of the IdP router was never reached. It waits for answers still being inspected and runs both
// checks before it fails, so one run reports both.
async function assertSuiteWideGuards() {
  await pageAnswerGuard.settled();

  const checks = [
    ['browser-page-answers-are-html-pages', () => pageAnswerGuard.assertClean()],
    ['idp-route-coverage-complete',
      () => routeCoverage.assertComplete(routeCoverageReport, new Set(samlLoginURL === '' ? [] : ['saml']))],
  ];
  const failures = [];

  for (const [name, check] of checks) {
    try {
      check();
      console.log(`ok ${name}`);
    } catch (error) {
      failures.push(error.message);
    }
  }

  if (failures.length > 0) {
    throw new Error(failures.join('\n'));
  }
}

// runSessionlessLogout proves that logout, under its OIDC path and its short alias, is idempotent after browser state
// has already expired.
async function runSessionlessLogout(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  for (const logoutPath of ['/oidc/logout', '/logout']) {
    await page.goto(`${edgeA}${logoutPath}`);
    await page.waitForURL(/\/logged_out(?:\/[A-Za-z-]+)?$/, {timeout: 15000});
  }

  console.log('ok oidc-sessionless-logout-idempotent');
  await context.close();
}

// runPublicMetadataChecks reads the public metadata documents a client or an operator fetches: the RFC 8414
// authorization server metadata, also under the path-insertion form for another issuer, and the IdP OpenAPI document.
async function runPublicMetadataChecks() {
  const metadata = await fetchJSON(`${edgeAAPI}/.well-known/oauth-authorization-server`);
  assert.equal(metadata.issuer, edgeA, 'authorization server metadata must name the public issuer');
  assert.ok(metadata.token_endpoint, 'authorization server metadata must name the token endpoint');

  const foreignIssuer = await hostAwareFetch(`${edgeAAPI}/.well-known/oauth-authorization-server/foreign/issuer`);
  assert.equal(foreignIssuer.status, 404, 'metadata of a foreign issuer path must not exist');

  const openAPIJSON = await fetchJSON(`${edgeAAPI}/.well-known/openapi.json`);
  assert.match(openAPIJSON.openapi || '', /^3\./, 'the IdP OpenAPI JSON document must name its OpenAPI version');

  const openAPIYAML = await hostAwareFetch(`${edgeAAPI}/.well-known/openapi.yaml`);
  assert.equal(openAPIYAML.status, 200, 'the IdP OpenAPI YAML document must be readable');
  assert.match(await openAPIYAML.text(), /^openapi: ["']?3\./m, 'the IdP OpenAPI YAML document must name its version');

  console.log('ok idp-public-metadata-documents');
}

// runSiteRootOpensPortalLogin proves that the site root of a browser without a session ends on the portal login page
// after one restart, and that a request that is no page navigation, such as a monitoring probe, gets the portal
// redirect without a session.
async function runSiteRootOpensPortalLogin(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  try {
    await withPageState(page, 'site root', async () => {
      await page.goto(`${edgeA}/`);
      await page.waitForURL(/\/login\/[A-Za-z-]+\?/, {timeout: 15000});
      await page.waitForSelector('input[name="username"]');
    });

    const probe = await hostAwareFetch(`${edgeAAPI}/`, {redirect: 'manual'});
    assert.equal(probe.status, 302, 'a site-root probe must get the portal redirect');
    assert.match(probe.headers.get('location') || '', /^\/mfa\/register\/home/);
    assert.equal(probe.headers.get('set-cookie'), null, 'a site-root probe must not open a session');
  } finally {
    await context.close();
  }

  console.log('ok idp-site-root-opens-portal-login');
}

async function runAuthorizationCodeFlow(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const callback = await withPageState(page, 'authorization-code flow', async () =>
    withCallbackServer('authorization-code flow', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email groups'));
      await submitPasswordLogin(page, username, password);

      return callbackPromise;
    }));

  const token = await exchangeCode(edgeAAPI, browserClient, callback.code, callback.redirectURI);
  assert.ok(token.access_token, 'authorization-code flow returned an access token');
  assert.ok(token.id_token, 'authorization-code flow returned an ID token');
  console.log('ok oidc-authorization-code-login');
  await assertExplicitAccountSelection(page, context);
  await context.close();
}

// assertExplicitAccountSelection covers SSO replacement, editable hint, consent, and final callback.
async function assertExplicitAccountSelection(page, context) {
  const before = (await context.cookies()).find((cookie) => cookie.name === secureDataCookieName);
  assert.ok(before, 'initial login must establish browser SSO');
  assert.equal(before.expires, -1, 'unchecked Remember me must produce a session cookie');
  const callback = await withCallbackServer('explicit account selection', async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile', {
      prompt: 'select_account consent', login_hint: 'another-user@example.test',
    }));
    await page.waitForSelector('input[name="username"]');
    assert.equal(await page.inputValue('input[name="username"]'), 'another-user@example.test');
    const after = (await context.cookies()).find((cookie) => cookie.name === secureDataCookieName);
    assert.notEqual(after.value, before.value, 'explicit account selection must replace old SSO');
    await submitPasswordLogin(page, username, password);
    await page.waitForURL(/\/oidc\/consent/, {timeout: 15000});
    await page.click('button[name="submit"][value="allow"]');
    return callbackPromise;
  });
  const token = await exchangeCode(edgeAAPI, browserClient, callback.code, callback.redirectURI);
  assert.ok(token.access_token, 'account selection must finish without a repeated login prompt');
  console.log('ok oidc-explicit-account-selection-session-hint-consent-callback');
}

async function runNegativeIDPChecks(browser) {
  await runAuthorizeParameterFailures(browser);
  await runDirectLoginFailure(browser);
  await runLostLoginStepExpired(browser);
  await runPasswordLoginFailure(browser);
  await runConsentDenied(browser);
  await runCSRFAndSessionAttackFailures(browser);
  await runTokenEndpointFailures(browser);
  await runUserInfoFailures();
  await runDeviceEndpointFailures(browser);
}

async function runAuthorizeParameterFailures(browser) {
  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, defaultRedirectURI(), 'openid', {response_type: 'token'}),
    400,
    /Only response_type=code is supported/,
    'oidc-authorize-invalid-response-type',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, 'missing-client', defaultRedirectURI(), 'openid'),
    400,
    /Invalid client_id/,
    'oidc-authorize-invalid-client',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, 'https://evil.example.test/callback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-invalid-redirect-uri',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, '//evil.example.test/callback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-protocol-relative-redirect-uri',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, '%2F%2Fevil.example.test%2Fcallback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-encoded-redirect-smuggling-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, '%252F%252Fevil.example.test%252Fcallback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-double-encoded-redirect-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, 'https:\\\\evil.example.test\\callback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-backslash-redirect-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, 'https://SPLIT.EXAMPLE.TEST:39094/callback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-mixed-case-host-redirect-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, 'https://split.example.test.:39094/callback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-trailing-dot-host-redirect-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, 'https://split.example.test:39094@evil.example.test/callback', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-userinfo-redirect-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, 'https://split.example.test:39094/callback/../evil', 'openid'),
    400,
    /Invalid redirect_uri/,
    'oidc-authorize-dot-segment-redirect-rejected',
  );

  const duplicateRedirectURL = new URL(buildAuthorizeURL(edgeAAPI, browserClient.id, defaultRedirectURI(), 'openid'));
  duplicateRedirectURL.searchParams.append('redirect_uri', 'https://evil.example.test/callback');
  await expectTextResponse(
    duplicateRedirectURL.toString(),
    400,
    /duplicate parameter: redirect_uri/,
    'oidc-authorize-duplicate-redirect-uri-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, defaultRedirectURI(), 'openid', {response_type: 'code token'}),
    400,
    /Only response_type=code is supported/,
    'oidc-authorize-response-type-mix-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, defaultRedirectURI(), 'openid', {response_type: 'none'}),
    400,
    /Only response_type=code is supported/,
    'oidc-authorize-response-type-none-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, defaultRedirectURI(), 'openid', {response_type: 'id_token'}),
    400,
    /Only response_type=code is supported/,
    'oidc-authorize-response-type-id-token-rejected',
  );

  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, browserClient.id, defaultRedirectURI(), 'openid', {
      code_challenge: pkceChallenge(pkceVerifier()),
      code_challenge_method: 'plain',
    }),
    400,
    /unsupported code_challenge_method/,
    'oidc-authorize-pkce-plain-rejected',
  );

  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const callback = await withPageState(page, 'prompt none login-required check', async () =>
    withCallbackServer('prompt none login-required check', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid', {prompt: 'none'}));

      return callbackPromise;
    }));

  assert.equal(callback.error, 'login_required', 'prompt=none without a session must return login_required');
  assert.ok(callback.state, 'prompt=none error callback must preserve state');
  console.log('ok oidc-authorize-prompt-none-login-required');
  await context.close();
}

// assertLostFlowRestarted proves that a navigation to a login entry without its flow was answered with one restart
// redirect straight to the self-service portal login, or to the portal of a signed-in session, and ended on a rendered
// page, never on an empty conflict or a protocol callback.
async function assertLostFlowRestarted(page, response, label) {
  const hops = [];
  for (let request = response.request(); request; request = request.redirectedFrom()) {
    hops.unshift(request);
  }

  const first = hops[0];
  const restartTarget = /^\/(login(\/[a-z]{2})?\?flow=[^&]+&restart=1|mfa\/register\/home(\/[a-z]{2})?\?restart=1)$/;

  // Only language redirects of the same page may precede the restart; a live session meets them first.
  let index = 0;
  for (; index < hops.length - 1; index += 1) {
    const hop = await hops[index].response();
    const location = hop.headers().location || '';
    if (restartTarget.test(location)) {
      break;
    }

    const from = new URL(hops[index].url()).pathname.replace(/\/$/, '');
    assert.match(location, new RegExp(`^${from}/[a-z]{2}(\\?|$)`),
      `${label} may only change the language before restarting`);
  }

  const rejected = await hops[index].response();
  const target = rejected.headers().location || '';
  assert.equal(rejected.status(), 302, `${label} must not continue a login flow`);
  assert.match(target, restartTarget, `${label} must start over at the self-service portal`);
  if (target.startsWith('/login')) {
    assert.equal(index, hops.length - 2, `${label} must reach the login page with its restart redirect alone`);
  }

  assert.equal(response.status(), 200, `${label} must end on a rendered page, never on an empty conflict`);

  // The page script removes the restart marker from the address bar once the page loaded; the server already took it
  // off the request, so no link on the page carries it.
  await page.waitForFunction(() => !new URL(window.location.href).searchParams.has('restart'));

  const landed = new URL(page.url());
  assert.equal(landed.origin, new URL(first.url()).origin, `${label} must stay on the identity provider`);
  assert.equal(landed.searchParams.get('code'), null, `${label} must not issue an authorization code`);
  assert.equal(landed.searchParams.get('restart'), null, `${label} must not leave the restart marker in the URL`);

  return landed;
}

// assertLostFlowStartsSelfService proves that a page navigation without a usable canonical session never reaches an
// IdP flow: the login step redirects straight to a fresh anonymous login of the self-service portal.
async function assertLostFlowStartsSelfService(page, response, label) {
  const landed = await assertLostFlowRestarted(page, response, label);

  assert.match(landed.pathname, /^\/login(\/[a-z]{2})?$/, `${label} must land on the self-service login page`);
  assert.ok(landed.searchParams.get('flow'), `${label} must land on a fresh self-service flow`);
}

// runLostLoginStepExpired proves that a navigation to a login step without its login, such as a URL the browser
// suggests from its history, ends on the rendered expiry page with a link to the portal login: no redirect, no new
// session, no login flow and never an empty answer that the browser would offer as a download. The stack configures
// English only, so the page links to the English portal.
async function runLostLoginStepExpired(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const response = await page.goto(`${edgeA}/login/totp/en`);

  assert.equal(response.request().redirectedFrom(), null, 'a lost login step must not redirect');
  assert.equal(response.status(), 409, 'a lost login step must keep its conflict status');
  assert.match(response.headers()['content-type'] || '', /^text\/html/, 'a lost login step must render a page');
  assert.equal(new URL(page.url()).pathname, '/login/totp/en', 'a lost login step must stay on its URL');

  const portalLink = page.locator('a.btn[href="/mfa/register/home/en"]');
  assert.equal(await portalLink.count(), 1, 'the expiry page must link to the portal login');

  const sessions = (await context.cookies()).filter((cookie) => cookie.name === secureDataCookieName && cookie.value);
  assert.equal(sessions.length, 0, 'the expiry page must not open a session');

  await Promise.all([page.waitForURL(/\/login\/en\?flow=/), portalLink.click()]);
  console.log('ok idp-lost-login-step-expired');
  await context.close();
}

async function runDirectLoginFailure(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const response = await page.goto(`${edgeA}/login`);

  await assertLostFlowStartsSelfService(page, response, 'direct /login access without a canonical continuation');
  console.log('ok oidc-login-direct-access-rejected');
  await context.close();
}

// runPasswordLoginFailure proves that a rejected password login stays on the login page with the generic invalid-login
// message and issues no authorization code. The defaults cover a wrong password of the plain smoke user.
async function runPasswordLoginFailure(browser, options = {}) {
  const label = options.label || 'invalid password login check';
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, options.user || username, options.secret || `${password}-wrong`);
      await assertInvalidLoginShown(page, label);
    }));

  console.log(`ok ${options.okName || 'oidc-login-invalid-password'}`);
  await context.close();
}

// assertInvalidLoginShown requires page to show the generic invalid-login answer on the login page, the same answer a
// wrong password gets, so a refused login tells the browser nothing more than a failed one.
async function assertInvalidLoginShown(page, label) {
  assert.match(page.url(), /\/login/, `${label} must keep the user on the login page`);
  assert.doesNotMatch(page.url(), /callback/, `${label} must not publish an authorization code`);
  await expectPageText(page, /Invalid login or password/);
}

async function runConsentDenied(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, 'consent denial check', async () =>
    withCallbackServer('consent denial check', async (redirectURI, callbackPromise) => {
      const authorizeURL = buildAuthorizeURL(edgeA, consentClient.id, redirectURI, 'openid profile email');
      await page.goto(authorizeURL);
      await submitPasswordLogin(page, username, password);
      await page.waitForURL(/\/oidc\/consent/, {timeout: 15000});
      await page.click('button[name="submit"][value="deny"]');

      // RFC 6749 section 4.1.2.1: the application learns of the refusal, and no code is issued.
      const callback = await callbackPromise;
      assert.equal(callback.error, 'access_denied', 'consent denial must return access_denied to the client');
      assert.equal(callback.code, '', 'consent denial must not issue an authorization code');
      assert.equal(callback.state, new URL(authorizeURL).searchParams.get('state'), 'consent denial must keep state');
    }));

  console.log('ok oidc-consent-denied');
  await context.close();
}

async function runCSRFAndSessionAttackFailures(browser) {
  await runLoginCSRFMissing(browser);
  await runLoginCSRFForeignToken(browser);
  await runConsentCSRFMissing(browser);
  await runConsentCSRFForeignToken(browser);
  await runTamperedSessionCookie(browser);
  await runSessionFixationIgnored(browser);
  await runFlowReplayAfterCallback(browser);
}

async function runLoginCSRFMissing(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await page.goto(buildAuthorizeURL(edgeA, browserClient.id, defaultRedirectURI(), 'openid profile email'));
  const result = await submitSameOriginForm(page, '/login', {
    username,
    password,
  });

  assert.equal(result.status, 400, `login without CSRF token must fail: ${result.text}`);
  console.log('ok oidc-login-csrf-missing-rejected');
  await context.close();
}

async function runLoginCSRFForeignToken(browser) {
  const contextA = await newBrowserContext(browser, edgeA);
  const pageA = await contextA.newPage();
  await pageA.goto(buildAuthorizeURL(edgeA, browserClient.id, defaultRedirectURI(), 'openid profile email'));
  const foreignToken = await extractCSRFToken(pageA);

  const contextB = await newBrowserContext(browser, edgeA);
  const pageB = await contextB.newPage();
  await pageB.goto(buildAuthorizeURL(edgeA, browserClient.id, defaultRedirectURI(), 'openid profile email'));
  const result = await submitSameOriginForm(pageB, '/login', {
    csrf_token: foreignToken,
    username,
    password,
  });

  assert.equal(result.status, 400, `login with a foreign CSRF token must fail: ${result.text}`);
  console.log('ok oidc-login-csrf-foreign-token-rejected');
  await contextA.close();
  await contextB.close();
}

async function runConsentCSRFMissing(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await openOIDCConsentPage(page);
  const challenge = await page.locator('input[name="consent_challenge"]').inputValue();
  const result = await submitSameOriginForm(page, '/oidc/consent', {
    consent_challenge: challenge,
    submit: 'deny',
  });

  assert.equal(result.status, 400, `consent without CSRF token must fail: ${result.text}`);
  console.log('ok oidc-consent-csrf-missing-rejected');
  await context.close();
}

async function runConsentCSRFForeignToken(browser) {
  const contextA = await newBrowserContext(browser, edgeA);
  const pageA = await contextA.newPage();
  await openOIDCConsentPage(pageA);
  const foreignToken = await extractCSRFToken(pageA);

  const contextB = await newBrowserContext(browser, edgeA);
  const pageB = await contextB.newPage();
  await openOIDCConsentPage(pageB);
  const challenge = await pageB.locator('input[name="consent_challenge"]').inputValue();
  const result = await submitSameOriginForm(pageB, '/oidc/consent', {
    csrf_token: foreignToken,
    consent_challenge: challenge,
    submit: 'deny',
  });

  assert.equal(result.status, 400, `consent with a foreign CSRF token must fail: ${result.text}`);
  console.log('ok oidc-consent-csrf-foreign-token-rejected');
  await contextA.close();
  await contextB.close();
}

async function runTamperedSessionCookie(browser) {
  const context = await newBrowserContext(browser, edgeA);
  await context.addCookies([{
    name: 'secure_data',
    value: 'not-valid-cookie-data',
    domain: 'split.example.test',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'Lax',
  }]);

  const page = await context.newPage();
  const response = await page.goto(`${edgeA}/login`);

  await assertLostFlowStartsSelfService(page, response, 'tampered session cookie');
  console.log('ok oidc-session-tampered-cookie-rejected');
  await context.close();
}

async function runSessionFixationIgnored(browser) {
  const context = await newBrowserContext(browser, edgeA);
  await context.addCookies([{
    name: 'secure_data',
    value: 'attacker-fixed-cookie',
    domain: 'split.example.test',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'Lax',
  }]);
  const page = await context.newPage();

  const callback = await withPageState(page, 'session fixation check', async () =>
    withCallbackServer('session fixation check', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, `${username}.session-fixation`, password);

      return callbackPromise;
    }));

  assert.ok(callback.code, 'login with an attacker-fixed invalid cookie must still create fresh flow state');
  console.log('ok oidc-session-fixation-cookie-ignored');
  await context.close();
}

async function runFlowReplayAfterCallback(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  const callback = await withPageState(page, 'flow replay check', async () =>
    withCallbackServer('flow replay check', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, `${username}.flow-replay`, password);

      return callbackPromise;
    }));

  assert.ok(callback.code, 'flow replay setup must complete a real OIDC callback');

  const replayA = await page.goto(`${edgeA}/login`);
  await assertLostFlowRestarted(page, replayA, 'completed OIDC flow replayed through /login on edge-a');
  console.log('ok oidc-flow-replay-after-callback-rejected');

  const replayB = await page.goto(`${edgeB}/login`);
  await assertLostFlowRestarted(page, replayB, 'completed OIDC flow replayed through /login on edge-b');
  console.log('ok oidc-cross-edge-flow-replay-after-callback-rejected');
  await context.close();
}

async function openOIDCConsentPage(page) {
  await page.goto(buildAuthorizeURL(edgeA, consentClient.id, defaultRedirectURI(), 'openid profile email'));
  await submitPasswordLogin(page, `${username}.consent-csrf`, password);
  await page.waitForURL(/\/oidc\/consent/, {timeout: 15000});
}

// A client whose configuration holds only the digest of its secret authenticates with the secret itself, and
// neither the digest, a wrong secret nor an empty one is accepted in its place.
async function runClientSecretDigest() {
  const request = {grant_type: 'client_credentials', scope: 'nauthilus:history_read'};
  const basic = (secret) => ({
    headers: {authorization: `Basic ${Buffer.from(`${digestClient.id}:${secret}`).toString('base64')}`},
  });
  const digest = `sha256:${crypto.createHash('sha256').update(digestClient.secret).digest('hex')}`;

  const granted = await postFormResponse(`${edgeAAPI}/oidc/token`, request, basic(digestClient.secret));

  assert.equal(granted.status, 200, `the secret behind a digest was refused: ${granted.text}`);
  assert.ok(granted.payload.access_token, 'the secret behind a digest must yield an access token');

  for (const presented of [digest, `${digestClient.secret}-wrong`, '']) {
    const refused = await postFormResponse(`${edgeAAPI}/oidc/token`, request, basic(presented));

    assert.equal(refused.status, 401, `a client with a digest accepted another secret: ${refused.text}`);
    assert.equal(refused.payload.error, 'invalid_client', 'a refused secret must answer invalid_client');
  }

  console.log('ok oidc-client-secret-digest');
}

async function runTokenEndpointFailures(browser) {
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: `${browserClient.secret}-wrong`,
    code: 'invalid-code',
    redirect_uri: defaultRedirectURI(),
  }, 401, 'invalid_client', 'oidc-token-invalid-client-secret');

  await runClientSecretDigest();

  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: 'invalid-code',
    redirect_uri: defaultRedirectURI(),
  }, 400, 'invalid_grant', 'oidc-token-invalid-code');

  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'password',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    username,
    password,
  }, 400, 'unsupported_grant_type', 'oidc-token-unsupported-grant');

  await expectJSONBodyOAuthError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: 'invalid-code',
    redirect_uri: defaultRedirectURI(),
  }, 401, 'invalid_client', 'oidc-token-json-body-rejected');

  for (const [duplicateKey, okName] of [
    ['client_id', 'oidc-token-duplicate-client-id-rejected'],
    ['code', 'oidc-token-duplicate-code-rejected'],
    ['redirect_uri', 'oidc-token-duplicate-redirect-uri-rejected'],
  ]) {
    await expectFormError(
      `${edgeAAPI}/oidc/token`,
      duplicateTokenForm(duplicateKey),
      400,
      'invalid_request',
      okName,
    );
  }

  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: 'invalid-code',
    redirect_uri: defaultRedirectURI(),
  }, 401, 'invalid_client', 'oidc-token-combined-client-auth-rejected', {
    headers: {
      authorization: `Basic ${Buffer.from(`${browserClient.id}:${browserClient.secret}`).toString('base64')}`,
    },
  });

  const redirectMismatchCode = await issueAuthorizationCode(browser, browserClient, `${username}.redirect-mismatch`);
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: redirectMismatchCode.code,
    redirect_uri: 'https://split.example.test:39094/other-callback',
  }, 400, 'invalid_grant', 'oidc-token-redirect-mismatch-rejected');

  const missingVerifier = pkceVerifier();
  const missingVerifierCode = await issueAuthorizationCode(
    browser,
    browserClient,
    `${username}.pkce-missing`,
    {authOptions: {code_challenge: pkceChallenge(missingVerifier), code_challenge_method: 'S256'}},
  );
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: missingVerifierCode.code,
    redirect_uri: missingVerifierCode.redirectURI,
  }, 400, 'invalid_grant', 'oidc-token-pkce-missing-verifier-rejected');

  const wrongVerifier = pkceVerifier();
  const wrongVerifierCode = await issueAuthorizationCode(
    browser,
    browserClient,
    `${username}.pkce-wrong`,
    {authOptions: {code_challenge: pkceChallenge(wrongVerifier), code_challenge_method: 'S256'}},
  );
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: wrongVerifierCode.code,
    redirect_uri: wrongVerifierCode.redirectURI,
    code_verifier: pkceVerifier(),
  }, 400, 'invalid_grant', 'oidc-token-pkce-wrong-verifier-rejected');

  const clientConfusionCode = await issueAuthorizationCode(browser, browserClient, `${username}.client-confusion`);
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: consentClient.id,
    client_secret: consentClient.secret,
    code: clientConfusionCode.code,
    redirect_uri: clientConfusionCode.redirectURI,
  }, 400, 'invalid_grant', 'oidc-token-code-client-confusion-rejected');

  const reusableCode = await issueAuthorizationCode(browser, browserClient, `${username}.code-reuse`);
  const token = await exchangeCode(edgeAAPI, browserClient, reusableCode.code, reusableCode.redirectURI);
  assert.ok(token.access_token, 'first exchange for code-reuse check must succeed');
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    code: reusableCode.code,
    redirect_uri: reusableCode.redirectURI,
  }, 400, 'invalid_grant', 'oidc-token-code-reuse-rejected');

  const refreshMismatchToken = await issueRefreshToken(browser, `${username}.refresh-mismatch`);
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'refresh_token',
    client_id: consentClient.id,
    client_secret: consentClient.secret,
    refresh_token: refreshMismatchToken.refresh_token,
  }, 400, 'invalid_grant', 'oidc-token-refresh-client-mismatch-rejected');

  const refreshReuseToken = await issueRefreshToken(browser, `${username}.refresh-reuse`);
  const rotatedRefresh = await postForm(`${edgeAAPI}/oidc/token`, {
    grant_type: 'refresh_token',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    refresh_token: refreshReuseToken.refresh_token,
  });
  assert.ok(rotatedRefresh.access_token, 'refresh-token reuse setup must return a new access token');
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'refresh_token',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    refresh_token: refreshReuseToken.refresh_token,
  }, 400, 'invalid_grant', 'oidc-token-refresh-reuse-rejected');

  const logoutSession = await issueRefreshTokenWithSession(browser, `${username}.refresh-logout`);
  try {
    const logoutResponse = await logoutSession.page.goto(
      `${edgeA}/oidc/logout?id_token_hint=${encodeURIComponent(logoutSession.token.id_token)}`,
    );
    assert.ok([200, 302].includes(logoutResponse.status()), 'canonical logout must complete in its browser session');
    await expectFormError(`${edgeAAPI}/oidc/token`, {
      grant_type: 'refresh_token',
      client_id: browserClient.id,
      client_secret: browserClient.secret,
      refresh_token: logoutSession.token.refresh_token,
    }, 400, 'invalid_grant', 'oidc-token-refresh-after-logout-rejected');
  } finally {
    await logoutSession.context.close();
  }

  await runIntrospectionAndMetadataFailures();
}

async function runUserInfoFailures() {
  await expectJSONError(`${edgeAAPI}/oidc/userinfo`, {}, 401, 'missing_token', 'oidc-userinfo-missing-token');
  await expectJSONError(`${edgeAAPI}/oidc/userinfo`, {
    headers: {
      authorization: 'Bearer not-a-real-access-token',
    },
  }, 401, 'invalid_token', 'oidc-userinfo-invalid-token');
}

async function runIntrospectionAndMetadataFailures() {
  await expectFormError(`${edgeAAPI}/oidc/introspect`, {
    token: 'not-a-real-access-token',
    client_id: browserClient.id,
    client_secret: `${browserClient.secret}-wrong`,
  }, 401, 'invalid_client', 'oidc-introspect-invalid-client-secret');

  await expectIntrospectionInactive(
    unsignedJWT({alg: 'none', typ: 'JWT'}, {sub: 'attacker', aud: browserClient.id}),
    'oidc-introspect-alg-none-token-inactive',
  );

  await expectIntrospectionInactive(
    `${base64URLJSON({alg: 'RS256', typ: 'JWT', kid: 'unknown-kid'})}.${base64URLJSON({sub: 'attacker', aud: browserClient.id})}.signature`,
    'oidc-introspect-unknown-kid-token-inactive',
  );

  const revokeResponse = await hostAwareFetch(`${edgeAAPI}/oidc/revoke`, {method: 'POST'});
  assert.equal(revokeResponse.status, 404, `unexpected revocation endpoint exposure: ${await revokeResponse.text()}`);
  console.log('ok oidc-revoke-endpoint-not-exposed');

  const discoveryResponse = await hostAwareFetch(`${edgeAAPI}/.well-known/openid-configuration`);
  const discovery = await discoveryResponse.json();
  assert.equal(discoveryResponse.status, 200, 'OIDC discovery must be readable');
  assert.equal(discovery.issuer, edgeA, 'discovery issuer must stay on the public edge URL');
  assert.ok(discovery.authorization_endpoint.startsWith(edgeA), 'authorization endpoint must use the public edge URL');
  assert.ok(discovery.token_endpoint.startsWith(edgeA), 'token endpoint must use the public edge URL');
  assert.ok(discovery.code_challenge_methods_supported.includes('S256'), 'discovery must advertise S256 PKCE');
  assert.ok(!discovery.code_challenge_methods_supported.includes('plain'), 'discovery must not advertise PKCE plain');
  console.log('ok oidc-discovery-metadata-consistent');
}

async function runDeviceEndpointFailures(browser) {
  await expectFormError(`${edgeAAPI}/oidc/device`, {
    scope: 'openid',
  }, 400, 'invalid_request', 'oidc-device-missing-client');

  await expectFormError(`${edgeAAPI}/oidc/device`, {
    client_id: 'missing-client',
    scope: 'openid',
  }, 401, 'invalid_client', 'oidc-device-invalid-client');

  await expectFormError(`${edgeAAPI}/oidc/device`, {
    client_id: mfaClient.id,
    scope: 'openid',
  }, 400, 'unauthorized_client', 'oidc-device-unsupported-client');

  const device = await postForm(`${edgeAAPI}/oidc/device`, {
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    scope: 'openid profile email',
  });

  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    device_code: device.device_code,
  }, 400, 'authorization_pending', 'oidc-device-token-authorization-pending');

  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    device_code: device.device_code,
  }, 400, 'slow_down', 'oidc-device-token-slow-down');

  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    device_code: 'expired-or-missing-device-code',
  }, 400, 'expired_token', 'oidc-device-token-expired-code');

  const clientMismatchDevice = await postForm(`${edgeAAPI}/oidc/device`, {
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    scope: 'openid profile email',
  });
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: deviceAttackerClient.id,
    client_secret: deviceAttackerClient.secret,
    device_code: clientMismatchDevice.device_code,
  }, 400, 'invalid_grant', 'oidc-device-token-client-mismatch-rejected');

  await runInvalidDeviceUserCodeAttempt(browser, 'INVALID1', 'oidc-device-invalid-user-code');
  await runInvalidDeviceUserCodeAttempt(browser, 'ＡＢＣＤＥＦＧＨ', 'oidc-device-unicode-user-code-rejected');

  for (const bruteCode of ['AAAA1111', 'BBBB2222', 'CCCC3333']) {
    await runInvalidDeviceUserCodeAttempt(browser, bruteCode, '', false);
  }
  console.log('ok oidc-device-user-code-bruteforce-rejected');

  const deniedDevice = await postForm(`${edgeAAPI}/oidc/device`, {
    client_id: consentClient.id,
    client_secret: consentClient.secret,
    scope: 'openid profile email',
  });
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  await page.goto(deniedDevice.verification_uri || `${edgeA}/oidc/device/verify`);
  await page.fill('input[name="user_code"]', deniedDevice.user_code);
  await page.click('button[type="submit"]');
  await page.waitForURL(/\/login/, {timeout: 15000});
  await submitPasswordLogin(page, username, password);
  await page.waitForURL(/\/oidc\/device\/consent/, {timeout: 15000});
  await page.click('button[name="submit"][value="deny"]');
  await expectPageText(page, /Authorization denied/);
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: consentClient.id,
    client_secret: consentClient.secret,
    device_code: deniedDevice.device_code,
  }, 400, 'access_denied', 'oidc-device-token-consent-denied');
  console.log('ok oidc-device-consent-denied');
  await context.close();
}

// runDeviceCodeFlow proves the device authorization flow for the plain smoke user and that its device code is single-use.
async function runDeviceCodeFlow(browser) {
  const {device} = await completeDeviceCodeLogin(browser, username, password);
  console.log('ok oidc-device-code-login');
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: browserClient.id,
    client_secret: browserClient.secret,
    device_code: device.device_code,
  }, 400, 'expired_token', 'oidc-device-token-reuse-rejected');
}

// completeDeviceCodeLogin authorizes a fresh device code of browserClient with the password login of user and returns
// the device authorization together with the polled token response.
async function completeDeviceCodeLogin(browser, user, secret) {
  const {device} = await authorizeDevice(browser, browserClient, user, secret, expectDeviceAuthorized);
  const token = await pollDeviceToken(edgeAAPI, browserClient, device.device_code);
  assert.ok(token.access_token, 'device-code flow returned an access token');

  return {device, token};
}

// authorizeDevice starts a device authorization of client for scope, enters its user code in a fresh browser context,
// signs in as user and hands the page to finish, which completes whatever the client's policy asks after the
// password. It returns the device authorization and the result of finish.
async function authorizeDevice(browser, client, user, secret, finish, scope = 'openid profile email') {
  const device = await postForm(`${edgeAAPI}/oidc/device`, {
    client_id: client.id,
    client_secret: client.secret,
    scope,
  });
  assert.ok(device.device_code, 'device flow returned device_code');
  assert.ok(device.user_code, 'device flow returned user_code');

  const context = await newBrowserContext(browser, edgeA);
  try {
    const page = await context.newPage();

    return await withPageState(page, `device authorization of ${client.id}`, async () => {
      await page.goto(device.verification_uri || `${edgeA}/oidc/device/verify`);
      await page.fill('input[name="user_code"]', device.user_code);
      await page.click('button[type="submit"]');
      await page.waitForURL(/\/login/, {timeout: 15000});
      await submitPasswordLogin(page, user, secret);

      return {device, result: await finish(page)};
    });
  } finally {
    await context.close();
  }
}

// expectDeviceAuthorized waits for the page that confirms the device authorization.
async function expectDeviceAuthorized(page) {
  await page.waitForLoadState('networkidle');
  await expectPageText(page, /successfully authorized/);
}

// runDeviceRequiredMFAJourney proves that a device login of a client that requires TOTP registers the factor in the
// browser, proves it and then authorizes the device, that a later device login proves the factor and authorizes it again, and
// that declining the registration denies the device at once instead of leaving it polling until the code expires.
async function runDeviceRequiredMFAJourney(browser) {
  const user = `${username}.device-required-mfa`;
  // A finished factor step returns a device login to the login page, in the page language or without one, which
  // authorizes the device in place. Step routes such as /login/totp do not match.
  const deviceResume = /\/login(?:\/[a-z]{2}(?:-[A-Za-z]{2})?)?\?(?:.*&)?flow=/;

  const registration = await authorizeDevice(browser, deviceMFAClient, user, password, async (page) => {
    // As for an authorization-code login, the policy asks for the new factor once the registration is done.
    const secret = await completeTOTPRegistration(page, {nextStep: /\/login\/(?:mfa|totp)/});
    await completeTOTPChallenge(page, secret, deviceResume);
    await expectDeviceAuthorized(page);

    return secret;
  });
  await expectDeviceToken(registration.device, 'device login after required TOTP registration');
  console.log('ok oidc-device-required-mfa-registration-authorizes');

  const stepUp = await authorizeDevice(browser, deviceMFAClient, user, password, async (page) => {
    await completeTOTPChallenge(page, registration.result, deviceResume);
    await expectDeviceAuthorized(page);
  });
  await expectDeviceToken(stepUp.device, 'device login after TOTP step-up');
  console.log('ok oidc-device-totp-step-up-authorizes');

  const canceled = await authorizeDevice(
    browser, deviceMFAClient, `${username}.device-required-mfa-cancel`, password, async (page) => {
      await page.waitForURL(/\/mfa\/totp\/register/, {timeout: 15000});
      await Promise.all([
        page.waitForURL(/\/mfa\/register\/cancel/, {timeout: 15000}),
        page.locator('a[href*="/mfa/register/cancel"]').click(),
      ]);
      // The browser stays signed in and sees the denied device page instead of a logout.
      await expectPageText(page, /Authorization denied/);
    });
  await expectFormError(`${edgeAAPI}/oidc/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
    client_id: deviceMFAClient.id,
    client_secret: deviceMFAClient.secret,
    device_code: canceled.device.device_code,
  }, 400, 'access_denied', 'oidc-device-required-mfa-registration-cancel-denies-device');
}

// expectDeviceToken polls the token of an authorized device of deviceMFAClient.
async function expectDeviceToken(device, label) {
  const token = await pollDeviceToken(edgeAAPI, deviceMFAClient, device.device_code);
  assert.ok(token.access_token, `${label} returned an access token`);
}

async function withPageState(page, label, run) {
  try {
    return await run();
  } catch (error) {
    // A page the answer guard closed leaves the scenario with an unrelated error, so the guard's reason is added.
    const guard = pageAnswerGuard.describe();
    error.message = `${error.message}; ${label} ended at ${page.url()}${guard === '' ? '' : `\n${guard}`}`;
    throw error;
  }
}

// runRequiredMFARegistrationCancel proves that a user who declines the registration an application requires is
// signed out and that the application learns of it: the cancel link returns access_denied with the request state to
// the client, no code is issued, and the browser session is gone.
async function runRequiredMFARegistrationCancel(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const user = `${username}.required-mfa-cancel`;

  try {
    // The user is signed in to an application that needs no further factor before refusing another one's.
    await withPageState(page, 'required MFA registration cancel sign-in', async () =>
      withCallbackServer('required MFA registration cancel sign-in', async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid'));
        await submitPasswordLogin(page, user, password);
        assert.ok((await callbackPromise).code, 'the first application must receive a code');
      }));

    await withPageState(page, 'required MFA registration cancel', async () =>
      withCallbackServer('required MFA registration cancel', async (redirectURI, callbackPromise) => {
        const authorizeURL = buildAuthorizeURL(edgeA, mfaClient.id, redirectURI, 'openid profile email');
        await page.goto(authorizeURL);
        await page.waitForURL(/\/mfa\/totp\/register/, {timeout: 15000});
        await page.locator('a[href*="/mfa/register/cancel"]').click();

        // RFC 6749 section 4.1.2.1: the application learns of the refusal, and no code is issued.
        const callback = await callbackPromise;
        assert.equal(callback.error, 'access_denied', 'a declined registration must return access_denied');
        assert.equal(callback.code, '', 'a declined registration must not issue an authorization code');
        assert.equal(callback.state, new URL(authorizeURL).searchParams.get('state'), 'the refusal must keep state');
      }));

    // Like a denied consent, the refusal ends only that login: the first application signs in again silently.
    const silent = await withPageState(page, 'required MFA registration cancel keeps sign-on', async () =>
      withCallbackServer('required MFA registration cancel keeps sign-on', async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid', {prompt: 'none'}));

        return callbackPromise;
      }));
    assert.equal(silent.error, '', 'a declined registration must not end the single sign-on session');
    assert.ok(silent.code, 'the single sign-on session must still authorize the first application');
  } finally {
    await context.close();
  }

  console.log('ok oidc-required-mfa-registration-cancel-denies-client');
  console.log('ok oidc-required-mfa-registration-cancel-keeps-sign-on');
}

// runRequiredMFADelayedResponseWrongPasswordWithoutEnrollment proves that a
// failed first factor cannot enter mandatory enrollment when no MFA exists yet.
async function runRequiredMFADelayedResponseWrongPasswordWithoutEnrollment(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  try {
    await withPageState(page, 'required MFA wrong password before enrollment', async () =>
      withCallbackServer('required MFA wrong password before enrollment', async (redirectURI, callbackPromise) => {
        let callbackObserved = false;
        callbackPromise.then(() => {
          callbackObserved = true;
        });

        await page.goto(buildAuthorizeURL(
          edgeA,
          requiredMFAJourneyClient.id,
          redirectURI,
          'openid profile email',
        ));
        await submitPasswordLogin(page, username, `${password}-wrong`);

        assert.match(page.url(), /\/login(?:\/[^/?#]+)?$/,
          'wrong password without enrolled MFA must remain on the login flow');
        assert.doesNotMatch(page.url(), /\/mfa\/.+\/register/,
          'wrong password without enrolled MFA must never enter registration');
        await expectPageText(page, /Invalid login or password/);
        await assertCallbackNotObserved(() => callbackObserved, 'wrong password before enrollment');
        assertNoRequiredMFAJourneyFlow();
      }));

    console.log('ok oidc-required-mfa-delayed-response-wrong-password-before-enrollment-rejected');
  } finally {
    await context.close();
  }
}

// runRequiredMFAJourneyStateMachine proves that mandatory enrollment owns the
// original OIDC continuation until every required method has been registered.
async function runRequiredMFAJourneyStateMachine(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  let totpSecret = '';
  let enrollmentFlow = '';

  try {
    const callback = await withPageState(page, 'required MFA journey state machine', async () =>
      withCallbackServer('required MFA journey state machine', async (redirectURI, callbackPromise) => {
        let callbackObserved = false;
        callbackPromise.then(() => {
          callbackObserved = true;
        });

        const originalAuthorizeURL = buildAuthorizeURL(
          edgeA,
          requiredMFAJourneyClient.id,
          redirectURI,
          'openid profile email',
        );
        const originalState = new URL(originalAuthorizeURL).searchParams.get('state');
        const enrollmentKeysBefore = new Set(readRequiredMFAEnrollmentKeys());

        await page.goto(originalAuthorizeURL);
        await submitParallelPasswordLogin(page, requiredMFAJourneyUsername, password);
        await assertCallbackNotObserved(() => callbackObserved, 'parallel initial login');

        enrollmentFlow = requiredMFAJourneyEnrollmentKey(enrollmentKeysBefore);
        assertRequiredMFAJourneyFlow(enrollmentFlow, 'initial enrollment');
        console.log('ok oidc-required-mfa-parallel-initialization');

        const secondAuthorizeURL = buildAuthorizeURL(
          edgeA,
          requiredMFAJourneyClient.id,
          redirectURI,
          'openid profile email',
        );
        const secondResponse = await requestAuthorizeWithoutRedirect(context, secondAuthorizeURL, edgeAAPI);
        assertRequiredMFAResumeResponse(secondResponse, edgeA, 'second authorize');
        await assertCallbackNotObserved(() => callbackObserved, 'second authorize');
        assertSameRequiredMFAJourneyFlow(enrollmentFlow, 'second authorize');
        console.log('ok oidc-required-mfa-pending-authorize-resume');

        const silentAuthorizeURL = new URL(buildAuthorizeURL(
          edgeA,
          requiredMFAJourneyClient.id,
          redirectURI,
          'openid profile email',
        ));
        silentAuthorizeURL.searchParams.set('prompt', 'none');
        const silentState = silentAuthorizeURL.searchParams.get('state');
        const silentResponse = await requestAuthorizeWithoutRedirect(context, silentAuthorizeURL.toString(), edgeAAPI);
        assert.equal(silentResponse.status(), 302, 'prompt=none pending enrollment must return to the client');
        const silentLocation = new URL(silentResponse.headers().location || '', edgeA);
        assert.equal(silentLocation.origin + silentLocation.pathname, redirectURI,
          'prompt=none pending enrollment must use the validated client callback');
        assert.equal(silentLocation.searchParams.get('error'), 'interaction_required',
          'prompt=none pending enrollment must fail without interactive navigation');
        assert.equal(silentLocation.searchParams.get('state'), silentState,
          'prompt=none pending enrollment must preserve the new request state');
        assertSameRequiredMFAJourneyFlow(enrollmentFlow, 'prompt=none authorize');
        console.log('ok oidc-required-mfa-prompt-none-interaction-required');

        const parallelResponses = await Promise.all([
          requestAuthorizeWithoutRedirect(context, buildAuthorizeURL(
            edgeA,
            requiredMFAJourneyClient.id,
            redirectURI,
            'openid profile email',
          ), edgeAAPI),
          requestAuthorizeWithoutRedirect(context, buildAuthorizeURL(
            edgeB,
            requiredMFAJourneyClient.id,
            redirectURI,
            'openid profile email',
          ), edgeBAPI),
        ]);
        assertRequiredMFAResumeResponse(parallelResponses[0], edgeA, 'parallel authorize on edge-a');
        assertRequiredMFAResumeResponse(parallelResponses[1], edgeB, 'parallel authorize on edge-b');
        await assertCallbackNotObserved(() => callbackObserved, 'parallel authorize');
        assertSameRequiredMFAJourneyFlow(enrollmentFlow, 'parallel authorize');
        console.log('ok oidc-required-mfa-parallel-authorize-bound');

        await page.goto(secondAuthorizeURL);
        await page.waitForURL(/\/mfa\/totp\/register/, {timeout: 15000});
        assertSameRequiredMFAJourneyFlow(enrollmentFlow, 'browser resume');

        totpSecret = await completeTOTPRegistration(page);
        await page.waitForURL(/\/mfa\/recovery\/register/, {timeout: 15000});
        assert.doesNotMatch(page.url(), /\/mfa\/webauthn\/register/,
          'optional WebAuthn enrollment must not enter the mandatory chain');
        assertSameRequiredMFAJourneyFlow(enrollmentFlow, 'recovery-code enrollment');
        console.log('ok oidc-required-mfa-optional-webauthn-skipped');

        const recoveryCodes = await completeRecoveryRegistration(page);
        assert.ok(recoveryCodes.length > 0, 'required MFA journey generated recovery codes');
        if (/\/login\/mfa|\/login\/totp/.test(page.url())) {
          await completeTOTPLogin(page, totpSecret);
        }

        const completedCallback = await callbackPromise;
        assert.equal(completedCallback.state, originalState,
          'mandatory enrollment must resume the original bound OIDC state');
        console.log('ok oidc-required-mfa-original-callback-bound');
        console.log('ok oidc-required-mfa-delayed-response-chain');

        return completedCallback;
      }));

    assert.ok(callback.code, 'required MFA journey completed with an authorization code');
    assert.ok(totpSecret, 'required MFA journey generated a TOTP secret');
    assertNoRequiredMFAJourneyFlow(enrollmentFlow);

    const token = await exchangeCode(
      edgeAAPI,
      requiredMFAJourneyClient,
      callback.code,
      callback.redirectURI,
    );
    assert.ok(token.id_token, 'required MFA journey returned an ID token');
    await expectFormError(`${edgeAAPI}/oidc/token`, {
      grant_type: 'authorization_code',
      client_id: requiredMFAJourneyClient.id,
      client_secret: requiredMFAJourneyClient.secret,
      code: callback.code,
      redirect_uri: callback.redirectURI,
    }, 400, 'invalid_grant', 'oidc-required-mfa-code-replay-rejected');

    await page.goto(`${edgeA}/oidc/logout?id_token_hint=${encodeURIComponent(token.id_token)}`);
    await page.waitForURL(/\/logged_out/, {timeout: 15000});

    const reloginCallback = await withPageState(page, 'required MFA logout and login', async () =>
      withCallbackServer('required MFA logout and login', async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(
          edgeA,
          requiredMFAJourneyClient.id,
          redirectURI,
          'openid profile email',
        ));
        await submitPasswordLogin(page, requiredMFAJourneyUsername, password);
        await page.waitForURL(/\/login\/(?:mfa|totp|webauthn|recovery)/, {timeout: 15000});
        await completeTOTPLogin(page, totpSecret);

        return callbackPromise;
      }));
    assert.ok(reloginCallback.code, 'logout/login journey completed dynamic MFA step-up');
    const reloginToken = await exchangeCode(
      edgeAAPI,
      requiredMFAJourneyClient,
      reloginCallback.code,
      reloginCallback.redirectURI,
    );
    assert.ok(reloginToken.access_token, 'logout/login journey returned an access token');
    console.log('ok oidc-required-mfa-logout-login-step-up');
  } finally {
    await context.close();
  }
}

async function requestAuthorizeWithoutRedirect(context, authorizeURL, apiBase) {
  const browserCookies = await context.cookies(edgeA);
  const cookieHeader = browserCookies.map((cookie) => `${cookie.name}=${cookie.value}`).join('; ');
  const target = new URL(authorizeURL);
  const apiTarget = new URL(`${target.pathname}/en${target.search}`, apiBase);

  const response = await context.request.get(apiTarget.toString(), {
    headers: {cookie: cookieHeader},
    maxRedirects: 0,
  });

  routeCoverage.record('GET', apiTarget.toString(), response.status());

  return response;
}

function assertRequiredMFAResumeResponse(response, baseURL, label) {
  assert.equal(response.status(), 302, `${label} must safely resume with HTTP 302`);
  const location = response.headers().location || '';
  assert.ok(location, `${label} must include a server-selected Location`);
  const target = new URL(location, baseURL);
  assert.equal(target.pathname, '/mfa/totp/register', `${label} must resume the pending TOTP enrollment`);
  assert.equal(target.searchParams.has('code'), false, `${label} must not issue an authorization code`);
}

async function assertCallbackNotObserved(observed, label) {
  await delay(150);
  assert.equal(observed(), false, `${label} must not reach the OIDC callback before enrollment completes`);
}

function requiredMFAJourneyEnrollmentKey(previousKeys) {
  const matches = readRequiredMFAEnrollmentKeys().filter((key) => !previousKeys.has(key));

  if (matches.length !== 1) {
    throw new Error(`required MFA journey must create exactly one typed enrollment; found ${matches.length}`);
  }

  return matches[0];
}

function assertRequiredMFAJourneyFlow(flow, label) {
  assert.match(flow, /:required_mfa_enrollment:[^:]+$/,
    `${label} must use one canonical required-MFA enrollment record`);
  assert.equal(readRequiredMFAEnrollmentKeys().includes(flow), true,
    `${label} must preserve the typed enrollment record`);
}

function assertSameRequiredMFAJourneyFlow(expected, label) {
  assertRequiredMFAJourneyFlow(expected, label);
}

// assertNoRequiredMFAJourneyFlow proves the journey consumed its exact typed
// enrollment record without relying on encrypted payload internals.
function assertNoRequiredMFAJourneyFlow(enrollmentKey) {
  assert.equal(readRequiredMFAEnrollmentKeys().includes(enrollmentKey), false,
    'required MFA journey must consume its typed enrollment record');
}

// fixtureRedis executes commands only against this harness's isolated Compose Redis services.
function fixtureRedis(service, ...args) {
  const root = path.join(__dirname, '..');
  return execFileSync('docker', [
    'compose', '--project-directory', root, '-f', path.join(root, 'docker-compose.yml'),
    'exec', '-T', service, 'redis-cli', '--raw', ...args,
  ], {encoding: 'utf8'});
}

function readRequiredMFAEnrollmentKeys() {
  return fixtureRedis('edge-redis', '--scan', '--pattern', 'edge::browser-session:*:required_mfa_enrollment:*')
    .split('\n').map((value) => value.trim()).filter(Boolean);
}

// resetFixtureCodeBudgets isolates independent test matrices while retaining recovery-code consumption state.
function resetFixtureCodeBudgets() {
  for (const service of ['edge-redis', 'authority-redis']) {
    const keys = fixtureRedis(service, '--scan', '--pattern', '*mfa:attempt:*')
      .split('\n').map((value) => value.trim()).filter(Boolean);
    if (keys.length > 0) {
      fixtureRedis(service, 'DEL', ...keys);
    }
  }
}

// runRequiredMFAFlows exercises required MFA enrollment and all browser-visible MFA login variants.
async function runRequiredMFAFlows(browser) {
  const registration = await registerRequiredMFAProfile(browser, {
    user: mfaUsername,
    label: 'required MFA registration',
    totpOKName: 'totp-registration',
    webAuthnOKName: 'webauthn-registration',
    authorizeOverrides: heavyOIDCAuthorizeOverrides(),
    webAuthnRegistrationBase: edgeB,
    assertHeavyWebAuthnCookie: true,
  });
  const recoveryCodes = registration.recoveryCodes;
  const totpSecret = registration.totpSecret;
  console.log('ok recovery-code-generation');
  let webAuthnCredentials = registration.webAuthnCredentials;
  const webAuthnLoginCredential = webAuthnCredentials[0];
  console.log('ok oidc-heavy-webauthn-registration-both-edges');

  const masterMFA = await registerMasterUserMFA(browser, webAuthnCredentials);
  webAuthnCredentials = masterMFA.webAuthnCredentials;

  await runNegativeMFAChecks(browser, webAuthnCredentials);
  await runTOTPLogin(browser, mfaClient, mfaUsername, totpSecret, 'TOTP login', 'oidc-totp-login');
  await runTOTPLogin(
    browser,
    delayedMFAClient,
    mfaUsername,
    totpSecret,
    'Delayed-response TOTP login',
    'oidc-delayed-response-totp-login',
  );
  await runDelayedResponseTOTPFailure(
    browser,
    mfaUsername,
    totpSecret,
    'Delayed-response TOTP wrong password',
    'oidc-delayed-response-totp-wrong-password-rejected',
  );

  const webAuthnContext = await newBrowserContext(browser, edgeA);
  const webAuthnPage = await webAuthnContext.newPage();
  const webAuthnAuthenticator = await installVirtualAuthenticator(webAuthnPage);
  await importVirtualAuthenticatorCredentials(webAuthnAuthenticator, webAuthnCredentials);
  const webAuthnLogin = await assertVirtualCredentialSignCountIncreased(
    webAuthnAuthenticator,
    webAuthnLoginCredential,
    () => withPageState(webAuthnPage, 'WebAuthn login', async () =>
      withCallbackServer('WebAuthn login', async (redirectURI, callbackPromise) => {
        await webAuthnPage.goto(buildAuthorizeURL(edgeA, mfaClient.id, redirectURI, 'openid profile email'));
        await submitPasswordLogin(webAuthnPage, mfaUsername, password);
        await completeWebAuthnLogin(webAuthnPage, edgeA);

        return callbackPromise;
      })),
  );
  assert.ok(webAuthnLogin.code, 'WebAuthn login completed the OIDC flow');
  console.log('ok webauthn-login');
  let updatedWebAuthnCredentials = await exportVirtualAuthenticatorCredentials(webAuthnAuthenticator);
  await webAuthnContext.close();

  const delayedWebAuthnLogin = await runWebAuthnLogin(
    browser,
    delayedMFAClient,
    mfaUsername,
    updatedWebAuthnCredentials,
    'Delayed-response WebAuthn login',
    'oidc-delayed-response-webauthn-login',
  );
  updatedWebAuthnCredentials = delayedWebAuthnLogin.webAuthnCredentials;
  const requiredEnrollmentWebAuthnLogin = await runWebAuthnLogin(
    browser,
    requiredMFAJourneyClient,
    mfaUsername,
    updatedWebAuthnCredentials,
    'Required-enrollment WebAuthn login',
    'oidc-required-enrollment-webauthn-login',
  );
  updatedWebAuthnCredentials = requiredEnrollmentWebAuthnLogin.webAuthnCredentials;
  await runMasterUserTOTPLogin(browser, mfaClient, masterMFA.totpSecret, 'oidc-master-user-totp-login');
  await runMasterUserTOTPLogin(
    browser,
    delayedMFAClient,
    masterMFA.totpSecret,
    'oidc-delayed-response-master-user-totp-login',
  );
  await runDelayedResponseTOTPFailure(
    browser,
    masterUserLogin,
    masterMFA.totpSecret,
    'Delayed-response Master-User TOTP wrong password',
    'oidc-delayed-response-master-user-totp-wrong-password-rejected',
  );
  await runMasterUserWithoutMFAAllowed(browser, browserClient, 'oidc-master-user-without-mfa-login');
  await runMasterUserWithoutMFARejected(browser, mfaClient, 'oidc-master-user-without-mfa-require-mfa-rejected');
  await runMasterUserWithoutMFARejected(
    browser,
    delayedMFAClient,
    'oidc-delayed-response-master-user-without-mfa-require-mfa-rejected',
  );
  updatedWebAuthnCredentials = await runMasterUserWebAuthnLogin(
    browser,
    mfaClient,
    updatedWebAuthnCredentials,
    'oidc-master-user-webauthn-login',
  );
  updatedWebAuthnCredentials = await runMasterUserWebAuthnLogin(
    browser,
    delayedMFAClient,
    updatedWebAuthnCredentials,
    'oidc-delayed-response-master-user-webauthn-login',
  );
  await runMasterUserBoundaryChecks(browser, {
    targetTOTPSecret: totpSecret,
    targetRecoveryCodes: recoveryCodes,
    targetWebAuthnCredentials: registration.webAuthnCredentials,
    masterTOTPSecret: masterMFA.totpSecret,
    webAuthnCredentials: updatedWebAuthnCredentials,
  });
  updatedWebAuthnCredentials = await runWebAuthnAssertionReplay(browser, updatedWebAuthnCredentials);
  await runWebAuthnSignCountRollback(browser, webAuthnCredentials);

  await runRecoveryCodeMatrix(browser, {
    label: 'user recovery-code',
    login: mfaUsername,
    codes: recoveryCodes,
    normalLoginOK: 'oidc-recovery-code-login',
    delayedLoginOK: 'oidc-delayed-response-recovery-code-login',
    normalInvalidOK: 'oidc-recovery-invalid-code',
    delayedInvalidOK: 'oidc-delayed-response-recovery-invalid-code',
    delayedWrongPasswordOK: 'oidc-delayed-response-recovery-wrong-password-rejected',
    reuseOK: 'oidc-recovery-code-reuse-rejected',
  });
  await runRecoveryCodeMatrix(browser, {
    label: 'Master-User recovery-code',
    login: masterUserLogin,
    codes: masterMFA.recoveryCodes,
    expectedPreferredUsername: mfaUsername,
    forbiddenPreferredUsername: masterUserLogin,
    normalLoginOK: 'oidc-master-user-recovery-code-login',
    delayedLoginOK: 'oidc-delayed-response-master-user-recovery-code-login',
    normalInvalidOK: 'oidc-master-user-recovery-invalid-code',
    delayedInvalidOK: 'oidc-delayed-response-master-user-recovery-invalid-code',
    delayedWrongPasswordOK: 'oidc-delayed-response-master-user-recovery-wrong-password-rejected',
    reuseOK: 'oidc-master-user-recovery-code-reuse-rejected',
  });
  await runMFASelfServiceStepUpChecks(browser);
  await runSelfServiceTOTPEnrollment(browser);
  await runAppPasswordFlows(browser);
  await runMFACodeBudgetExhaustion(browser);

  return updatedWebAuthnCredentials;
}

// runSelfServiceTOTPEnrollment proves that an account without a second factor sets up TOTP from the portal home: its
// "Register TOTP" button opens a self-service enrollment, and the verified code returns to the portal. The new factor
// then guards the portal, so a TOTP confirmation opens the portal home, which offers to deactivate TOTP.
async function runSelfServiceTOTPEnrollment(browser) {
  const label = 'self-service TOTP enrollment';
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    await withPageState(page, label, async () => {
      await openSelfServiceLogin(page);
      await submitPasswordLogin(page, `${username}.portal-totp`, password);
      await page.waitForURL(/\/mfa\/register\/home\/en$/, {timeout: 15000});
      await enrollPortalTOTP(page);

      assert.equal(await page.locator('button[hx-delete="/mfa/totp/en"]').count(), 1,
        `${label} must leave TOTP active on the portal home`);
    });
    console.log('ok mfa-self-service-totp-enrollment');
  } finally {
    await context.close();
  }
}

// enrollPortalTOTP sets up TOTP from the portal home and returns its secret. The browser ends on the portal home,
// which the new factor guards from then on.
async function enrollPortalTOTP(page) {
  await page.locator('a[href="/mfa/totp/register/en"]').click();
  await page.waitForURL(/\/mfa\/totp\/register\/en\?flow=/, {timeout: 15000});

  const secret = (await page.locator('.font-mono').innerText()).trim();
  // A code computed just before its window ends may arrive in the next one; wait for a fresh window instead.
  const remaining = 30000 - (Date.now() % 30000);
  if (remaining < 5000) {
    await page.waitForTimeout(remaining + 500);
  }

  await page.fill('input[name="code"]', totp(secret, Math.floor(Date.now() / 30000)));
  await page.click('button[type="submit"]');

  // The new factor now guards the portal: the password session confirms it before the portal home opens.
  await completeTOTPStepUp(page, secret, /\/mfa\/register\/home\/en$/);

  return secret;
}

// runAppPasswordFlows proves app passwords on complete instances: a user manages them in the portal of one edge, an
// administrator through the API, and both edges check them against the records of the authority.
async function runAppPasswordFlows(browser) {
  const accounts = new AppPasswordAccounts(await accountToken('nauthilus:authenticate'));
  const secret = await runAppPasswordNeedsSecondFactor(browser);
  const phone = await runAppPasswordCreation(browser, secret, accounts);

  await runAppPasswordBrowserLoginRefused(browser, phone);
  await runAppPasswordManagementAPI(accounts, phone);
}

// AppPasswordAccounts checks passwords the way mail servers do, through the JSON authentication of both edges.
class AppPasswordAccounts {
  constructor(token) {
    this.token = token;
  }

  // accepts reports whether one edge accepts the password for the protocol.
  async accepts(base, secret, protocol) {
    const response = await hostAwareFetch(`${base}/api/v1/auth/json`, {
      method: 'POST',
      headers: {'content-type': 'application/json', authorization: `Bearer ${this.token}`},
      body: JSON.stringify({
        username: appPasswordUsername, password: secret, protocol, method: 'plain', client_ip: '198.51.100.23',
        client_port: '40123', client_hostname: 'client.example.test', client_id: 'app-password-e2e',
        user_agent: 'app-password-e2e', local_ip: '192.0.2.10', local_port: '993',
      }),
    });
    const text = await response.text();

    assert.ok([200, 403].includes(response.status), `unexpected authentication answer ${response.status}: ${text}`);

    return response.status === 200 && JSON.parse(text).ok === true;
  }

  // expectBoth requires the same answer from both edges.
  async expectBoth(secret, protocol, want, label) {
    for (const base of [edgeAAPI, edgeBAPI]) {
      assert.equal(await this.accepts(base, secret, protocol), want, `${label}: ${protocol} at ${base}`);
    }
  }
}

// accountToken issues a token of the account administrator with exactly one scope.
async function accountToken(scope) {
  const answer = await managedClientToken(edgeAAPI, accountAdministrator, {grant_type: 'client_credentials', scope});
  assert.equal(answer.status, 200, `no token for ${scope}: ${answer.text}`);

  return answer.payload.access_token;
}

// runAppPasswordNeedsSecondFactor opens the page without a second factor, tries to create an app password anyway,
// and then sets up TOTP. It returns the TOTP secret.
async function runAppPasswordNeedsSecondFactor(browser) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();

    return await withPageState(page, 'app password without second factor', async () => {
      await openSelfServiceLogin(page);
      await submitPasswordLogin(page, appPasswordUsername, password);
      await page.waitForURL(/\/mfa\/register\/home\/en$/, {timeout: 15000});
      const csrf = await extractPageCSRFToken(page);
      await page.locator('a[href="/mfa/app-passwords/en"]').click();
      await page.waitForSelector('#app-password-needs-factor');
      assert.equal(await page.locator('#app-password-form').count(), 0, 'no form may appear without a second factor');

      const refused = await submitSameOriginForm(page, '/mfa/app-passwords/en', {
        csrf_token: csrf, name: 'Phone', areas: 'mail',
      });
      assert.match(refused.text, /app-password-needs-factor/, 'a direct request must lead back to the explanation');
      assert.doesNotMatch(refused.text, /app-password-value|data-app-password/, 'a password appeared without a factor');
      console.log('ok app-password-needs-second-factor');

      await page.goto(`${edgeA}/mfa/register/home/en`);

      return enrollPortalTOTP(page);
    });
  } finally {
    await context.close();
  }
}

// submitAppPasswordForm fills the portal form like a user and submits it.
async function submitAppPasswordForm(page, name, areas) {
  await page.fill('#app-password-form input[name="name"]', name);
  for (const area of areas) {
    await page.check(`#app-password-form input[name="areas"][value="${area}"]`);
  }

  await page.click('#app-password-form button[type="submit"]');
}

// readNewAppPassword reads the password from its only appearance and closes the dialog.
async function readNewAppPassword(page) {
  const secret = (await page.locator('#app-password-value').innerText({timeout: 15000})).trim();
  assert.match(secret, /^nap-[0-9a-z]{25}$/, 'the portal must show a complete app password');

  // Closing the dialog loads the page anew.
  await Promise.all([page.waitForEvent('load'), page.click('#app-password-modal-close')]);
  assert.equal(await page.locator('#app-password-value').count(), 0, 'the dialog must be gone');
  assert.ok(!(await page.content()).includes(secret), 'the page must not show the password again');

  return secret;
}

// runAppPasswordCreation creates two app passwords in the portal, checks where they work and deletes one of them. It
// returns the remaining one.
async function runAppPasswordCreation(browser, totpSecret, accounts) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();

    return await withPageState(page, 'app password creation', async () => {
      // A login at an application without second factor leaves a session that has proven none.
      await withPassiveCallbackServer(async (redirectURI) => {
        await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
        await submitPasswordLogin(page, appPasswordUsername, password);
      });
      await page.goto(`${edgeA}/mfa/app-passwords/en`);
      await submitAppPasswordForm(page, 'Phone', ['mail']);
      await completeTOTPStepUp(page, totpSecret, /\/mfa\/app-passwords\/en$/);
      assert.equal(await page.locator('[data-app-password]').count(), 0, 'the step-up itself must create nothing');

      await submitAppPasswordForm(page, 'Phone', ['mail']);
      const phone = await readNewAppPassword(page);
      await submitAppPasswordForm(page, 'Tablet', ['mail', 'submission']);
      const tablet = await readNewAppPassword(page);
      assert.equal(await page.locator('[data-app-password]').count(), 2, 'the page must list both app passwords');
      await expectPageText(page, /Read mail, Send mail/);

      await page.goto(`${edgeB}/mfa/app-passwords/en`);
      assert.equal(await page.locator('[data-app-password]').count(), 2, 'the other edge must list both app passwords');
      await page.goto(`${edgeA}/mfa/app-passwords/en`);
      console.log('ok app-password-self-service-create-step-up');

      for (const [secret, label] of [[phone, 'phone'], [tablet, 'tablet'], [password, 'main password']]) {
        await accounts.expectBoth(secret, 'imap', true, label);
      }
      await accounts.expectBoth(`${phone.slice(0, -1)}${phone.endsWith('0') ? '1' : '0'}`, 'imap', false, 'altered');
      console.log('ok app-password-login-both-edges');

      await accounts.expectBoth(phone, 'smtp', false, 'phone outside its areas');
      await accounts.expectBoth(tablet, 'smtp', true, 'tablet');
      await accounts.expectBoth(password, 'smtp', true, 'main password');
      console.log('ok app-password-area-restricted');

      await page.locator('[data-app-password]', {hasText: 'Tablet'}).locator('button[hx-delete]').click();
      await Promise.all([page.waitForEvent('load'), page.locator('[data-action="confirm-yes"]').click()]);
      assert.equal(await page.locator('[data-app-password]').count(), 1, 'the deleted app password must leave the page');
      await accounts.expectBoth(tablet, 'imap', false, 'deleted tablet');
      await accounts.expectBoth(phone, 'imap', true, 'phone after the deletion');
      await accounts.expectBoth(password, 'imap', true, 'main password after the deletion');
      console.log('ok app-password-self-service-delete');

      return phone;
    });
  } finally {
    await context.close();
  }
}

// runAppPasswordBrowserLoginRefused keeps an app password from opening a browser session.
async function runAppPasswordBrowserLoginRefused(browser, secret) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    await withPageState(page, 'app password browser login', async () => {
      await openSelfServiceLogin(page);
      await submitPasswordLogin(page, appPasswordUsername, secret);
      await assertInvalidLoginShown(page, 'app password browser login');
    });
    console.log('ok app-password-browser-login-refused');
  } finally {
    await context.close();
  }
}

// callAppPasswordsAPI sends one management request with a token of one scope and requires its status.
async function callAppPasswordsAPI(scope, method, pathName, body, status) {
  const response = await hostAwareFetch(`${edgeAAPI}${pathName}`, {
    method,
    headers: {'content-type': 'application/json', authorization: `Bearer ${await accountToken(scope)}`},
    body: JSON.stringify({username: appPasswordUsername, ...body}),
  });
  const text = await response.text();
  assert.equal(response.status, status, `${method} ${pathName} with ${scope}: ${text}`);

  if (status < 300) {
    assert.equal(response.headers.get('cache-control'), 'no-store', `${method} ${pathName} must forbid caching`);
  }

  return JSON.parse(text);
}

// runAppPasswordManagementAPI manages the app passwords of the account as an administrator.
async function runAppPasswordManagementAPI(accounts, phone) {
  const read = 'nauthilus:app_password_read';
  const write = 'nauthilus:app_password_write';
  const list = () => callAppPasswordsAPI(read, 'POST', `${appPasswordsAPIPath}/list`, {}, 200);
  const create = (body, status = 201) => callAppPasswordsAPI(write, 'POST', appPasswordsAPIPath, body, status);

  await callAppPasswordsAPI(read, 'POST', appPasswordsAPIPath, {name: 'Printer', areas: ['submission']}, 403);
  await callAppPasswordsAPI(read, 'DELETE', appPasswordsAPIPath, {all: true}, 403);

  const expires = new Date(Date.now() + 8000);
  const shortLived = await create({name: 'Short', areas: ['mail'], expires: expires.toISOString()});
  await accounts.expectBoth(shortLived.password, 'imap', true, 'short-lived');

  const printer = await create({name: 'Printer', areas: ['submission']});
  await accounts.expectBoth(printer.password, 'smtp', true, 'printer');
  await create({name: 'Fourth', areas: ['mail']}, 409);
  await create({name: 'Unknown', areas: ['files']}, 400);

  const listed = await list();
  assert.deepEqual(listed.app_passwords.map((entry) => entry.name).sort(), ['Phone', 'Printer', 'Short']);
  assert.doesNotMatch(JSON.stringify(listed), /hash|nap-/, 'the list must contain neither hashes nor passwords');

  await callAppPasswordsAPI(write, 'DELETE', appPasswordsAPIPath, {id: printer.app_password.id}, 200);
  await callAppPasswordsAPI(write, 'DELETE', appPasswordsAPIPath, {id: printer.app_password.id}, 404);
  await callAppPasswordsAPI(write, 'DELETE', appPasswordsAPIPath, {}, 400);
  await accounts.expectBoth(printer.password, 'smtp', false, 'deleted printer');

  // The end of validity counts in whole seconds.
  await delay(Math.max(0, expires.getTime() + 1000 - Date.now()));
  await accounts.expectBoth(shortLived.password, 'imap', false, 'expired');
  console.log('ok app-password-expires');

  assert.equal((await callAppPasswordsAPI(write, 'DELETE', appPasswordsAPIPath, {all: true}, 200)).deleted, 2);
  assert.deepEqual((await list()).app_passwords, []);
  await accounts.expectBoth(phone, 'imap', false, 'phone after deleting all');
  await accounts.expectBoth(password, 'imap', true, 'main password after deleting all');
  console.log('ok app-password-management-api');
}

// runMFASelfServiceStepUpChecks proves browser self-service mutations require fresh MFA.
async function runMFASelfServiceStepUpChecks(browser) {
  const registration = await registerRequiredMFAProfile(browser, {
    user: selfServiceUsername,
    label: 'self-service MFA registration',
  });

  registration.webAuthnCredentials = await runMFASelfServiceDirectLogin(
    browser,
    registration.webAuthnCredentials,
  );
  registration.webAuthnCredentials = await runMFASelfServicePasswordlessLogin(
    browser,
    registration.webAuthnCredentials,
  );
  await runMFASelfServiceMissingStepUpRejected(browser);
  await runMFASelfServiceLocalizedActionsAfterPortalStepUp(browser, registration);

  let webAuthnCredentials = await runMFASelfServiceDeviceRename(browser, registration.webAuthnCredentials);
  webAuthnCredentials = await runMFASelfServiceMutationAfterWebAuthnStepUp(browser, webAuthnCredentials, {
    label: 'recovery regeneration',
    openPath: '/mfa/register/home',
    method: 'POST',
    mutationPath: '/mfa/recovery/generate',
    returnPattern: /\/mfa\/register\/home/,
    assertResult(result) {
      assert.equal(result.status, 200, `fresh step-up recovery regeneration failed: ${result.text}`);
      assert.match(result.text, /New recovery codes/i);
    },
  });
  console.log('ok mfa-self-service-recovery-regeneration-step-up');

  const pendingTOTPDelete = await prepareMFASelfServiceMutationAfterTOTPStepUp(
    browser,
    registration.totpSecret,
    {
      label: 'TOTP delete',
      openPath: '/mfa/register/home',
      method: 'DELETE',
      mutationPath: '/mfa/totp',
      returnPattern: /\/mfa\/register\/home/,
      assertResult(result) {
        assert.equal(result.status, 200, `fresh step-up TOTP delete failed: ${result.text}`);
        assert.match(result.hxRedirect || '', /\/mfa\/register\/home/);
      },
    },
  );

  try {
    await runMFASelfServiceMutationAfterWebAuthnStepUp(browser, webAuthnCredentials, {
      label: 'WebAuthn delete',
      openPath: '/mfa/webauthn/devices',
      method: 'DELETE',
      returnPattern: /\/mfa\/webauthn\/devices/,
      async mutationPath(page) {
        const deletePath = await page.locator('button[hx-delete^="/mfa/webauthn/device/"]').first().getAttribute('hx-delete');
        assert.ok(deletePath, 'self-service WebAuthn delete needs a registered device');

        return deletePath;
      },
      assertResult(result) {
        assert.equal(result.status, 200, `fresh step-up WebAuthn delete failed: ${result.text}`);
        assert.match(result.hxRedirect || '', /\/mfa\/webauthn\/devices|\/mfa\/register\/home/);
      },
    });
    console.log('ok mfa-self-service-webauthn-delete-step-up');

    await pendingTOTPDelete.run();
    console.log('ok mfa-self-service-totp-delete-step-up');
  } finally {
    await pendingTOTPDelete.close();
  }
}

// runMFASelfServiceDeviceRename renames a security key through the portal form. An OIDC session holds no portal
// assurance, so the rename asks for the key once and finishes through the step-up continuation, which applies the
// name the form sent.
async function runMFASelfServiceDeviceRename(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  const deviceName = 'Renamed self-service key';
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  try {
    await withPageState(page, 'self-service device rename', async () => {
      await establishSelfServiceOIDCSession(page);
      await page.goto(`${edgeA}/mfa/webauthn/devices/en`);

      const form = page.locator('form[action^="/mfa/webauthn/device/"][action$="/name/en"]').first();
      const continuation = page.waitForRequest((request) => request.url().includes('/mfa/self-service/continue'),
        {timeout: 30000});
      await form.locator('input[name="name"]').fill(deviceName);
      await form.locator('button[type="submit"]').click();
      await Promise.all([continuation, completeWebAuthnStepUp(page, edgeA, /\/mfa\/webauthn\/devices(?:\/en)?$/)]);

      assert.equal(await page.locator(`input[name="name"][value="${deviceName}"]`).count(), 1,
        'the portal must show the new device name after the step-up');
    });
    console.log('ok mfa-self-service-webauthn-device-rename-step-up');

    return await exportVirtualAuthenticatorCredentials(authenticator);
  } finally {
    await context.close();
  }
}

// runMFASelfServiceMutationAfterWebAuthnStepUp completes portal assurance and
// the independent step-up required for one sensitive mutation.
async function runMFASelfServiceMutationAfterWebAuthnStepUp(browser, webAuthnCredentials, action) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  await withPageState(page, `self-service ${action.label}`, async () => {
    await establishSelfServiceOIDCSession(page);
    await page.goto(`${edgeA}${action.openPath}`);
    if (/\/login\/(?:mfa|webauthn|totp|recovery)/.test(page.url())) {
      await completeWebAuthnStepUp(page, edgeA, action.returnPattern);
    }

    await expectPageText(page, /2FA Self-Service|Security Keys \(WebAuthn\)/i);

    const mutationPath = typeof action.mutationPath === 'function'
      ? await action.mutationPath(page)
      : action.mutationPath;

    const result = await submitSelfServiceMutationWithOptionalStepUp(
      page,
      action,
      mutationPath,
      () => completeWebAuthnStepUp(page, edgeA, action.returnPattern),
    );
    action.assertResult(result);
  });

  const updatedCredentials = await exportVirtualAuthenticatorCredentials(authenticator);
  await context.close();

  return updatedCredentials;
}

// prepareMFASelfServiceMutationAfterTOTPStepUp binds one deferred mutation to
// TOTP-backed portal assurance before another factor is removed.
async function prepareMFASelfServiceMutationAfterTOTPStepUp(browser, totpSecret, action) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  try {
    let mutationPath;
    await withPageState(page, `prepare self-service ${action.label}`, async () => {
      await establishSelfServiceOIDCSessionWithTOTP(page, totpSecret);
      await page.goto(`${edgeA}${action.openPath}`);
      if (/\/login\/(?:mfa|webauthn|totp|recovery)/.test(page.url())) {
        await completeTOTPStepUp(page, totpSecret, action.returnPattern);
      }

      await expectPageText(page, /2FA Self-Service|Security Keys \(WebAuthn\)/i);

      mutationPath = typeof action.mutationPath === 'function'
        ? await action.mutationPath(page)
        : action.mutationPath;
    });

    return {
      async run() {
        await withPageState(page, `complete self-service ${action.label}`, async () => {
          const result = await submitSelfServiceMutation(page, action.method, mutationPath);
          action.assertResult(result);
        });
      },
      async close() {
        await context.close();
      },
    };
  } catch (error) {
    await context.close();
    throw error;
  }
}

// submitSelfServiceMutationWithOptionalStepUp follows an operation-specific
// challenge while preserving portal assurance for operations that accept it.
async function submitSelfServiceMutationWithOptionalStepUp(page, action, mutationPath, completeStepUp) {
  const initialResult = await submitSelfServiceMutation(page, action.method, mutationPath);
  if (!/\/login\/mfa/.test(initialResult.hxRedirect || '')) {
    return initialResult;
  }

  assert.equal(initialResult.status, 200, `self-service ${action.label} step-up challenge failed: ${initialResult.text}`);
  await page.goto(new URL(initialResult.hxRedirect, edgeA).toString());
  await completeStepUp();

  return submitSelfServiceMutation(page, action.method, mutationPath);
}

// runMFASelfServiceDirectLogin proves a browser without a live OIDC session
// must complete fresh MFA before reaching the localized management portal.
async function runMFASelfServiceDirectLogin(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  await withPageState(page, 'direct self-service login', async () => {
    await openSelfServiceLogin(page);
    await submitPasswordLogin(page, selfServiceUsername, password);
    await completeWebAuthnStepUp(page, edgeA, /\/mfa\/register\/home\/en$/);
    await expectPageText(page, /2FA Self-Service/);
  });

  await verifySelfServiceWebAuthnDevices(page, authenticator);

  const updatedCredentials = await exportVirtualAuthenticatorCredentials(authenticator);
  console.log('ok mfa-self-service-direct-login-step-up');
  await context.close();

  return updatedCredentials;
}

// runMFASelfServicePasswordlessLogin proves the portal login with only the username and a user-verified security key:
// the key is the fresh self-service confirmation, so the portal opens after exactly one key prompt. It spends one
// passwordless start of the per-IP budget of five; with the two starts of runMasterUserRefusedSurfaces before it, the
// budget refills at 0.2/s long before runPasswordlessLoginFlows spends all five.
async function runMFASelfServicePasswordlessLogin(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    const authenticator = await installVirtualAuthenticator(page);
    await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

    // One finish POST and no MFA selection: the security key of the login is the only prompt.
    const finishRequests = recordWebAuthnFinishRequests(page);
    const secondPrompts = [];
    page.on('request', (request) => {
      const path = new URL(request.url()).pathname;
      if (request.isNavigationRequest() && /^\/login\/(?:mfa|totp|recovery)/.test(path)) {
        secondPrompts.push(path);
      }
    });

    const before = await totalVirtualSignCount(authenticator);
    await withPageState(page, 'self-service passwordless login', async () => {
      await openSelfServiceLogin(page);
      await startPasswordlessLogin(page, selfServiceUsername);
      await completeWebAuthnStepUp(page, edgeA, /\/mfa\/register\/home\/en$/);
      await expectPageText(page, /2FA Self-Service/);
    });
    assert.ok(await totalVirtualSignCount(authenticator) > before, 'the portal login used the security key');
    assert.equal(finishRequests.length, 1, 'the portal must open after exactly one security-key ceremony');
    assert.deepStrictEqual(secondPrompts, [], 'the portal login must not ask for a second factor');
    console.log('ok mfa-self-service-passwordless-login');

    return await exportVirtualAuthenticatorCredentials(authenticator);
  } finally {
    await context.close();
  }
}

// verifySelfServiceWebAuthnDevices exercises visible add/delete controls and proves immediate list refresh.
async function verifySelfServiceWebAuthnDevices(page, authenticator) {
  await page.goto(`${edgeA}/mfa/webauthn/devices/en`);
  const devices = page.locator('button[hx-delete^="/mfa/webauthn/device/"]');
  const originalCount = await devices.count();
  assert.equal(originalCount, 1, 'WebAuthn login must not register another device');
  await page.locator('a[href="/mfa/webauthn/register/en"]').click();
  await page.waitForSelector('#device-name');
  await authenticator.cdp.send('WebAuthn.setAutomaticPresenceSimulation', {
    authenticatorId: authenticator.authenticatorId, enabled: false,
  });
  const additionalAuthenticator = await installVirtualAuthenticator(page);
  await completeWebAuthnRegistration(page, {deviceName: 'Self-service additional key'});
  await page.waitForURL(/\/mfa\/webauthn\/devices\/en$/);
  assert.equal(await devices.count(), originalCount + 1, 'registration must add exactly one device');
  const added = page.locator('form').filter({has: page.locator('input[value="Self-service additional key"]')}).locator('..');
  await added.locator('button[hx-delete]').click();
  await page.locator('[data-action="confirm-yes"]').click();
  await page.waitForFunction(expected => document.querySelectorAll('button[hx-delete^="/mfa/webauthn/device/"]').length === expected, originalCount);
  assert.equal(await page.locator('input[value="Self-service additional key"]').count(), 0,
    'deleted device must disappear without navigating away');
  await additionalAuthenticator.cdp.send('WebAuthn.removeVirtualAuthenticator', {
    authenticatorId: additionalAuthenticator.authenticatorId,
  });
  await authenticator.cdp.send('WebAuthn.setAutomaticPresenceSimulation', {
    authenticatorId: authenticator.authenticatorId, enabled: true,
  });
  const credentials = await exportVirtualAuthenticatorCredentials(authenticator);
  assert.equal(credentials.length, originalCount, 'original virtual authenticator remains unchanged');
  console.log('ok mfa-self-service-webauthn-register-delete-refresh');
}

// establishSelfServiceOIDCSession creates an authenticated browser session whose
// OIDC-scoped MFA proof is not sufficient for self-service mutations.
async function establishSelfServiceOIDCSession(page) {
  await withCallbackServer('self-service OIDC login', async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(edgeA, mfaClient.id, redirectURI, 'openid profile email'));
    await submitPasswordLogin(page, selfServiceUsername, password);
    await completeWebAuthnLogin(page, edgeA);

    return callbackPromise;
  });
}

// establishSelfServiceOIDCSessionWithTOTP creates the same OIDC-scoped session
// using TOTP, which keeps WebAuthn deletion independent from later TOTP checks.
async function establishSelfServiceOIDCSessionWithTOTP(page, totpSecret) {
  await withCallbackServer('self-service OIDC TOTP login', async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(edgeA, mfaClient.id, redirectURI, 'openid profile email'));
    await submitPasswordLogin(page, selfServiceUsername, password);
    await completeTOTPLogin(page, totpSecret);

    return callbackPromise;
  });
}

// runMFASelfServiceLocalizedActionsAfterPortalStepUp proves localized portal
// entry requires MFA and exposes the localized self-service actions.
async function runMFASelfServiceLocalizedActionsAfterPortalStepUp(browser, registration) {
  let webAuthnCredentials = registration.webAuthnCredentials;
  for (const action of localizedSelfServiceActions()) {
    webAuthnCredentials = await runMFASelfServiceLocalizedActionAfterPortalStepUp(
      browser,
      webAuthnCredentials,
      action,
    );
  }
  registration.webAuthnCredentials = webAuthnCredentials;

  console.log('ok mfa-self-service-localized-actions-after-portal-step-up');
}

// localizedSelfServiceActions describes the localized controls protected by portal assurance.
function localizedSelfServiceActions() {
  return [
    {
      label: 'recovery regeneration',
      openPath: '/mfa/register/home/en',
      selector: 'button[hx-post="/mfa/recovery/generate/en"]',
    },
    {
      label: 'TOTP delete',
      openPath: '/mfa/register/home/en',
      selector: 'button[hx-delete="/mfa/totp/en"]',
    },
    {
      label: 'WebAuthn device delete',
      openPath: '/mfa/webauthn/devices/en',
      selector: 'button[hx-delete^="/mfa/webauthn/device/"][hx-delete$="/en"]',
    },
    {
      label: 'WebAuthn device rename',
      openPath: '/mfa/webauthn/devices/en',
      selector: 'form[action^="/mfa/webauthn/device/"][action$="/name/en"] button[type="submit"]',
    },
  ];
}

// runMFASelfServiceLocalizedActionAfterPortalStepUp verifies one localized action without mutating factor state.
async function runMFASelfServiceLocalizedActionAfterPortalStepUp(browser, webAuthnCredentials, action) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  await withPageState(page, `localized self-service visible step-up ${action.label}`, async () =>
    withCallbackServer(`localized self-service visible step-up ${action.label}`, async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeA, mfaClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, selfServiceUsername, password);
      await completeWebAuthnLogin(page, edgeA);

      return callbackPromise;
    }));
  await page.goto(`${edgeA}${action.openPath}`);
  if (/\/login\/(?:mfa|webauthn|totp|recovery)/.test(page.url())) {
    await completeWebAuthnStepUp(page, edgeA, new RegExp(`${action.openPath}$`));
  }

  assert.equal(
    await page.locator(action.selector).first().isVisible(),
    true,
    `localized self-service ${action.label} action is not visible after portal step-up`,
  );

  const updatedCredentials = await exportVirtualAuthenticatorCredentials(authenticator);

  await context.close();

  return updatedCredentials;
}

// runMFASelfServiceMissingStepUpRejected proves first-factor sessions cannot mutate MFA state.
async function runMFASelfServiceMissingStepUpRejected(browser) {
  for (const mutation of [
    ['POST', '/mfa/recovery/generate'],
    ['DELETE', '/mfa/totp'],
    ['DELETE', '/mfa/webauthn/device/not-a-real-id'],
  ]) {
    await assertMFASelfServiceMutationRequiresStepUp(browser, mutation[0], mutation[1]);
  }

  console.log('ok mfa-self-service-missing-step-up-rejected');
}

// assertMFASelfServiceMutationRequiresStepUp keeps each missing-step-up probe
// isolated so pending retry state from one mutation cannot affect another.
async function assertMFASelfServiceMutationRequiresStepUp(browser, method, pathName) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, 'self-service missing step-up rejection', async () =>
    withPassiveCallbackServer(async (redirectURI) => {
      await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, masterWithoutMFAUsername, password);

      await page.goto(`${edgeA}/mfa/register/home`);
      await expectPageText(page, /2FA Self-Service/);

      const result = await submitSelfServiceMutation(page, method, pathName);
      assert.equal(result.status, 409, `${method} ${pathName} returned unexpected status: ${result.text}`);
      assert.equal(result.hxRedirect || '', '', `${method} ${pathName} must not create a retry continuation`);
    }));

  await context.close();
}

// registerMasterUserMFA enrolls all MFA factors used by formatted Master-User logins.
async function registerMasterUserMFA(browser, webAuthnCredentials) {
  const registration = await registerRequiredMFAProfile(browser, {
    user: masterUsername,
    label: 'Master-User MFA registration',
    importWebAuthnCredentials: webAuthnCredentials,
  });
  console.log('ok master-user-mfa-registration');

  return {
    webAuthnCredentials: registration.webAuthnCredentials,
    recoveryCodes: registration.recoveryCodes,
    totpSecret: registration.totpSecret,
  };
}

// registerRequiredMFAProfile enrolls all MFA methods for a browser smoke user.
async function registerRequiredMFAProfile(browser, options) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);

  if (options.importWebAuthnCredentials) {
    await importVirtualAuthenticatorCredentials(authenticator, options.importWebAuthnCredentials);
  }

  let recoveryCodes = [];
  let totpSecret = '';
  const registration = await withPageState(page, options.label, async () =>
    withCallbackServer(options.label, async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(
        edgeA,
        mfaClient.id,
        redirectURI,
        'openid profile email',
        options.authorizeOverrides || {},
      ));
      await submitPasswordLogin(page, options.user, password);
      totpSecret = await completeTOTPRegistration(page);
      if (options.totpOKName) {
        console.log(`ok ${options.totpOKName}`);
      }

      if (options.webAuthnRegistrationBase) {
        const registrationURL = new URL(page.url());
        const registrationBase = new URL(options.webAuthnRegistrationBase);
        registrationURL.protocol = registrationBase.protocol;
        registrationURL.host = registrationBase.host;
        await page.goto(registrationURL.toString());
      }

      await completeWebAuthnRegistration(page, {
        assertHeavyCookie: options.assertHeavyWebAuthnCookie === true,
      });
      if (options.webAuthnOKName) {
        console.log(`ok ${options.webAuthnOKName}`);
      }

      recoveryCodes = await completeRecoveryRegistration(page);
      if (/\/login\/mfa|\/login\/totp/.test(page.url())) {
        await completeTOTPLogin(page, totpSecret);
      }

      return callbackPromise;
    }));
  assert.ok(registration.code, `${options.label} resumed the OIDC flow`);
  assert.ok(totpSecret, `${options.label} generated a TOTP secret`);
  assert.ok(recoveryCodes.length > 0, `${options.label} generated recovery codes`);

  const webAuthnCredentials = await exportVirtualAuthenticatorCredentials(authenticator);
  await context.close();

  return {
    webAuthnCredentials,
    recoveryCodes,
    totpSecret,
  };
}

async function runTOTPLogin(browser, client, user, secret, label, okName) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  const callback = await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(edgeA, client.id, redirectURI, 'openid profile email'));
    await submitPasswordLogin(page, user, password);
    await completeTOTPLogin(page, secret);

    return callbackPromise;
  }));
  assert.ok(callback.code, `${label} completed the OIDC flow`);
  console.log(`ok ${okName}`);
  await context.close();

  return callback;
}

// runMasterUserTOTPLogin completes a formatted login with the master's TOTP code and requires the ID token to name the
// target.
async function runMasterUserTOTPLogin(browser, client, secret, okName) {
  const callback = await runTOTPLogin(
    browser,
    client,
    masterUserLogin,
    secret,
    'Master-User TOTP login',
    okName,
  );

  await assertIssuedUsername(client, callback, 'Master-User TOTP login', mfaUsername, masterUserLogin);
}

async function runDelayedResponseTOTPFailure(browser, user, secret, label, okName) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await page.goto(buildAuthorizeURL(edgeA, delayedMFAClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, user, `${password}-wrong`);
      const response = await completeDelayedResponseTOTPFailure(page, secret);
      assert.equal(response.status(), 401, `${label} must terminate with HTTP 401`);
      assert.doesNotMatch(page.url(), /callback/, `${label} must not publish an authorization code`);
    }));

  console.log(`ok ${okName}`);
  await context.close();
}

// runMasterUserWithoutMFAAllowed proves that a master without factors opens the target account on a client that does not
// require MFA, and that the ID token names the target.
async function runMasterUserWithoutMFAAllowed(browser, client, okName) {
  await runPasswordOnlyLogin(browser, {
    client,
    user: masterUserWithoutMFALogin,
    label: 'Master-User without MFA login',
    okName,
    expectedUsername: mfaUsername,
    forbiddenUsername: masterUserWithoutMFALogin,
  });
}

// runPasswordOnlyLogin completes an OIDC flow with the password alone, so the account proving the login has no second
// factor, and requires the ID token to name options.expectedUsername. It returns the token response.
async function runPasswordOnlyLogin(browser, options) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  try {
    const callback = await withPageState(page, options.label, async () =>
      withCallbackServer(options.label, async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, options.client.id, redirectURI, 'openid profile email'));
        await submitPasswordLogin(page, options.user, options.secret || password);

        return callbackPromise;
      }));
    assert.ok(callback.code, `${options.label} completed the OIDC flow`);

    const token = await assertIssuedUsername(
      options.client,
      callback,
      options.label,
      options.expectedUsername,
      options.forbiddenUsername,
    );
    console.log(`ok ${options.okName}`);

    return token;
  } finally {
    await context.close();
  }
}

// assertIssuedUsername exchanges the authorization code of callback and requires the ID token to name expected and,
// when forbidden is given, never the formatted login. It returns the token response for further checks.
async function assertIssuedUsername(client, callback, label, expected, forbidden) {
  const token = await exchangeCode(edgeAAPI, client, callback.code, callback.redirectURI);
  assert.ok(token.id_token, `${label} returned an ID token`);

  const claims = decodeJWTClaims(token.id_token);
  assert.equal(claims.preferred_username, expected, `${label} must issue the username ${expected}`);
  if (forbidden) {
    assert.notEqual(claims.preferred_username, forbidden, `${label} must not leak the formatted login`);
  }

  return token;
}

// assertUserInfoUsername requires the userinfo answer for accessToken to name expected, so a resource server reading
// the token sees the same account as the ID token.
async function assertUserInfoUsername(accessToken, expected, label) {
  const claims = await fetchJSON(`${edgeAAPI}/oidc/userinfo`, {
    headers: {authorization: `Bearer ${accessToken}`},
  });
  assert.equal(claims.preferred_username, expected, `${label} userinfo must name ${expected}`);
}

// runMasterUserWithoutMFARejected proves require_mfa clients block master accounts without assurance.
// runMasterUserWithoutMFARejected proves that a master without factors cannot finish a login on a client that requires
// MFA: the required factors are checked on the master, a master-user session cannot enroll one, so the login ends
// with the unavailable-method page, never reaches the callback, and offers no enrollment of the target.
async function runMasterUserWithoutMFARejected(browser, client, okName) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, 'Master-User without MFA require_mfa rejection', async () =>
    withCallbackServer('Master-User without MFA require_mfa rejection', async (redirectURI) => {
      await page.goto(buildAuthorizeURL(edgeA, client.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, masterUserWithoutMFALogin, password);
      await expectPageText(page, /Authentication method unavailable/);
      await page.waitForLoadState('networkidle');
      assert.doesNotMatch(page.url(), /\/callback/, 'a master without MFA must not finish a require_mfa login');
      assert.equal(await page.locator('a[href*="/register"], form[action*="/register"]').count(), 0,
        'a master-user session must not be offered an enrollment of the target');
    }));

  console.log(`ok ${okName}`);
  await context.close();
}

// runMasterUserBoundaryChecks covers the master-user rules beyond the MFA logins: the master proves the login with its
// own password and its own second factor, the issued tokens name the target on every OIDC surface, and the login
// surfaces that must not impersonate (passwordless and the self-service portal) refuse a formatted name the same way
// they refuse a wrong password. profile carries the target's own factors to prove that they never satisfy a master
// login, the master's TOTP secret, and the security keys of both accounts.
async function runMasterUserBoundaryChecks(browser, profile) {
  await runMasterUserPasswordChecks(browser);
  await runMasterUserForeignFactorChecks(browser, profile);
  await runMasterUserRefusedSurfaces(browser, profile);
}

// runMasterUserPasswordChecks proves that only the master's own password opens a formatted login and that every OIDC
// surface then names the target. The master's own login must stay the first touch of masterOwnSecretUsername: the
// in-memory test backend keeps the first password it sees, so a formatted login first would create the master with
// the target's password.
async function runMasterUserPasswordChecks(browser) {
  await runPasswordLoginFailure(browser, {
    user: masterUserWithoutMFALogin,
    label: 'Master-User wrong password',
    okName: 'oidc-master-user-wrong-password-rejected',
  });
  await runPasswordOnlyLogin(browser, {
    client: browserClient,
    user: masterOwnSecretUsername,
    secret: masterOwnSecretPassword,
    label: 'Master-User own account login',
    okName: 'oidc-master-user-own-account-login',
    expectedUsername: masterOwnSecretUsername,
  });
  await runPasswordLoginFailure(browser, {
    user: masterOwnSecretLogin,
    secret: password,
    label: 'Master-User login with the target password',
    okName: 'oidc-master-user-target-password-rejected',
  });
  await runPasswordLoginFailure(browser, {
    user: mfaUsername,
    secret: masterOwnSecretPassword,
    label: 'target login with the master password',
    okName: 'oidc-master-user-password-on-target-rejected',
  });
  const token = await runPasswordOnlyLogin(browser, {
    client: browserClient,
    user: masterOwnSecretLogin,
    secret: masterOwnSecretPassword,
    label: 'Master-User login with the master password',
    okName: 'oidc-master-user-master-password-login',
    expectedUsername: mfaUsername,
    forbiddenUsername: masterOwnSecretLogin,
  });
  await assertUserInfoUsername(token.access_token, mfaUsername, 'Master-User login');
  console.log('ok oidc-master-user-userinfo-target');

  const device = await completeDeviceCodeLogin(browser, masterOwnSecretLogin, masterOwnSecretPassword);
  assert.equal(decodeJWTClaims(device.token.id_token).preferred_username, mfaUsername,
    'Master-User device-code ID token must name the target');
  await assertUserInfoUsername(device.token.access_token, mfaUsername, 'Master-User device-code login');
  console.log('ok oidc-device-code-master-user-login');
}

// runMasterUserForeignFactorChecks proves that the target's own second factors never satisfy the challenge of a
// formatted login, which belongs to the master. The target's first recovery code is the one runRecoveryCodeMatrix
// logs in with right after, which proves that the code was real and stayed unused.
async function runMasterUserForeignFactorChecks(browser, profile) {
  resetFixtureCodeBudgets();
  await runInvalidTOTPCode(browser, {
    user: masterUserLogin,
    code: totp(profile.targetTOTPSecret, Math.floor(Date.now() / 30000)),
    label: 'Master-User login with the target TOTP code',
    okName: 'oidc-master-user-target-totp-rejected',
  });
  await runInvalidRecoveryCode(browser, {
    user: masterUserLogin,
    code: profile.targetRecoveryCodes[0],
    label: 'Master-User login with a target recovery code',
    okName: 'oidc-master-user-target-recovery-code-rejected',
  });
  await runWebAuthnMissingCredential(browser, {
    user: masterUserLogin,
    credentials: profile.targetWebAuthnCredentials,
    label: 'Master-User login with the target security key',
    okName: 'oidc-master-user-target-webauthn-not-offered',
  });
  resetFixtureCodeBudgets();
}

// runMasterUserRefusedSurfaces proves that passwordless and the self-service portal refuse impersonation, and that
// the master still manages its own factors on the portal. The two passwordless starts spend two of the five per-IP
// starts; see runMFASelfServicePasswordlessLogin for the refill.
async function runMasterUserRefusedSurfaces(browser, profile) {
  await runPasswordlessMasterUserRefused(browser, profile.webAuthnCredentials, {
    start: (redirectURI) => buildAuthorizeURL(edgeA, passwordlessClient.id, redirectURI, 'openid profile email'),
    label: 'Master-User passwordless login',
    okName: 'oidc-passwordless-master-user-refused',
  });
  for (const login of [masterUserLogin, masterUserWithoutMFALogin]) {
    await runSelfServiceMasterUserLoginRefused(browser, login);
  }
  console.log('ok mfa-self-service-master-user-login-refused');
  await runSelfServiceMasterUserSessionRefused(browser);
  await runPasswordlessMasterUserRefused(browser, profile.webAuthnCredentials, {
    start: () => `${edgeA}/mfa/register/home/en`,
    label: 'self-service Master-User passwordless login',
    okName: 'mfa-self-service-master-user-passwordless-refused',
  });
  await runSelfServiceMasterUserOwnAccount(browser, profile.masterTOTPSecret);
}

// runPasswordlessMasterUserRefused proves that a formatted master-user name gets no passwordless login. The start runs
// as a decoy: the offered credentials match none of the keys of the master or the target, the key never answers the
// ceremony, and no session or code follows. options.start returns the URL that opens the login page.
async function runPasswordlessMasterUserRefused(browser, webAuthnCredentials, options) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    const authenticator = await installVirtualAuthenticator(page);
    await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);
    const ownedIDs = new Set((await readVirtualAuthenticatorCredentials(authenticator))
      .map((credential) => normalizeCredentialID(credential.credentialId)));
    const finishRequests = recordWebAuthnFinishRequests(page);

    await withPageState(page, options.label, async () =>
      withPassiveCallbackServer(async (redirectURI) => {
        await page.goto(options.start(redirectURI));
        await page.waitForURL(/\/login/, {timeout: 15000});
        await startPasswordlessLogin(page, masterUserLogin);

        const begin = await expectPasswordlessCeremonyUnanswered(page, finishRequests, options.label);
        const offered = (begin.options.publicKey.allowCredentials || [])
          .map((entry) => normalizeCredentialID(entry.id));
        assert.ok(offered.length > 0, `${options.label} must offer decoy credentials`);
        assert.ok(offered.every((id) => !ownedIDs.has(id)), `${options.label} must not offer a real credential`);
      }));
    console.log(`ok ${options.okName}`);
  } finally {
    await context.close();
  }
}

// recordWebAuthnFinishRequests collects the URLs of every WebAuthn login finish POST the page sends.
function recordWebAuthnFinishRequests(page) {
  const finishRequests = [];
  page.on('request', (request) => {
    if (request.method() === 'POST' && new URL(request.url()).pathname.startsWith('/login/webauthn/finish')) {
      finishRequests.push(request.url());
    }
  });

  return finishRequests;
}

// expectPasswordlessCeremonyUnanswered starts the security-key ceremony of a passwordless login page, requires a
// regular begin answer, and proves that the key never answers: the page shows its error, stays on the security-key
// page, and no finish request leaves it. It returns the begin answer.
async function expectPasswordlessCeremonyUnanswered(page, finishRequests, label) {
  const [begin] = await Promise.all([
    page.waitForResponse((response) => new URL(response.url()).pathname.startsWith('/login/webauthn/begin'),
      {timeout: 15000}),
    page.click('#login-button'),
  ]);
  assert.equal(begin.status(), 200, `${label} begin must look like any other passwordless begin`);
  const options = await begin.json();

  await page.waitForSelector('#webauthn-error:not(.hidden)', {timeout: 15000});
  assert.match(page.url(), /\/login\/webauthn/, `${label} stays on the security-key page`);
  assert.deepStrictEqual(finishRequests, [], `${label} must not answer the ceremony`);

  return options;
}

// normalizeCredentialID maps a standard or URL-safe base64 credential ID to unpadded base64url for comparisons.
function normalizeCredentialID(id) {
  return String(id).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// openSelfServiceLogin opens the English portal without a portal session and waits for its login page.
async function openSelfServiceLogin(page) {
  await page.goto(`${edgeA}/mfa/register/home/en`);
  await page.waitForURL(/\/login\/en\?flow=/, {timeout: 15000});
}

// runSelfServiceMasterUserLoginRefused proves that the self-service portal refuses the formatted login with the
// correct master password like a wrong password, and that no portal session follows. For a master without factors
// the refusal is the only barrier, so the closed portal afterwards proves it.
async function runSelfServiceMasterUserLoginRefused(browser, login) {
  const label = `self-service Master-User login ${login}`;
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    await withPageState(page, label, async () => {
      await openSelfServiceLogin(page);
      await submitPasswordLogin(page, login, password);
      await assertInvalidLoginShown(page, label);

      await openSelfServiceLogin(page);
      assert.doesNotMatch(await visiblePageText(page), /2FA Self-Service/, `${label} must not open the portal`);
    });
  } finally {
    await context.close();
  }
}

// runSelfServiceMasterUserSessionRefused proves that an OIDC session of a formatted login cannot reach the portal of
// the target: the session names the target, but the master proved it, so the portal and its protected routes answer
// with the foreign-account page instead of the target's factors.
async function runSelfServiceMasterUserSessionRefused(browser) {
  const label = 'self-service with a Master-User OIDC session';
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    await withPageState(page, label, async () =>
      withCallbackServer(label, async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
        await submitPasswordLogin(page, masterOwnSecretLogin, masterOwnSecretPassword);
        await callbackPromise;

        for (const pathName of ['/mfa/register/home/en', '/mfa/webauthn/devices/en']) {
          const response = await page.goto(`${edgeA}${pathName}`);
          assert.equal(response.status(), 403, `${label} ${pathName} must be refused`);
          await expectPageText(page, /Self-Service Not Available/);
          assert.equal(await page.locator('a[href*="/register"], [hx-delete], [hx-post]').count(), 0,
            `${label} ${pathName} must not render any factor control`);
        }

        return {};
      }));
    console.log('ok mfa-self-service-master-user-session-refused');
  } finally {
    await context.close();
  }
}

// runSelfServiceMasterUserOwnAccount proves that a master account manages its own second factors on the portal: its
// plain login with its own TOTP code opens the portal.
async function runSelfServiceMasterUserOwnAccount(browser, masterTOTPSecret) {
  const label = 'self-service Master-User own account';
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    await withPageState(page, label, async () => {
      await openSelfServiceLogin(page);
      await submitPasswordLogin(page, masterUsername, password);
      await completeTOTPStepUp(page, masterTOTPSecret, /\/mfa\/register\/home\/en$/);
      await expectPageText(page, /2FA Self-Service/);
    });
    console.log('ok mfa-self-service-master-user-own-account');
  } finally {
    await context.close();
  }
}

async function runWebAuthnLogin(browser, client, user, webAuthnCredentials, label, okName) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  const callback = await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(edgeA, client.id, redirectURI, 'openid profile email'));
    await submitPasswordLogin(page, user, password);
    await completeWebAuthnLogin(page, edgeA);

    return callbackPromise;
  }));
  assert.ok(callback.code, `${label} completed the OIDC flow`);
  console.log(`ok ${okName}`);

  const updatedCredentials = await exportVirtualAuthenticatorCredentials(authenticator);
  await context.close();

  return {
    callback,
    webAuthnCredentials: updatedCredentials,
  };
}

// runMasterUserWebAuthnLogin completes a formatted login with the master's security key, requires the ID token to name
// the target, and returns the exported keys with their advanced sign counters.
async function runMasterUserWebAuthnLogin(browser, client, webAuthnCredentials, okName) {
  const login = await runWebAuthnLogin(browser, client, masterUserLogin, webAuthnCredentials, 'Master-User WebAuthn login', okName);

  await assertIssuedUsername(client, login.callback, 'Master-User WebAuthn login', mfaUsername, masterUserLogin);

  return login.webAuthnCredentials;
}

async function runNegativeMFAChecks(browser, webAuthnCredentials) {
  await runWebAuthnMissingCredential(browser);
  await runWebAuthnTamperedAssertion(browser, webAuthnCredentials);
  await runWebAuthnWrongChallenge(browser, webAuthnCredentials);
  await runWebAuthnWrongOrigin(browser, webAuthnCredentials);
  await runWebAuthnUnknownCredential(browser, webAuthnCredentials);
  await runInvalidTOTPCode(browser);
}

// runWebAuthnMissingCredential proves that a security key holding none of the offered credentials cannot finish the
// WebAuthn challenge. By default the key is empty; options.credentials loads keys of another account into it.
async function runWebAuthnMissingCredential(browser, options = {}) {
  const label = options.label || 'missing WebAuthn credential check';
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  if (options.credentials) {
    await importVirtualAuthenticatorCredentials(authenticator, options.credentials);
  }

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await startMFAChallenge(page, redirectURI, {user: options.user});
      if (!/\/login\/webauthn/.test(page.url())) {
        await selectMFAChallenge(page, 'webauthn');
      }

      await page.click('#login-button');
      await page.waitForSelector('#webauthn-error:not(.hidden)', {timeout: 15000});
      await expectWebAuthnError(page, /credential|not allowed|timed out|unknown/i);
      assert.doesNotMatch(page.url(), /callback/, `${label} must not publish an authorization code`);
    }));

  console.log(`ok ${options.okName || 'oidc-webauthn-missing-credential'}`);
  await context.close();
}

async function runWebAuthnTamperedAssertion(browser, webAuthnCredentials) {
  await runWebAuthnTamperCase(
    browser,
    webAuthnCredentials,
    'tampered WebAuthn assertion check',
    'oidc-webauthn-tampered-assertion',
    (body) => {
      body.response = body.response || {};
      body.response.signature = tamperBase64URLValue(body.response.signature);
    },
  );
}

async function runWebAuthnWrongChallenge(browser, webAuthnCredentials) {
  await runWebAuthnTamperCase(
    browser,
    webAuthnCredentials,
    'wrong WebAuthn challenge check',
    'oidc-webauthn-wrong-challenge',
    (body) => mutateWebAuthnClientData(body, (clientData) => {
      clientData.challenge = base64URL(crypto.randomBytes(32));
    }),
  );
}

async function runWebAuthnWrongOrigin(browser, webAuthnCredentials) {
  await runWebAuthnTamperCase(
    browser,
    webAuthnCredentials,
    'wrong WebAuthn origin check',
    'oidc-webauthn-wrong-origin',
    (body) => mutateWebAuthnClientData(body, (clientData) => {
      clientData.origin = 'https://evil.example.test';
    }),
  );
}

async function runWebAuthnUnknownCredential(browser, webAuthnCredentials) {
  await runWebAuthnTamperCase(
    browser,
    webAuthnCredentials,
    'unknown WebAuthn credential check',
    'oidc-webauthn-unknown-credential',
    (body) => {
      const credentialID = base64URL(crypto.randomBytes(32));
      body.id = credentialID;
      body.rawId = credentialID;
    },
  );
}

async function runWebAuthnTamperCase(browser, webAuthnCredentials, label, okName, mutateBody) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await startMFAChallenge(page, redirectURI);
      if (!/\/login\/webauthn/.test(page.url())) {
        await selectMFAChallenge(page, 'webauthn');
      }

      await page.route(webAuthnLoginFinishRoute, async (route) => {
        const request = route.request();
        const body = JSON.parse(request.postData() || '{}');
        mutateBody(body);

        await route.continue({
          headers: {
            ...request.headers(),
            'content-type': 'application/json',
          },
          postData: JSON.stringify(body),
        });
      });

      const finishResponsePromise = page.waitForResponse((response) =>
        response.url().includes('/login/webauthn/finish') && response.request().method() === 'POST',
      {timeout: 15000});
      await page.click('#login-button');
      const finishResponse = await finishResponsePromise;

      assert.equal(finishResponse.status(), 400, `${okName} must fail closed`);
      await page.waitForSelector('#webauthn-error:not(.hidden)', {timeout: 15000});
      await expectWebAuthnRejected(page);
    }));

  console.log(`ok ${okName}`);
  await context.close();
}

async function runWebAuthnAssertionReplay(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  let capturedBody = '';
  let capturedCSRF = '';
  const callback = await withPageState(page, 'WebAuthn replay setup', async () =>
    withCallbackServer('WebAuthn replay setup', async (redirectURI, callbackPromise) => {
      await startMFAChallenge(page, redirectURI);
      if (!/\/login\/webauthn/.test(page.url())) {
        await selectMFAChallenge(page, 'webauthn');
      }

      await page.route(webAuthnLoginFinishRoute, async (route) => {
        const request = route.request();
        const headers = request.headers();
        capturedBody = request.postData() || '';
        capturedCSRF = headers['x-csrf-token'] || headers['X-CSRF-Token'] || '';

        await route.continue();
      });

      await completeWebAuthnLogin(page, edgeA);

      return callbackPromise;
    }));

  assert.ok(callback.code, 'WebAuthn replay setup must complete the first login');
  assert.ok(capturedBody, 'WebAuthn replay setup captured an assertion body');
  await page.goto(`${edgeA}/login`);
  const replay = await page.evaluate(async ({body, csrf}) => {
    const response = await fetch('/login/webauthn/finish', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-csrf-token': csrf,
      },
      body,
    });

    return {status: response.status, text: await response.text()};
  }, {body: capturedBody, csrf: capturedCSRF});

  assert.equal(replay.status, 409,
    `replayed WebAuthn assertion without its consumed flow ticket must fail closed: ${replay.text}`);
  console.log('ok oidc-webauthn-replay-assertion');

  const updatedCredentials = await exportVirtualAuthenticatorCredentials(authenticator);
  await context.close();

  return updatedCredentials;
}

async function runWebAuthnSignCountRollback(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  await withPageState(page, 'WebAuthn sign-count rollback check', async () =>
    withCallbackServer('WebAuthn sign-count rollback check', async (redirectURI) => {
      await startMFAChallenge(page, redirectURI);
      if (!/\/login\/webauthn/.test(page.url())) {
        await selectMFAChallenge(page, 'webauthn');
      }

      const finishResponsePromise = page.waitForResponse((response) =>
        response.url().includes('/login/webauthn/finish') && response.request().method() === 'POST',
      {timeout: 15000});
      await page.click('#login-button');
      const finishResponse = await finishResponsePromise;

      assert.equal(finishResponse.status(), 400, 'stale WebAuthn sign count must fail closed');
      await page.waitForSelector('#webauthn-error:not(.hidden)', {timeout: 15000});
      await expectWebAuthnRejected(page);
    }));

  console.log('ok oidc-webauthn-sign-count-rollback');
  await context.close();
}

// runInvalidTOTPCode proves that a TOTP code the challenged account does not own renders the TOTP page again. The
// default code is malformed; options.code submits a well-formed code of another account.
async function runInvalidTOTPCode(browser, options = {}) {
  const label = options.label || 'invalid TOTP code check';
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await startMFAChallenge(page, redirectURI, {user: options.user});
      if (!/\/login\/totp/.test(page.url())) {
        await selectMFAChallenge(page, 'totp');
      }

      const responsePromise = page.waitForResponse((response) =>
        response.url().includes('/login/totp') && response.request().method() === 'POST',
      {timeout: 15000});
      await page.fill('input[name="code"]', options.code || '0000000000000000');
      await page.click('button[type="submit"]');
      const response = await responsePromise;

      assert.equal(response.status(), 200, 'invalid TOTP must render the verification page again');
      await expectPageText(page, /Invalid OTP code/);
    }));

  console.log(`ok ${options.okName || 'oidc-totp-invalid-code'}`);
  await context.close();
}

// runInvalidRecoveryCode verifies that a recovery code the challenged account does not own never advances the active
// MFA flow. The default code is malformed; options.code submits a real code of another account.
async function runInvalidRecoveryCode(browser, options = {}) {
  const client = options.client || mfaClient;
  const user = options.user || mfaUsername;
  const okName = options.okName || 'oidc-recovery-invalid-code';
  const label = options.label || 'invalid recovery code check';
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await startMFAChallenge(page, redirectURI, {client, user});
      if (!/\/login\/recovery/.test(page.url())) {
        await selectMFAChallenge(page, 'recovery');
      }

      const responsePromise = page.waitForResponse((response) =>
        response.url().includes('/login/recovery') && response.request().method() === 'POST',
      {timeout: 15000});
      await page.fill('input[name="code"]', options.code || 'not-a-valid-recovery-code');
      await page.click('button[type="submit"]');
      const response = await responsePromise;

      assert.equal(response.status(), 200, 'invalid recovery code must render the verification page again');
      await expectPageText(page, /Invalid recovery code/);
    }));

  console.log(`ok ${okName}`);
  await context.close();
}

// runRecoveryCodeMatrix covers normal and delayed recovery-code logins for one principal.
async function runRecoveryCodeMatrix(browser, profile) {
  resetFixtureCodeBudgets();
  assertRecoveryCodes(profile.label, profile.codes, 3);
  await runInvalidRecoveryCode(browser, {
    user: profile.login,
    client: mfaClient,
    label: `${profile.label} invalid recovery code`,
    okName: profile.normalInvalidOK,
  });
  await runRecoveryCodeLogin(browser, {
    user: profile.login,
    client: mfaClient,
    code: profile.codes[0],
    label: `${profile.label} login`,
    okName: profile.normalLoginOK,
    expectedPreferredUsername: profile.expectedPreferredUsername,
    forbiddenPreferredUsername: profile.forbiddenPreferredUsername,
  });
  await runInvalidRecoveryCode(browser, {
    user: profile.login,
    client: delayedMFAClient,
    label: `delayed-response ${profile.label} invalid recovery code`,
    okName: profile.delayedInvalidOK,
  });
  await runRecoveryCodeLogin(browser, {
    user: profile.login,
    client: delayedMFAClient,
    code: profile.codes[1],
    label: `delayed-response ${profile.label} login`,
    okName: profile.delayedLoginOK,
    expectedPreferredUsername: profile.expectedPreferredUsername,
    forbiddenPreferredUsername: profile.forbiddenPreferredUsername,
  });
  await runDelayedResponseRecoveryFailure(browser, {
    user: profile.login,
    code: profile.codes[2],
    label: `delayed-response ${profile.label} wrong password`,
    okName: profile.delayedWrongPasswordOK,
  });
  await runRecoveryCodeReuseRejected(browser, {
    user: profile.login,
    code: profile.codes[0],
    label: `${profile.label} recovery-code reuse check`,
    okName: profile.reuseOK,
  });
}

// runMFACodeBudgetExhaustion proves new challenges and switching code methods cannot reset the identity budget.
async function runMFACodeBudgetExhaustion(browser) {
  resetFixtureCodeBudgets();
  for (let attempt = 1; attempt <= 10; attempt++) {
    await runInvalidRecoveryCode(browser, {
      user: mfaUsername,
      okName: `mfa-budget-recovery-attempt-${attempt}`,
    });
  }

  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  try {
    await withPageState(page, 'MFA shared code budget', async () =>
      withCallbackServer('MFA shared code budget', async (redirectURI) => {
        await startMFAChallenge(page, redirectURI, {user: mfaUsername});
        if (!/\/login\/totp/.test(page.url())) {
          await selectMFAChallenge(page, 'totp');
        }
        const pendingResponse = page.waitForResponse((response) =>
          response.url().includes('/login/totp') && response.request().method() === 'POST');
        await page.fill('input[name="code"]', '000000');
        await page.click('button[type="submit"]');
        const response = await pendingResponse;
        assert.equal(response.status(), 429, 'TOTP must share the exhausted recovery identity budget');
        assert.equal(response.headers()['retry-after'], '300');
      }));
    console.log('ok mfa-code-budget-shared-across-challenges-and-methods');
  } finally {
    await context.close();
    resetFixtureCodeBudgets();
  }
}

// assertRecoveryCodes validates that a registration produced enough unique one-time codes for the matrix.
function assertRecoveryCodes(label, codes, minCount) {
  assert.ok(Array.isArray(codes), `${label} recovery codes must be an array`);
  assert.ok(codes.length >= minCount, `${label} needs at least ${minCount} recovery codes`);
  assert.equal(new Set(codes).size, codes.length, `${label} recovery codes must be unique`);
}

// runRecoveryCodeLogin completes an OIDC flow by submitting one valid recovery code.
async function runRecoveryCodeLogin(browser, options) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const label = options.label || 'recovery-code login';
  const client = options.client || mfaClient;

  const callback = await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeA, client.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, options.user, password);
      await completeRecoveryLogin(page, options.code);

      return callbackPromise;
    }));
  assert.ok(callback.code, `${label} completed the OIDC flow`);

  if (options.expectedPreferredUsername) {
    await assertIssuedUsername(
      client,
      callback,
      label,
      options.expectedPreferredUsername,
      options.forbiddenPreferredUsername,
    );
  }

  console.log(`ok ${options.okName}`);
  await context.close();

  return callback;
}

// runDelayedResponseRecoveryFailure proves that delayed_response defers primary auth failure until after recovery MFA.
async function runDelayedResponseRecoveryFailure(browser, options) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await withPageState(page, options.label, async () =>
    withCallbackServer(options.label, async (redirectURI) => {
      await page.goto(buildAuthorizeURL(edgeA, delayedMFAClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, options.user, `${password}-wrong`);
      const response = await completeRecoveryLogin(page, options.code, {expectCallback: false});
      assert.equal(response.status(), 401, `${options.label} must terminate with HTTP 401`);
      assert.match(page.url(), /\/login/, `${options.label} must return to the login flow`);
      assert.doesNotMatch(page.url(), /callback/, `${options.label} must not publish an authorization code`);
    }));

  console.log(`ok ${options.okName}`);
  await context.close();
}

// runRecoveryCodeReuseRejected verifies one-time recovery-code semantics for the selected principal.
async function runRecoveryCodeReuseRejected(browser, options) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const label = options.label || 'recovery-code reuse check';
  const okName = options.okName || 'oidc-recovery-code-reuse-rejected';

  await withPageState(page, label, async () =>
    withCallbackServer(label, async (redirectURI) => {
      await startMFAChallenge(page, redirectURI, {user: options.user});
      if (!/\/login\/recovery/.test(page.url())) {
        await selectMFAChallenge(page, 'recovery');
      }

      const responsePromise = page.waitForResponse((response) =>
        response.url().includes('/login/recovery') && response.request().method() === 'POST',
      {timeout: 15000});
      await page.fill('input[name="code"]', options.code);
      await page.click('button[type="submit"]');
      const response = await responsePromise;

      assert.equal(response.status(), 200, 'reused recovery code must render the verification page again');
      await expectPageText(page, /Invalid recovery code/);
    }));

  console.log(`ok ${okName}`);
  await context.close();
}

// startMFAChallenge opens an OIDC flow and stops once the selected principal reaches an MFA choice.
async function startMFAChallenge(page, redirectURI, options = {}) {
  const client = options.client || mfaClient;
  const user = options.user || mfaUsername;
  const secret = options.password || password;

  await page.goto(buildAuthorizeURL(edgeA, client.id, redirectURI, 'openid profile email'));
  await submitPasswordLogin(page, user, secret);
  await page.waitForURL(/\/login\/webauthn|\/login\/mfa|\/login\/totp|\/login\/recovery/, {timeout: 15000});
}

// selectMFAChallenge follows the server-rendered, flow-bound challenge target.
// Direct navigation would discard the opaque typed step-up ticket.
async function selectMFAChallenge(page, method) {
  const targetPath = `/login/${method}`;
  if (new URL(page.url()).pathname.includes(targetPath)) {
    return;
  }

  assert.match(new URL(page.url()).pathname, /\/login\/mfa/, `MFA selection page missing for ${method}`);
  const link = page.locator(`a[href*="${targetPath}"]`).first();
  if (await link.count()) {
    await link.click();
  } else {
    const form = page.locator(`form[action*="${targetPath}"]`).first();
    assert.equal(await form.count(), 1, `flow-bound MFA target missing for ${method}`);
    await form.locator('button[type="submit"]').click();
  }

  await page.waitForURL(new RegExp(targetPath), {timeout: 15000});
}

async function issueAuthorizationCode(browser, client, user, options = {}) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const scope = options.scope || 'openid profile email';
  const authOptions = options.authOptions || {};

  try {
    const callback = await withPageState(page, `authorization-code issue for ${user}`, async () =>
      withCallbackServer(`authorization-code issue for ${user}`, async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, client.id, redirectURI, scope, authOptions));
        await submitPasswordLogin(page, user, password);

        return callbackPromise;
      }));

    assert.ok(callback.code, `authorization-code issue for ${user} must return a code`);

    return callback;
  } finally {
    await context.close();
  }
}

async function issueRefreshToken(browser, user) {
  const code = await issueAuthorizationCode(browser, browserClient, user, {
    scope: 'openid profile email offline_access',
  });
  const token = await exchangeCode(edgeAAPI, browserClient, code.code, code.redirectURI);

  assert.ok(token.refresh_token, `refresh-token setup for ${user} must return a refresh token`);

  return token;
}

async function issueRefreshTokenWithSession(browser, user) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  try {
    const callback = await withPageState(page, `refresh-token session for ${user}`, async () =>
      withCallbackServer(`refresh-token session for ${user}`, async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(
          edgeA,
          browserClient.id,
          redirectURI,
          'openid profile email offline_access',
        ));
        await submitPasswordLogin(page, user, password);

        return callbackPromise;
      }));
    const token = await exchangeCode(edgeAAPI, browserClient, callback.code, callback.redirectURI);
    assert.ok(token.refresh_token, `refresh-token session for ${user} must return a refresh token`);

    return {context, page, token};
  } catch (error) {
    await context.close();
    throw error;
  }
}

async function runMultiEdgeContinuity(browser) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  await installVirtualAuthenticator(page);

  const callback = await withPageState(page, 'multi-edge OIDC continuity', async () =>
    withCallbackServer('multi-edge OIDC continuity', async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(edgeA, browserClient.id, redirectURI, 'openid profile email'));
    await page.waitForSelector('input[name="username"]');

    const edgeBLoginURL = page.url().replace(edgeA, edgeB);
    await page.goto(edgeBLoginURL);
    await submitPasswordLogin(page, `${username}.continuity`, password);

    return callbackPromise;
  }));
  assert.ok(callback.code, 'flow that started on edge-a completed on edge-b');
  console.log('ok multi-edge-oidc-continuity');

  await context.close();
}

async function runMultiEdgeWebAuthnContinuity(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();
  const authenticator = await installVirtualAuthenticator(page);
  await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

  const callback = await withPageState(page, 'multi-edge WebAuthn continuity', async () =>
    withCallbackServer('multi-edge WebAuthn continuity', async (redirectURI, callbackPromise) => {
    await page.goto(buildAuthorizeURL(
      edgeA,
      mfaClient.id,
      redirectURI,
      'openid profile email',
      heavyOIDCAuthorizeOverrides(),
    ));
    await submitPasswordLogin(page, mfaUsername, password);
    await page.waitForURL(/\/login\/webauthn|\/login\/mfa/, {timeout: 15000});

    const edgeBMFALoginURL = page.url().replace(edgeA, edgeB);
    await page.goto(edgeBMFALoginURL);
    await completeWebAuthnLogin(page, edgeB);

    return callbackPromise;
  }));
  assert.ok(callback.code, 'WebAuthn flow that started on edge-a completed on edge-b');
  console.log('ok multi-edge-webauthn-continuity');
  console.log('ok oidc-heavy-webauthn-login-both-edges');

  await context.close();
}

// ManagedClientAPI calls the client API of one edge as the synthetic operator.
class ManagedClientAPI {
  constructor(base, token) {
    this.base = base;
    this.token = token;
  }

  // open returns the API of both edges with one token of the operator, which edge-a issues for scope.
  static async open(scope = 'nauthilus:config_write') {
    const granted = await postFormResponse(`${edgeAAPI}/oidc/token`, {
      grant_type: 'client_credentials', scope,
    }, {headers: {authorization: basicAuthorization(configOperator.id, configOperator.secret)}});

    assert.equal(granted.status, 200, `the config operator received no token: ${granted.text}`);

    return [new ManagedClientAPI(edgeAAPI, granted.payload.access_token),
      new ManagedClientAPI(edgeBAPI, granted.payload.access_token)];
  }

  // send performs one request and returns the status, the parsed body and the entity tag.
  async send(method, pathName, options = {}) {
    const headers = {authorization: `Bearer ${this.token}`};
    if (options.body !== undefined) {
      headers['content-type'] = 'application/json';
    }

    if (options.ifMatch) {
      headers['if-match'] = options.ifMatch;
    }

    const response = await hostAwareFetch(`${this.base}${managedClientsPath}${pathName}`, {
      method, headers, body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    const text = await response.text();

    return {status: response.status, payload: text === '' ? {} : JSON.parse(text), etag: response.headers.get('etag'), text};
  }

  // create stores a client and fails unless the edge answers 201.
  async create(settings) {
    const created = await this.send('POST', '', {body: settings});

    assert.equal(created.status, 201, `creating ${settings.client_id} failed: ${created.text}`);

    return created;
  }

  // remove deletes a client at its current revision and returns the revision of the store after it.
  async remove(clientID) {
    const deleted = await this.send('DELETE', `/${clientID}`, {ifMatch: '*'});

    assert.equal(deleted.status, 200, `deleting ${clientID} failed: ${deleted.text}`);

    return deleted.payload.revision;
  }
}

function basicAuthorization(id, secret) {
  return `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
}

// managedClientToken sends a token request of a confidential managed client, which authenticates with HTTP
// Basic. A client that names no authentication method may also put its secret into the form.
async function managedClientToken(base, client, fields) {
  return postFormResponse(`${base}/oidc/token`, fields, {
    headers: {authorization: basicAuthorization(client.id, client.secret)},
  });
}

// clientAuthenticates reports whether an edge accepts a secret of a managed client. The request asks for the
// client credentials grant, which the clients it checks do not list: a client that authenticated is told so,
// any other secret is refused as invalid_client before the grant is looked at.
async function clientAuthenticates(base, clientID, secret) {
  const answer = await postFormResponse(`${base}/oidc/token`, {grant_type: 'client_credentials'}, {
    headers: {authorization: basicAuthorization(clientID, secret)},
  });

  if (answer.status === 400 && answer.payload.error === 'unauthorized_client') {
    return true;
  }

  assert.equal(answer.status, 401, `unexpected answer to a client secret: ${answer.text}`);
  assert.equal(answer.payload.error, 'invalid_client', `unexpected answer to a client secret: ${answer.text}`);
  assert.equal(answer.payload.access_token, undefined, 'a managed client received a grant it does not list');

  return false;
}

// runManagedClientFlows proves managed clients on complete instances: a client created through one edge serves
// logins on the other, within the bounds of the file, and ends with everything that was issued to it.
async function runManagedClientFlows(browser) {
  const [apiA, apiB] = await ManagedClientAPI.open();
  // A deleted identifier stays unusable for the grace period, so every run names its clients anew.
  const run = Date.now().toString(36);
  const web = {id: `e2e-managed-web-${run}`};
  const settings = {
    client_id: web.id,
    name: 'Managed E2E application',
    redirect_uris: [defaultRedirectURI()],
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    grant_types: ['authorization_code', 'refresh_token'],
    // Pinned to Basic, so the login proves that the token endpoint refuses a method the client does not name.
    token_endpoint_auth_method: 'client_secret_basic',
  };

  const created = await apiA.create(settings);
  web.secret = created.payload.client_secret;
  assert.ok(web.secret, 'a confidential client created without a secret gets a generated one');

  const token = await runManagedClientLogin(browser, apiB, web, created);
  await runManagedClientIntrospection(token);
  await runManagedClientBounds(apiA, apiB, web, settings, created);
  await runManagedClientSecrets(apiA, apiB, run);
  await runManagedServiceClient(apiA, apiB, run);
  await runManagedDeviceClient(browser, apiA, apiB, run);
  await runManagedNativeClient(browser, apiA, apiB, run);
  await runManagedKeyClient(browser, apiA, apiB, run);
  await runManagedClientDeletion(apiA, apiB, web, settings, token);
}

// introspectedAs returns what an edge tells a file client about a token. The caller authenticates with the one
// method of its configuration: HTTP Basic, or its credentials in the form when postsSecret is set.
async function introspectedAs(base, caller, token, postsSecret = false) {
  const answer = postsSecret
    ? await postFormResponse(`${base}/oidc/introspect`, {token, client_id: caller.id, client_secret: caller.secret})
    : await postFormResponse(`${base}/oidc/introspect`, {token}, {
      headers: {authorization: basicAuthorization(caller.id, caller.secret)},
    });

  assert.equal(answer.status, 200, `${base} refused the introspection request of ${caller.id}: ${answer.text}`);

  return answer.payload;
}

// runManagedClientIntrospection proves the switch of a resource server for managed clients on both edges: the
// file client that has it sees the user token of a managed client, and a file client without it does not.
async function runManagedClientIntrospection(token) {
  for (const base of [edgeAAPI, edgeBAPI]) {
    const seen = await introspectedAs(base, managedResourceServer, token.access_token);

    assert.equal(seen.active, true, `${base} hides the token of a managed client from the resource server with the switch`);
    assert.ok(seen.sub || seen.username, `${base} names no user for an active token`);

    const hidden = await introspectedAs(base, browserClient, token.access_token, true);

    assert.equal(hidden.active, false, `${base} shows the token of a managed client to a client without the switch`);
  }

  console.log('ok managed-client-introspection-by-switch');
}

// clientAssertion returns a private_key_jwt assertion a client signs with its Ed25519 key for the token endpoint.
// Every assertion has an identifier of its own; the server accepts each one once.
// Both edges serve the issuer of edge-a, so the token endpoint has one name on both.
function clientAssertion(clientID, privateKey) {
  const now = Math.floor(Date.now() / 1000);
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const signed = `${encode({alg: 'EdDSA', typ: 'JWT'})}.${encode({
    iss: clientID, sub: clientID, aud: `${edgeA}/oidc/token`, iat: now, exp: now + 60, jti: crypto.randomUUID(),
  })}`;

  return `${signed}.${crypto.sign(null, Buffer.from(signed), privateKey).toString('base64url')}`;
}

// keyClientToken sends a token request that authenticates with an assertion.
async function keyClientToken(base, clientID, assertion, fields) {
  return postFormResponse(`${base}/oidc/token`, {
    ...fields, client_id: clientID,
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: assertion,
  });
}

// runManagedKeyClient creates a client that signs in with private_key_jwt on one edge and completes a login on
// the other: the registered key is accepted once per assertion, and neither another key, a replayed assertion,
// a guessed secret nor a request without credentials gets in. The client holds no secret, so the secret
// operation refuses it, and its key field takes a public key and nothing beside it.
async function runManagedKeyClient(browser, apiA, apiB, run) {
  const clientID = `e2e-managed-keyed-${run}`;
  const key = crypto.generateKeyPairSync('ed25519');
  const foreign = crypto.generateKeyPairSync('ed25519');
  const settings = {
    client_id: clientID, name: 'Managed keyed E2E application', token_endpoint_auth_method: 'private_key_jwt',
    client_public_key: key.publicKey.export({type: 'spki', format: 'pem'}), client_public_key_algorithm: 'EdDSA',
    redirect_uris: [defaultRedirectURI()], scopes: ['openid', 'profile'],
  };
  const withPrivateKey = await apiA.send('POST', '', {body: {
    ...settings, client_public_key: settings.client_public_key + key.privateKey.export({type: 'pkcs8', format: 'pem'}),
  }});

  assert.equal(withPrivateKey.status, 422, `a key field that also holds the private key was stored: ${withPrivateKey.text}`);

  const created = await apiA.create(settings);

  assert.equal(created.payload.client_secret, undefined, 'a key based client gets no secret');
  assert.equal(created.payload.has_secret, false, 'a key based client holds no secret');
  assert.equal(created.payload.require_pkce, true, 'a client without a secret must use PKCE');
  assert.equal((await apiB.send('GET', `/${clientID}?min_revision=${created.payload.revision}`)).status, 200);
  assert.equal((await apiA.send('POST', `/${clientID}/secret`)).status, 422, 'a key based client took a secret');

  const verifier = pkceVerifier();
  const context = await newBrowserContext(browser, edgeB);
  const page = await context.newPage();
  const callback = await withPageState(page, 'managed keyed client login', async () =>
    withCallbackServer('managed keyed client login', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeB, clientID, redirectURI, 'openid profile', {
        code_challenge: pkceChallenge(verifier), code_challenge_method: 'S256',
      }));
      await submitPasswordLogin(page, username, password);
      await page.waitForURL(/\/oidc\/consent/, {timeout: 15000});
      await page.click('button[name="submit"][value="allow"]');

      return callbackPromise;
    }));

  await context.close();

  const grant = {
    grant_type: 'authorization_code', code: callback.code, redirect_uri: callback.redirectURI, code_verifier: verifier,
  };
  const refused = await keyClientToken(edgeBAPI, clientID, clientAssertion(clientID, foreign.privateKey), grant);

  assert.equal(refused.status, 401, `an assertion of another key was accepted: ${refused.text}`);

  const withoutKey = await postFormResponse(`${edgeBAPI}/oidc/token`, {...grant, client_id: clientID});

  assert.equal(withoutKey.status, 401, `a key based client got in without an assertion: ${withoutKey.text}`);

  const withSecret = await postFormResponse(`${edgeBAPI}/oidc/token`, grant, {
    headers: {authorization: basicAuthorization(clientID, 'a-guessed-secret-0123456789abcdef0123456789')},
  });

  assert.equal(withSecret.status, 401, `a key based client got in with a secret: ${withSecret.text}`);

  const assertion = clientAssertion(clientID, key.privateKey);
  const exchanged = await keyClientToken(edgeBAPI, clientID, assertion, grant);

  assert.equal(exchanged.status, 200, `the assertion of the registered key was refused: ${exchanged.text}`);
  assert.equal(decodeJWTClaims(exchanged.payload.id_token).aud, clientID, 'the ID token is issued to the key based client');

  const replayed = await keyClientToken(edgeAAPI, clientID, assertion, grant);

  assert.equal(replayed.status, 401, `a replayed assertion was accepted on the other edge: ${replayed.text}`);
  console.log('ok managed-client-private-key-jwt-login');

  const revision = await apiA.remove(clientID);

  assert.equal((await apiB.send('GET', `/${clientID}?min_revision=${revision}`)).status, 404);

  const gone = await keyClientToken(edgeBAPI, clientID, clientAssertion(clientID, key.privateKey), grant);

  assert.equal(gone.status, 401, `a deleted key based client still signs in: ${gone.text}`);
  console.log('ok managed-client-key-ends-with-client');
}

// runManagedClientLogin reads the new client on the other edge at the revision of its creation and completes an
// authorization-code login there.
async function runManagedClientLogin(browser, apiB, web, created) {
  const seen = await apiB.send('GET', `/${web.id}?min_revision=${created.payload.revision}`);

  assert.equal(seen.status, 200, `edge-b does not hold the client created on edge-a: ${seen.text}`);
  assert.equal(seen.etag, created.etag, 'both edges must report the client at one revision');
  assert.equal(seen.payload.client_secret, undefined, 'a read never returns a secret');

  const context = await newBrowserContext(browser, edgeB);
  const page = await context.newPage();
  const callback = await withPageState(page, 'managed client login', async () =>
    withCallbackServer('managed client login', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(edgeB, web.id, redirectURI, 'openid profile email offline_access'));
      await submitPasswordLogin(page, username, password);
      await page.waitForURL(/\/oidc\/consent/, {timeout: 15000});
      assert.match(await page.content(), /Managed E2E application/, 'the consent page names the managed client');
      await page.click('button[name="submit"][value="allow"]');

      return callbackPromise;
    }));

  const posted = await postFormResponse(`${edgeBAPI}/oidc/token`, {
    grant_type: 'authorization_code', code: 'not-a-code', redirect_uri: callback.redirectURI,
    client_id: web.id, client_secret: web.secret,
  });

  assert.equal(posted.status, 401, `a managed client authenticated with a method it does not have: ${posted.text}`);

  const exchanged = await managedClientToken(edgeBAPI, web, {
    grant_type: 'authorization_code', code: callback.code, redirect_uri: callback.redirectURI,
  });

  assert.equal(exchanged.status, 200, `the code of a managed client was refused: ${exchanged.text}`);

  const token = exchanged.payload;
  assert.ok(token.access_token && token.id_token && token.refresh_token, 'a managed client receives its tokens');
  assert.equal(decodeJWTClaims(token.id_token).aud, web.id, 'the ID token is issued to the managed client');
  await context.close();
  console.log('ok managed-client-login-across-edges');

  return token;
}

// runManagedClientBounds covers what the API refuses: a stale revision, a write without one, the identifier of a
// file client and settings outside the bounds of the file. It also shows that a client belongs to one tenant.
async function runManagedClientBounds(apiA, apiB, web, settings, created) {
  const renamed = {...settings, name: 'Managed E2E application, renamed'};
  const replaced = await apiB.send('PUT', `/${web.id}`, {body: renamed, ifMatch: created.etag});

  assert.equal(replaced.status, 200, `a replace at the current revision failed: ${replaced.text}`);

  const stale = await apiA.send('PUT', `/${web.id}?min_revision=${replaced.payload.revision}`, {
    body: settings, ifMatch: created.etag,
  });

  assert.equal(stale.status, 412, `a replace at a stale revision was accepted: ${stale.text}`);
  assert.equal(stale.payload.type, problemType('revision-mismatch'));
  assert.equal((await apiA.send('PUT', `/${web.id}`, {body: settings})).status, 428, 'a replace needs If-Match');
  console.log('ok managed-client-stale-revision-refused');

  const owned = await apiA.send('POST', '', {body: {...settings, client_id: browserClient.id}});

  assert.equal(owned.status, 409, `the identifier of a file client was accepted: ${owned.text}`);
  assert.equal(owned.payload.type, problemType('client-owned'));
  console.log('ok managed-client-file-collision-refused');

  const outside = await apiA.send('POST', '', {body: {
    ...settings,
    client_id: `${web.id}-outside`,
    redirect_uris: ['https://elsewhere.example.test/callback'],
    grant_types: ['authorization_code', 'refresh_token', 'password'],
  }});

  assert.equal(outside.status, 422, `a client outside the bounds was accepted: ${outside.text}`);
  assert.deepEqual(outside.payload.errors.map((entry) => entry.field).sort(),
    ['grant_types[2]', 'redirect_uris[0]'], `unexpected findings: ${outside.text}`);
  assert.ok(!outside.text.includes('elsewhere.example.test'), 'a problem never repeats a value of the request');

  // offline_access stands for a refresh token, so it needs the refresh grant.
  const refreshless = await apiA.send('POST', '', {body: {
    ...settings,
    client_id: `${web.id}-refreshless`,
    scopes: ['openid', 'offline_access'],
    grant_types: ['authorization_code'],
  }});

  assert.equal(refreshless.status, 422, `offline_access without the refresh grant was accepted: ${refreshless.text}`);
  assert.deepEqual(refreshless.payload.errors.map((entry) => entry.field), ['scopes[1]']);
  console.log('ok managed-client-bounds-enforced');

  await expectTextResponse(buildAuthorizeURL(tenantB, web.id, defaultRedirectURI(), 'openid'), 400,
    /Invalid client_id/, 'managed-client-unknown-in-other-tenant');

  // The named tenant inherits the switch and the bounds of the identity section; its clients are its own.
  const other = await apiA.send('GET', '?tenant=tenant-b');

  assert.equal(other.status, 200, `the clients of tenant-b cannot be listed: ${other.text}`);
  assert.deepEqual(other.payload.clients, [{client_id: tenantBClient.id, source: 'file'}],
    'tenant-b lists its own file client by identifier and owner, and no client of the default tenant');
  assert.equal((await apiA.send('GET', `/${web.id}?tenant=tenant-b`)).payload.type, problemType('client-not-found'));
  assert.equal((await apiA.send('GET', `/${web.id}?tenant=default`)).status, 200);
  assert.equal((await apiA.send('GET', '?tenant=nowhere')).payload.type, problemType('managed-clients-disabled'));
  console.log('ok managed-client-api-scoped-to-tenant');
}

// runManagedClientSecrets follows the secret of a client through its three sources: supplied at creation,
// generated by a rotation, and set by the operator. After each change only the newest secret authenticates, on
// both edges; none of them yields a grant the client does not list.
async function runManagedClientSecrets(apiA, apiB, run) {
  const clientID = `e2e-managed-secrets-${run}`;
  const supplied = crypto.randomBytes(24).toString('hex');
  const created = await apiA.create({
    client_id: clientID, redirect_uris: [defaultRedirectURI()], scopes: ['openid'], client_secret: supplied,
  });

  assert.equal(created.payload.client_secret, undefined, 'a supplied secret is not returned');

  const short = await apiA.send('POST', `/${clientID}/secret`, {body: {client_secret: 'too-short'}});

  assert.equal(short.status, 422, `a short secret was accepted: ${short.text}`);

  // expectOnly waits until edge-b applied a revision and checks which secrets both edges accept.
  const expectOnly = async (revision, valid, former) => {
    assert.equal((await apiB.send('GET', `/${clientID}?min_revision=${revision}`)).status, 200);

    for (const base of [edgeAAPI, edgeBAPI]) {
      assert.ok(await clientAuthenticates(base, clientID, valid), `${base} refuses the current secret`);

      for (const secret of former) {
        assert.ok(!await clientAuthenticates(base, clientID, secret), `${base} accepts a former secret`);
      }
    }
  };

  await expectOnly(created.payload.revision, supplied, [`${supplied}-wrong`]);

  const rotated = await apiB.send('POST', `/${clientID}/secret`);

  assert.equal(rotated.status, 200, `the rotation failed: ${rotated.text}`);
  assert.ok(rotated.payload.client_secret, 'a rotation returns the generated secret');
  await expectOnly(rotated.payload.revision, rotated.payload.client_secret, [supplied]);

  const chosen = crypto.randomBytes(24).toString('hex');
  const set = await apiA.send('POST', `/${clientID}/secret`, {body: {client_secret: chosen}});

  assert.equal(set.status, 200, `setting a secret failed: ${set.text}`);
  await expectOnly(set.payload.revision, chosen, [supplied, rotated.payload.client_secret]);
  console.log('ok managed-client-secrets-authenticate');
  console.log('ok managed-client-unlisted-grant-refused');

  await apiA.remove(clientID);
}

// runManagedServiceClient proves a managed service client of the client credentials grant: a writer hands on
// no scope of Nauthilus it does not hold itself, a writer that holds it creates the client on one edge, the
// client fetches a JWT service token from the other and reads the management API with it on both, and the token
// ends with the client.
async function runManagedServiceClient(apiA, apiB, run) {
  const service = {id: `e2e-managed-service-${run}`};
  const settings = {
    client_id: service.id,
    scopes: ['nauthilus:config_read'],
    grant_types: ['client_credentials'],
    access_token_type: 'jwt',
  };

  const escalation = await apiA.send('POST', '', {body: settings});

  // The message names the status and the problem type only: a create that went through answers with a secret.
  assert.equal(escalation.status, 403, `a writer handed on a scope it does not hold: status ${escalation.status}, type ${escalation.payload.type}`);
  assert.equal(escalation.payload.type, problemType('forbidden-client'));
  assert.deepEqual(escalation.payload.errors.map((entry) => entry.field), ['scopes[0]']);
  assert.ok(!escalation.text.includes('config_read'), 'a problem never repeats a value of the request');
  console.log('ok managed-client-scope-authority');

  const [holderA] = await ManagedClientAPI.open('nauthilus:config_write nauthilus:config_read');
  const created = await holderA.create(settings);

  service.secret = created.payload.client_secret;
  assert.ok(service.secret, 'a service client created without a secret gets a generated one');
  assert.equal((await apiB.send('GET', `/${service.id}?min_revision=${created.payload.revision}`)).status, 200);

  const granted = await managedClientToken(edgeBAPI, service, {
    grant_type: 'client_credentials', scope: 'nauthilus:config_read',
  });

  assert.equal(granted.status, 200, `the managed service client received no token: ${granted.text}`);
  assert.equal(decodeJWTClaims(granted.payload.access_token).client_id, service.id, 'the service token names its client');

  for (const base of [edgeAAPI, edgeBAPI]) {
    const listed = await new ManagedClientAPI(base, granted.payload.access_token).send('GET', '');

    assert.equal(listed.status, 200, `${base} refused the service token of a managed client: ${listed.text}`);
  }

  console.log('ok managed-client-service-token');

  // The service client names no authentication method, so its secret is accepted in the form as well.
  const posted = await postFormResponse(`${edgeAAPI}/oidc/token`, {
    grant_type: 'client_credentials', scope: 'nauthilus:config_read', client_id: service.id, client_secret: service.secret,
  });

  assert.equal(created.payload.token_endpoint_auth_method, undefined, 'a client created without a method names none');
  assert.equal(posted.status, 200, `the managed service client could not sign in with its secret in the form: status ${posted.status}`);
  console.log('ok managed-client-service-token-either-method');
  await runManagedKeyServiceClient(holderA, apiB, run);

  const revision = await holderA.remove(service.id);

  assert.equal((await apiB.send('GET', `/${service.id}?min_revision=${revision}`)).status, 404);

  for (const base of [edgeAAPI, edgeBAPI]) {
    const listed = await new ManagedClientAPI(base, granted.payload.access_token).send('GET', '');

    assert.equal(listed.status, 401, `${base} accepted the service token of a deleted client: ${listed.text}`);
  }

  console.log('ok managed-client-service-token-ends-with-client');
}

// runManagedKeyServiceClient proves a managed service client that signs in with its key alone (RFC 7523): holder
// creates it on edge-a without a secret, and the client fetches a service token from edge-b with an assertion and
// reads the management API with it.
async function runManagedKeyServiceClient(holder, apiB, run) {
  const clientID = `e2e-managed-key-service-${run}`;
  const key = crypto.generateKeyPairSync('ed25519');
  const created = await holder.create({
    client_id: clientID, scopes: ['nauthilus:config_read'], grant_types: ['client_credentials'],
    access_token_type: 'jwt', token_endpoint_auth_method: 'private_key_jwt',
    client_public_key: key.publicKey.export({type: 'spki', format: 'pem'}), client_public_key_algorithm: 'EdDSA',
  });

  assert.equal(created.payload.has_secret, false, 'a key based service client holds no secret');
  assert.equal((await apiB.send('GET', `/${clientID}?min_revision=${created.payload.revision}`)).status, 200);

  const granted = await keyClientToken(edgeBAPI, clientID, clientAssertion(clientID, key.privateKey), {
    grant_type: 'client_credentials', scope: 'nauthilus:config_read',
  });

  assert.equal(granted.status, 200, `a key based service client received no token: status ${granted.status}`);
  assert.equal(decodeJWTClaims(granted.payload.access_token).client_id, clientID, 'the service token names its client');
  assert.equal((await new ManagedClientAPI(edgeAAPI, granted.payload.access_token).send('GET', '')).status, 200,
    'edge-a refused the service token of a key based managed client');
  console.log('ok managed-client-key-service-token');
  await holder.remove(clientID);
}

// runManagedDeviceClient proves a managed client of the device grant: it starts a device authorization without a
// redirect URI, a user authorizes the device in the browser, the client polls its tokens and redeems the refresh
// token on the other edge.
async function runManagedDeviceClient(browser, apiA, apiB, run) {
  const device = {id: `e2e-managed-device-${run}`};
  const created = await apiA.create({
    client_id: device.id,
    name: 'Managed E2E device',
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    grant_types: ['urn:ietf:params:oauth:grant-type:device_code', 'refresh_token'],
    token_endpoint_auth_method: 'client_secret_post',
    skip_consent: true,
  });

  device.secret = created.payload.client_secret;
  for (const api of [apiA, apiB]) {
    assert.equal((await api.send('GET', `/${device.id}?min_revision=${created.payload.revision}`)).status, 200);
  }

  const {device: authorization} = await authorizeDevice(browser, device, username, password, expectDeviceAuthorized,
    'openid profile email offline_access');
  const token = await pollDeviceToken(edgeAAPI, device, authorization.device_code);

  assert.ok(token.access_token && token.id_token && token.refresh_token, 'a managed device client receives its tokens');
  assert.equal(decodeJWTClaims(token.id_token).aud, device.id, 'the ID token is issued to the managed device client');

  const refreshed = await postFormResponse(`${edgeBAPI}/oidc/token`, {
    grant_type: 'refresh_token', refresh_token: token.refresh_token, client_id: device.id, client_secret: device.secret,
  });

  assert.equal(refreshed.status, 200, `the refresh token of a managed device client was refused: status ${refreshed.status}`);
  assert.ok(refreshed.payload.access_token, 'the refresh of a managed device client returns an access token');
  console.log('ok managed-client-device-authorization');

  await apiA.remove(device.id);
}

// formActionSources returns the form-action sources of the login page an edge answers an authorization request
// of a file client with. The browser session is dropped first: with one, the edge would answer with the
// redirect to the client instead of a page.
async function formActionSources(page, base) {
  await page.context().clearCookies();

  const response = await page.goto(buildAuthorizeURL(base, browserClient.id, defaultRedirectURI(), 'openid'));
  const policy = response.headers()['content-security-policy'] || '';
  const directive = policy.split(';').map((part) => part.trim()).find((part) => part.startsWith('form-action '));

  assert.ok(directive, `the login page carries no form-action directive: ${policy}`);

  return directive.split(/\s+/).slice(1);
}

// runManagedNativeClient creates a public client with a loopback redirect on one edge and logs in through the
// other. The browser follows the redirect of the consent form to plain HTTP on 127.0.0.1 only when the content
// security policy of that edge admits it, which it does while the client exists.
async function runManagedNativeClient(browser, apiA, apiB, run) {
  const clientID = `e2e-managed-native-${run}`;
  const loopbackSource = 'http://127.0.0.1:*';
  let resolveCallback;
  const callbackPromise = new Promise((resolve) => {
    resolveCallback = resolve;
  });
  const server = http.createServer((request, response) => {
    resolveCallback(new URL(request.url, 'http://127.0.0.1').searchParams);
    response.writeHead(200, {'content-type': 'text/plain'});
    response.end('OK');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

  const redirectURI = `http://127.0.0.1:${server.address().port}/callback`;
  const context = await newBrowserContext(browser, edgeB);
  const page = await context.newPage();

  try {
    assert.ok(!(await formActionSources(page, edgeB)).includes(loopbackSource),
      'without a native client the policy admits no loopback redirect');

    const created = await apiA.create({
      client_id: clientID, name: 'Managed native E2E application', token_endpoint_auth_method: 'none',
      redirect_uris: [redirectURI], scopes: ['openid', 'profile'],
    });

    assert.equal(created.payload.client_secret, undefined, 'a public client holds no secret');
    assert.equal(created.payload.require_pkce, true, 'a public client must use PKCE');
    assert.equal((await apiB.send('GET', `/${clientID}?min_revision=${created.payload.revision}`)).status, 200);
    assert.ok((await formActionSources(page, edgeB)).includes(loopbackSource),
      'the policy of edge-b must admit the loopback redirect of a client created on edge-a');

    const verifier = pkceVerifier();

    await withPageState(page, 'managed native client login', async () => {
      await page.goto(buildAuthorizeURL(edgeB, clientID, redirectURI, 'openid profile', {
        code_challenge: pkceChallenge(verifier), code_challenge_method: 'S256',
      }));
      await submitPasswordLogin(page, username, password);
      await page.waitForURL(/\/oidc\/consent/, {timeout: 15000});
      await page.click('button[name="submit"][value="allow"]');
    });

    const callback = await Promise.race([callbackPromise, delay(callbackTimeoutMS).then(() => {
      throw new Error('the loopback redirect of the managed native client never arrived');
    })]);
    const token = await postForm(`${edgeBAPI}/oidc/token`, {
      grant_type: 'authorization_code', client_id: clientID, code: callback.get('code'),
      redirect_uri: redirectURI, code_verifier: verifier,
    });

    assert.ok(token.access_token, 'a managed native client receives an access token');
    console.log('ok managed-client-native-loopback-login');

    const revision = await apiA.remove(clientID);

    assert.equal((await apiB.send('GET', `/${clientID}?min_revision=${revision}`)).status, 404);
    assert.ok(!(await formActionSources(page, edgeB)).includes(loopbackSource),
      'the policy must drop the loopback source with the last native client');
    console.log('ok managed-client-form-action-follows-store');
  } finally {
    await context.close();
    await new Promise((resolve) => server.close(resolve));
  }
}

// runManagedClientDeletion deletes the client of the login and proves on both edges that what was issued to it
// ended with it, and that its identifier is not free at once.
async function runManagedClientDeletion(apiA, apiB, web, settings, issued) {
  let token = issued;
  const userInfo = async (base) => (await hostAwareFetch(`${base}/oidc/userinfo`, {
    headers: {authorization: `Bearer ${token.access_token}`},
  })).status;

  for (const base of [edgeAAPI, edgeBAPI]) {
    assert.equal(await userInfo(base), 200, `${base} refuses the access token of a live managed client`);
  }

  // A refresh on the other edge works while the client lives; its answer replaces the tokens under test.
  const live = await managedClientToken(edgeAAPI, web, {grant_type: 'refresh_token', refresh_token: token.refresh_token});

  assert.equal(live.status, 200, `the refresh token of a live managed client was refused: ${live.text}`);
  token = live.payload;

  const revision = await apiA.remove(web.id);
  const gone = await apiB.send('GET', `/${web.id}?min_revision=${revision}`);

  assert.equal(gone.status, 404, `edge-b still serves the deleted client: ${gone.text}`);

  for (const base of [edgeAAPI, edgeBAPI]) {
    assert.equal(await userInfo(base), 401, `${base} accepts the access token of a deleted client`);

    const refreshed = await managedClientToken(base, web, {
      grant_type: 'refresh_token', refresh_token: token.refresh_token,
    });

    assert.ok([400, 401].includes(refreshed.status), `${base} refreshed a token of a deleted client: ${refreshed.text}`);
    assert.equal(refreshed.payload.access_token, undefined, `${base} issued a token to a deleted client`);

    const authorize = await hostAwareFetch(buildAuthorizeURL(base, web.id, defaultRedirectURI(), 'openid'));

    assert.equal(authorize.status, 400, `${base} still starts a login for a deleted client`);
    assert.match(await authorize.text(), /Invalid client_id/);
  }

  for (const base of [edgeAAPI, edgeBAPI]) {
    assert.equal((await introspectedAs(base, managedResourceServer, token.access_token)).active, false,
      `${base} still shows the token of a deleted client to the resource server`);
  }

  console.log('ok managed-client-delete-revokes-tokens');

  const again = await apiB.send('POST', '', {body: settings});

  assert.equal(again.status, 409, `the identifier of a deleted client was free at once: ${again.text}`);
  assert.equal(again.payload.type, problemType('client-deleted'));
  assert.ok(Date.parse(again.payload.free_at) > Date.now(), `the problem names no time in the future: ${again.text}`);
  console.log('ok managed-client-identifier-kept-after-delete');
}

// runTenantIsolationChecks proves that the public edge-a listener serves the named tenant "tenant-b" by host name
// with its own issuer, signing keys and clients, and that its tokens are worthless on the default tenant.
async function runTenantIsolationChecks(browser) {
  await assertDiscoveryIssuerPerHost();
  await assertWebAuthnRelatedOriginsPerTenant();
  await assertTenantClientIsolation();
  await runTenantAuthorizationCodeFlow(browser);
}

// assertDiscoveryIssuerPerHost compares the discovery documents and signing keys of both tenants on one listener.
async function assertDiscoveryIssuerPerHost() {
  const defaultDiscovery = await fetchJSON(`${edgeAAPI}/.well-known/openid-configuration`);
  const tenantDiscovery = await fetchJSON(`${tenantB}/.well-known/openid-configuration`);

  assert.equal(defaultDiscovery.issuer, edgeA, 'unowned hosts must keep the default issuer');
  assert.equal(tenantDiscovery.issuer, tenantB, 'the tenant-b host must announce the tenant-b issuer');
  assert.ok(tenantDiscovery.token_endpoint.startsWith(tenantB), 'tenant-b endpoints must use the tenant-b host');

  const defaultKeys = (await fetchJSON(defaultDiscovery.jwks_uri)).keys.map((key) => key.kid);
  const tenantKeys = (await fetchJSON(tenantDiscovery.jwks_uri)).keys.map((key) => key.kid);

  assert.ok(tenantKeys.includes('edge-tenant-b-rs256'), `tenant-b JWKS must carry its own key: ${tenantKeys}`);
  assert.ok(!tenantKeys.some((kid) => defaultKeys.includes(kid)), 'tenant JWKS must not share keys with the default tenant');
  console.log('ok tenant-discovery-issuer-per-host');
}

// assertWebAuthnRelatedOriginsPerTenant checks that the Related Origin Requests document is served for the tenant
// that lists related origins and is absent for the default tenant, which lists none.
async function assertWebAuthnRelatedOriginsPerTenant() {
  const document = await fetchJSON(`${tenantB}/.well-known/webauthn`);

  assert.deepEqual(
    document.origins,
    [tenantB, 'https://tenant-b-partner.example.test:38080'],
    'tenant-b must announce its relying-party and related origins',
  );

  const defaultResponse = await hostAwareFetch(`${edgeAAPI}/.well-known/webauthn`);
  await defaultResponse.text();

  assert.equal(defaultResponse.status, 404, 'the default tenant lists no related origins and must not serve the document');
  console.log('ok tenant-webauthn-related-origins');
}

// assertTenantClientIsolation proves that OIDC clients are visible on the host of their own tenant only.
async function assertTenantClientIsolation() {
  await expectTextResponse(
    buildAuthorizeURL(edgeAAPI, tenantBClient.id, defaultRedirectURI(), 'openid'),
    400,
    /Invalid client_id/,
    'tenant-client-unknown-on-default-host',
  );

  await expectTextResponse(
    buildAuthorizeURL(tenantB, browserClient.id, defaultRedirectURI(), 'openid'),
    400,
    /Invalid client_id/,
    'tenant-default-client-unknown-on-tenant-host',
  );
}

// runTenantAuthorizationCodeFlow logs in on the tenant-b host, checks the tenant issuer in the ID token and rejects
// the tenant token at the introspection and userinfo endpoints of the default tenant.
async function runTenantAuthorizationCodeFlow(browser) {
  const context = await newBrowserContext(browser, tenantB);
  const page = await context.newPage();
  const callback = await withPageState(page, 'tenant-b authorization-code flow', async () =>
    withCallbackServer('tenant-b authorization-code flow', async (redirectURI, callbackPromise) => {
      await page.goto(buildAuthorizeURL(tenantB, tenantBClient.id, redirectURI, 'openid profile email'));
      await submitPasswordLogin(page, username, password);

      return callbackPromise;
    }));

  const token = await exchangeCode(tenantB, tenantBClient, callback.code, callback.redirectURI);
  assert.equal(decodeJWTClaims(token.id_token).iss, tenantB, 'tenant-b ID token must carry the tenant-b issuer');

  const userInfo = await hostAwareFetch(`${tenantB}/oidc/userinfo`, {
    headers: {authorization: `Bearer ${token.access_token}`},
  });
  assert.equal(userInfo.status, 200, `tenant-b userinfo must accept its own token: ${await userInfo.text()}`);
  console.log('ok tenant-authorization-code-issuer');

  await expectIntrospectionInactive(token.access_token, 'tenant-token-inactive-on-default-introspection');
  await expectJSONError(`${edgeAAPI}/oidc/userinfo`, {
    headers: {authorization: `Bearer ${token.access_token}`},
  }, 401, 'invalid_token', 'tenant-token-rejected-by-default-userinfo');
  await context.close();
}

// runListenerRoleChecks proves the role split of the edge-a listeners and that edge-b keeps the legacy single
// listener without tenants.
async function runListenerRoleChecks() {
  await expectStatus(`${edgeAInternal}/metrics`, 200, 'edge-a internal listener must serve metrics');
  await expectStatus(`${edgeAAPI}/metrics`, 404, 'edge-a public listener must not serve metrics');
  await expectStatus(`${edgeAInternal}/.well-known/openid-configuration`, 404, 'edge-a internal listener must not serve the IdP');
  await expectStatus(`${edgeAInternal}/ping`, 200, 'edge-a internal listener must serve health');
  console.log('ok listener-metrics-internal-only');

  await expectStatus(`${edgeBAPI}/metrics`, 200, 'edge-b legacy listener must keep serving metrics');
  const tenantHostOnEdgeB = new URL(edgeB);
  tenantHostOnEdgeB.hostname = new URL(tenantB).hostname;
  const edgeBDiscovery = await fetchJSON(new URL('/.well-known/openid-configuration', tenantHostOnEdgeB).toString());
  assert.equal(edgeBDiscovery.issuer, edgeA, 'edge-b has no tenants and must serve every host with the default issuer');
  await expectTextResponse(
    buildAuthorizeURL(edgeBAPI, tenantBClient.id, defaultRedirectURI(), 'openid'),
    400,
    /Invalid client_id/,
    'legacy-edge-tenant-client-unknown',
  );
  console.log('ok legacy-edge-single-listener-unchanged');
}

// expectStatus requests url and asserts the HTTP status.
async function expectStatus(url, status, message) {
  const response = await hostAwareFetch(url);
  const text = await response.text();

  assert.equal(response.status, status, `${message}: ${url} returned ${response.status}: ${text.slice(0, 200)}`);
}

// fetchJSON requests url with the optional fetch init, requires HTTP 200 and returns the parsed body.
async function fetchJSON(url, init = {}) {
  const response = await hostAwareFetch(url, init);
  const text = await response.text();

  assert.equal(response.status, 200, `${url} returned ${response.status}: ${text.slice(0, 200)}`);

  return JSON.parse(text);
}

// hostAwareFetch is fetch for Node-side requests. Requests to a loopback host name go through loopbackFetch, so they
// reach the published stack with their public Host header; Node's fetch ignores an explicit Host header. Every answer
// counts towards the route coverage.
async function hostAwareFetch(url, init = {}) {
  const response = loopbackHosts.includes(new URL(url).hostname) ? await loopbackFetch(url, init) : await fetch(url, init);

  routeCoverage.record(init.method || 'GET', url, response.status);

  return response;
}

// loopbackFetch sends one request with the method, headers and body of a fetch init, resolves the loopback host
// names to 127.0.0.1 and returns the subset of a fetch Response the helpers use. Like fetch, it follows redirects
// and turns a 303, or a 301/302 after POST, into a body-less GET.
async function loopbackFetch(url, init = {}, redirects = 0) {
  const target = new URL(url);
  const response = await loopbackRequest(target, init);
  const location = response.headers.get('location');

  if (!location || ![301, 302, 303, 307, 308].includes(response.status) || init.redirect === 'manual') {
    return response;
  }

  assert.ok(redirects < 20, `${url} exceeded the redirect limit`);

  const method = init.method || 'GET';
  const switchToGET = response.status === 303 || ([301, 302].includes(response.status) && method === 'POST');
  const next = switchToGET ? {...init, method: 'GET', body: undefined} : init;

  return loopbackFetch(new URL(location, target).toString(), next, redirects + 1);
}

// loopbackRequest performs exactly one HTTP exchange for loopbackFetch.
function loopbackRequest(target, init) {
  const client = target.protocol === 'https:' ? https : http;
  const body = init.body === undefined ? undefined : Buffer.from(String(init.body));
  const headers = body === undefined ? {...init.headers} : {...init.headers, 'content-length': body.length};

  return new Promise((resolve, reject) => {
    const request = client.request(target, {
      method: init.method || 'GET',
      headers,
      lookup: loopbackLookup,
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({
          ok: response.statusCode >= 200 && response.statusCode < 300,
          status: response.statusCode,
          // Headers gives both transports the same header API as fetch.
          headers: new Headers(Object.entries(response.headers).map(([name, value]) => [name, String(value)])),
          text: async () => text,
          json: async () => JSON.parse(text),
        });
      });
      response.on('error', reject);
    });

    request.on('error', reject);
    request.end(body);
  });
}

// loopbackLookup resolves the loopback host names to 127.0.0.1 and every other name through the system resolver.
function loopbackLookup(hostname, options, callback) {
  if (!loopbackHosts.includes(hostname)) {
    dns.lookup(hostname, options, callback);
    return;
  }

  if (options && options.all) {
    callback(null, [{address: '127.0.0.1', family: 4}]);
    return;
  }

  callback(null, '127.0.0.1', 4);
}

// runPasswordlessLoginFlows proves the security-key login without a password and returns the updated credentials:
// decoy options shaped like a real account's, a user-verified login, a key without user verification, and the
// password fallback.
// Edge A allows five passwordless starts per client IP in a burst and one more every five seconds; this block spends
// all five, and startPasswordlessLogin fails fast when a start is throttled.
async function runPasswordlessLoginFlows(browser, webAuthnCredentials) {
  const realShape = await passwordlessBeginShape(browser, mfaUsername);
  const decoyShape = await passwordlessBeginShape(browser, passwordlessUnknownUser);
  assert.deepStrictEqual(decoyShape, realShape, 'decoy passwordless options must look like a real account\'s');
  console.log('ok passwordless-decoy-options-match');

  let credentials = await runPasswordlessLogin(browser, webAuthnCredentials);
  credentials = await runPasswordlessWithoutUserVerification(browser, credentials);

  return runPasswordlessCancelThenPassword(browser, credentials);
}

// passwordlessBeginShape starts a passwordless login for user and returns the account-independent shape of its
// WebAuthn options.
async function passwordlessBeginShape(browser, user) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  try {
    await page.goto(buildAuthorizeURL(edgeA, passwordlessClient.id, defaultRedirectURI(), 'openid profile email'));
    await startPasswordlessLogin(page, user);

    const begin = await page.evaluate(async () => {
      const button = document.querySelector('#login-button');
      const response = await fetch(button.dataset.webauthnBegin, {credentials: 'same-origin'});

      return {status: response.status, body: await response.json()};
    });
    assert.equal(begin.status, 200, `passwordless begin for ${user}`);

    const publicKey = begin.body.options.publicKey;
    const allowed = publicKey.allowCredentials || [];
    assert.equal(publicKey.userVerification, 'required', `passwordless options for ${user} must require user verification`);
    assert.ok(allowed.length >= 3, `passwordless allow list for ${user} must hold at least three entries`);

    return {
      keys: Object.keys(publicKey).sort(),
      userVerification: publicKey.userVerification,
      count: allowed.length,
      entries: allowed.map((entry) => [entry.type, Object.keys(entry).sort().join(','), (entry.transports || []).length > 0]),
      transportCombinations: new Set(allowed.map((entry) => (entry.transports || []).join('+'))).size,
    };
  } finally {
    await context.close();
  }
}

// runPasswordlessLogin completes an OIDC login with only the username and a user-verified security key.
async function runPasswordlessLogin(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    const authenticator = await installVirtualAuthenticator(page);
    await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

    const before = await totalVirtualSignCount(authenticator);
    const callback = await withPageState(page, 'Passwordless login', async () =>
      withCallbackServer('Passwordless login', async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, passwordlessClient.id, redirectURI, 'openid profile email'));
        await startPasswordlessLogin(page, mfaUsername);
        await completeWebAuthnLogin(page, edgeA);

        return callbackPromise;
      }));
    assert.ok(callback.code, 'passwordless login completed the OIDC flow');
    assert.ok(await totalVirtualSignCount(authenticator) > before, 'passwordless login used the security key');
    console.log('ok oidc-passwordless-login');

    return await exportVirtualAuthenticatorCredentials(authenticator);
  } finally {
    await context.close();
  }
}

// runPasswordlessWithoutUserVerification proves that the browser is asked for user verification, so a key that
// cannot verify its user never answers the ceremony. Server-side rejection of an assertion without the user-verified
// flag is pinned by the Go test TestWebAuthnLoginRejectsAssertionWithoutUserVerification.
async function runPasswordlessWithoutUserVerification(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    const authenticator = await installVirtualAuthenticator(page);
    await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);
    await authenticator.cdp.send('WebAuthn.setUserVerified', {
      authenticatorId: authenticator.authenticatorId,
      isUserVerified: false,
    });

    const finishRequests = recordWebAuthnFinishRequests(page);

    await withPageState(page, 'Passwordless login without user verification', async () => {
      await page.goto(buildAuthorizeURL(edgeA, passwordlessClient.id, defaultRedirectURI(), 'openid profile email'));
      await startPasswordlessLogin(page, mfaUsername);

      const options = await expectPasswordlessCeremonyUnanswered(
        page,
        finishRequests,
        'a passwordless login with a key without user verification',
      );
      assert.equal(options.options.publicKey.userVerification, 'required', 'passwordless begin must require user verification');
    });
    console.log('ok passwordless-requests-user-verification');

    return await exportVirtualAuthenticatorCredentials(authenticator);
  } finally {
    await context.close();
  }
}

// runPasswordlessCancelThenPassword abandons a passwordless login for the password and completes the flow with it.
async function runPasswordlessCancelThenPassword(browser, webAuthnCredentials) {
  const context = await newBrowserContext(browser, edgeA);

  try {
    const page = await context.newPage();
    const authenticator = await installVirtualAuthenticator(page);
    await importVirtualAuthenticatorCredentials(authenticator, webAuthnCredentials);

    const callback = await withPageState(page, 'Passwordless cancel then password', async () =>
      withCallbackServer('Passwordless cancel then password', async (redirectURI, callbackPromise) => {
        await page.goto(buildAuthorizeURL(edgeA, passwordlessClient.id, redirectURI, 'openid profile email'));
        await startPasswordlessLogin(page, mfaUsername);
        await cancelPasswordlessLogin(page);
        await submitPasswordLogin(page, mfaUsername, password);
        await page.waitForURL(/callback|\/login\/(?:mfa|webauthn|totp|recovery)/, {timeout: 15000});
        if (!/callback/.test(page.url())) {
          await completeWebAuthnLogin(page, edgeA);
        }

        return callbackPromise;
      }));
    assert.ok(callback.code, 'the password login after a cancelled passwordless login completed the OIDC flow');
    console.log('ok oidc-passwordless-cancel-to-password');

    return await exportVirtualAuthenticatorCredentials(authenticator);
  } finally {
    await context.close();
  }
}

// startPasswordlessLogin submits user to the security-key login and waits for its verify page.
async function startPasswordlessLogin(page, user) {
  await page.waitForSelector('[data-action="passwordless-login"]');
  await page.fill('input[name="username"]', user);
  const [start] = await Promise.all([
    page.waitForResponse((response) => response.request().method() === 'POST' &&
      /^\/login\/passwordless(?:\/[A-Za-z-]+)?$/.test(new URL(response.url()).pathname) &&
      !new URL(response.url()).pathname.endsWith('/cancel'), {timeout: 15000}),
    page.click('[data-action="passwordless-login"]'),
  ]);
  assert.notEqual(start.status(), 429, 'passwordless start throttled: the per-IP budget of five starts is spent');
  await page.waitForURL(/\/login\/webauthn/, {timeout: 15000});
  await expectPageText(page, /Sign in with a security key/);
}

// cancelPasswordlessLogin leaves the security-key page for the password form of the same flow.
async function cancelPasswordlessLogin(page) {
  await Promise.all([
    page.waitForURL((url) => url.pathname.startsWith('/login') && !url.pathname.includes('/webauthn'), {timeout: 15000}),
    page.click('form[action*="/login/passwordless/cancel"] button'),
  ]);
  await page.waitForSelector('input[name="password"]');
}

// totalVirtualSignCount sums the sign counters of all virtual credentials.
async function totalVirtualSignCount(authenticator) {
  const credentials = await readVirtualAuthenticatorCredentials(authenticator);

  return credentials.reduce((total, credential) => total + credential.signCount, 0);
}

// newBrowserContext opens a browser context under the suite-wide guards: every page answer is checked and every
// request counts towards the route coverage.
async function newBrowserContext(browser, baseURL) {
  const context = await browser.newContext({baseURL, ignoreHTTPSErrors: true});

  pageAnswerGuard.attach(context);
  routeCoverage.attach(context);

  return context;
}

// maybeRunSAMLFlow runs the SAML SSO, SLO, master-user and attack checks unless the SAML login URL is set empty.
async function maybeRunSAMLFlow(browser) {
  if (samlLoginURL === '') {
    return;
  }

  const context = await newBrowserContext(browser);
  const page = await context.newPage();
  try {
    await page.goto(samlLoginURL);
    // The SAML account holds no security key, so its passwordless login is a decoy the user abandons for the password.
    await startPasswordlessLogin(page, `${username}.saml`);
    await cancelPasswordlessLogin(page);
    await submitPasswordLogin(page, `${username}.saml`, password);
    // The SAML response returns to the SP through a redirect and auto-submitted POST after the login
    // response. networkidle can already hold for the IdP page at that point, so wait for the SP URL itself.
    await page.waitForURL(/localhost:39095/i, {timeout: callbackTimeoutMS});
    assert.match(page.url(), /localhost:39095/i, 'SAML flow should return to the local SP');
    await expectPageText(page, /SAML2 Authentication Successful/i);
    console.log('ok saml-passwordless-cancel-to-password');
    console.log('ok saml-sso-login');

    await runSAMLSPInitiatedSLO(page);
  } finally {
    await context.close();
  }

  await runSAMLMasterUserLogin(browser);
  await runSAMLMasterUserWrongPassword(browser);
  await runSAMLAttackFailures();
}

// runSAMLMasterUserLogin proves that a formatted master-user login completes SAML SSO and that the assertion carries the
// target account, not the master or the formatted login.
async function runSAMLMasterUserLogin(browser) {
  await withSAMLLoginPage(browser, 'SAML Master-User login', async (page) => {
    await submitPasswordLogin(page, masterUserWithoutMFALogin, password);
    await page.waitForURL(/localhost:39095/i, {timeout: callbackTimeoutMS});
    await expectPageText(page, /SAML2 Authentication Successful/i);

    const attributes = JSON.parse(await page.locator('pre').first().innerText());
    // The assertion names the account twice: the library's own uid (OID name) and the released backend uid. Both must
    // be the target, never the master or the formatted login.
    assert.deepStrictEqual([...new Set(attributes.uid)], [mfaUsername], 'SAML Master-User login must assert the target account');
  });
  console.log('ok saml-master-user-login');
}

// runSAMLMasterUserWrongPassword proves that a formatted master-user login with a wrong password stays on the IdP login
// page with the generic invalid-login answer and never reaches the service provider.
async function runSAMLMasterUserWrongPassword(browser) {
  const label = 'SAML Master-User wrong password';
  await withSAMLLoginPage(browser, label, async (page) => {
    await submitPasswordLogin(page, masterUserWithoutMFALogin, `${password}-wrong`);
    await assertInvalidLoginShown(page, label);
    assert.doesNotMatch(page.url(), /localhost:39095/i, `${label} must not reach the service provider`);
  });
  console.log('ok saml-master-user-wrong-password-rejected');
}

// withSAMLLoginPage opens the IdP login page of a fresh SAML SP login in its own browser context, runs run on it, and
// closes the context afterwards.
async function withSAMLLoginPage(browser, label, run) {
  const context = await newBrowserContext(browser);

  try {
    const page = await context.newPage();
    await withPageState(page, label, async () => {
      await page.goto(samlLoginURL);
      await run(page);
    });
  } finally {
    await context.close();
  }
}

async function runSAMLSPInitiatedSLO(page) {
  await page.click('a.logout-btn');
  await page.waitForURL(/localhost:39095\/?$/, {timeout: callbackTimeoutMS});
  await page.waitForLoadState('networkidle').catch(() => undefined);
  await expectPageText(page, /Login via SAML2/);
  console.log('ok saml-sp-initiated-slo');
}

async function runSAMLAttackFailures() {
  const metadata = await hostAwareFetch(`${edgeAAPI}/saml/metadata`);
  assert.equal(metadata.status, 200, 'SAML metadata must be readable');
  assert.match(await metadata.text(), /<(?:md:)?EntityDescriptor[^>]+entityID=/, 'SAML metadata must describe the IdP');
  console.log('ok saml-metadata-published');

  const postedSLO = await hostAwareFetch(`${edgeAAPI}/saml/slo`, {
    method: 'POST',
    headers: {'content-type': 'application/x-www-form-urlencoded'},
    body: new URLSearchParams({SAMLRequest: 'not-base64'}),
  });
  assert.equal(postedSLO.status, 400, `a malformed SAML logout request by HTTP-POST must be rejected: ${await postedSLO.text()}`);
  console.log('ok saml-slo-post-malformed-request-rejected');

  await expectTextResponse(
    `${edgeAAPI}/saml/sso?SAMLRequest=not-base64`,
    400,
    /Invalid SAML AuthnRequest|Failed to parse SAML request|Failed to validate SAML request|illegal base64/i,
    'saml-sso-malformed-request-rejected',
  );

  await expectTextResponse(
    `${edgeAAPI}/saml/slo`,
    400,
    /missing SAMLRequest\/SAMLResponse payload/i,
    'saml-slo-missing-payload-rejected',
  );

  await expectTextResponse(
    `${edgeAAPI}/saml/slo?SAMLRequest=req&SAMLResponse=res`,
    400,
    /SAMLRequest and SAMLResponse must not be present together/i,
    'saml-slo-ambiguous-payload-rejected',
  );

  await expectTextResponse(
    `${edgeAAPI}/saml/slo?SAMLRequest=req&SAMLRequest=req2`,
    400,
    /parameter SAMLRequest is duplicated/i,
    'saml-slo-duplicate-request-rejected',
  );
}

async function installVirtualAuthenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const result = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  return {cdp, authenticatorId: result.authenticatorId};
}

// readVirtualAuthenticatorCredentials returns the current CDP credential state.
async function readVirtualAuthenticatorCredentials(authenticator) {
  const result = await authenticator.cdp.send('WebAuthn.getCredentials', {
    authenticatorId: authenticator.authenticatorId,
  });

  return result.credentials || [];
}

// exportVirtualAuthenticatorCredentials verifies and exports reusable credentials.
async function exportVirtualAuthenticatorCredentials(authenticator) {
  const credentials = await readVirtualAuthenticatorCredentials(authenticator);
  assert.ok(credentials.length > 0, 'WebAuthn registration produced a virtual credential');

  return credentials;
}

// assertVirtualCredentialSignCountIncreased proves one successful login used the target credential.
async function assertVirtualCredentialSignCountIncreased(authenticator, targetCredential, successfulLogin) {
  assert.ok(targetCredential?.credentialId, 'WebAuthn sign-count proof needs a target credential');

  const snapshotCredential = async () => {
    const credentials = await readVirtualAuthenticatorCredentials(authenticator);
    const credential = credentials.find((candidate) => candidate.credentialId === targetCredential.credentialId);

    assert.ok(credential, 'WebAuthn sign-count proof could not find the target credential');
    assert.ok(Number.isInteger(credential.signCount), 'WebAuthn target credential must expose a local signCount');

    return credential;
  };
  const beforeCredential = await snapshotCredential();
  const loginResult = await successfulLogin();
  const afterCredential = await snapshotCredential();

  assert.ok(
    afterCredential.signCount > beforeCredential.signCount,
    `successful WebAuthn login must increase local signCount: before=${beforeCredential.signCount} after=${afterCredential.signCount}`,
  );

  return loginResult;
}

async function importVirtualAuthenticatorCredentials(authenticator, credentials) {
  assert.ok(credentials.length > 0, 'WebAuthn credential import needs at least one credential');

  for (const credential of credentials) {
    const credentialForImport = {
      ...credential,
      rpId: credential.rpId || new URL(edgeA).hostname,
    };

    await authenticator.cdp.send('WebAuthn.addCredential', {
      authenticatorId: authenticator.authenticatorId,
      credential: credentialForImport,
    });
  }
}

async function submitPasswordLogin(page, user, secret) {
  await page.waitForSelector('input[name="username"]');
  await page.fill('input[name="username"]', user);
  await page.fill('input[name="password"]', secret);
  await Promise.all([
    page.waitForLoadState('networkidle').catch(() => undefined),
    page.click('button[type="submit"]'),
  ]);
}

// submitParallelPasswordLogin starts two identical initial enrollment decisions
// against one browser session before either response can navigate the page.
async function submitParallelPasswordLogin(page, user, secret) {
  await page.waitForSelector('input[name="username"]');
  await page.fill('input[name="username"]', user);
  await page.fill('input[name="password"]', secret);

  const responses = await page.evaluate(async () => {
    const form = document.querySelector('form');
    if (!form) {
      throw new Error('login form not found');
    }

    const submit = async () => {
      const response = await fetch(form.action || '/login', {
        method: (form.method || 'POST').toUpperCase(),
        headers: {'content-type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams(new FormData(form)),
      });

      return {status: response.status, url: response.url};
    };

    return Promise.all([submit(), submit()]);
  });

  let enrollmentResponses = 0;
  for (const [index, response] of responses.entries()) {
    assert.ok(
      response.status === 200 || response.status === 409,
      `parallel initial login ${index + 1} must either win or fail with a revision conflict; ` +
        `received status ${response.status} at ${response.url}`,
    );
    const target = new URL(response.url);
    if (response.status === 200) {
      assert.ok(
        /^\/mfa\/totp\/register(?:\/|$)/.test(target.pathname) || /^\/login(?:\/|$)/.test(target.pathname),
        `parallel initial login ${index + 1} must either enroll or remain fail-closed at login`,
      );
    }
    assert.equal(target.searchParams.has('code'), false,
      `parallel initial login ${index + 1} must not issue an authorization code`);
    if (/^\/mfa\/totp\/register(?:\/|$)/.test(target.pathname)) {
      enrollmentResponses++;
    }
  }

  assert.ok(enrollmentResponses >= 1, 'parallel initial login must produce one enrollment winner');
}

// completeTOTPRegistration registers TOTP on the open registration page and returns the secret. options.nextStep
// names the page the registration continues to when it is not one of the usual registration steps.
async function completeTOTPRegistration(page, options = {}) {
  await page.waitForURL(/\/mfa\/totp\/register/);
  await traceCookieSizes(page, 'after TOTP registration page');
  const secret = (await page.locator('.font-mono').innerText()).trim();
  const counter = Math.floor(Date.now() / 30000);
  const codes = [counter, counter - 1, counter + 1].map((value) => totp(secret, value));

  await assertWrongTOTPRegistrationKeepsRetryableState(page, codes);

  for (const code of codes) {
    await page.fill('input[name="code"]', code);
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes('/mfa/totp/register') && response.request().method() === 'POST');
    await page.click('button[type="submit"]');
    const response = await responsePromise;
    const hxRedirect = response.headers()['hx-redirect'];
    trace(`TOTP registration response status=${response.status()} hx-redirect=${hxRedirect || ''} url=${page.url()}`);
    if (response.ok() && hxRedirect) {
      const csrfToken = response.request().headers()['x-csrf-token'] || '';

      // HTMX follows HX-Redirect itself. Replaying the same navigation would
      // consume stateful registration pages, such as remote recovery codes,
      // twice and no longer model real browser behavior.
      await waitForMFARegistrationStep(page, options.nextStep);
      await assertRepeatedTOTPRegistrationIsRejected(page, response.url(), code, csrfToken);

      return secret;
    }

    throw new Error(
      `TOTP registration failed with status=${response.status()} ` +
      `body=${await compactResponseText(response)} page=${await visiblePageText(page)}`,
    );
  }

  throw new Error(`TOTP registration did not advance from ${page.url()}: ${await visiblePageText(page)}`);
}

// assertWrongTOTPRegistrationKeepsRetryableState proves one typo does not consume CSRF or enrollment state.
async function assertWrongTOTPRegistrationKeepsRetryableState(page, validCodes) {
  const wrongCode = validCodes.includes('000000') ? '999999' : '000000';
  await page.fill('input[name="code"]', wrongCode);
  const responsePromise = page.waitForResponse((response) =>
    response.url().includes('/mfa/totp/register') && response.request().method() === 'POST');
  await page.click('button[type="submit"]');
  const response = await responsePromise;

  assert.equal(response.status(), 200, 'wrong TOTP enrollment code must return a retryable modal');
  assert.equal(response.headers()['hx-redirect'] || '', '', 'wrong TOTP enrollment code must not advance');
  assert.match(await response.text(), /Failed to register TOTP/,
    'wrong TOTP enrollment code must explain the failed verification');
  await page.locator('#error-modal-close').click();
  await page.waitForSelector('#error-modal', {state: 'detached'});
  assert.match(page.url(), /\/mfa\/totp\/register/,
    'wrong TOTP enrollment code must keep the registration page active');
  console.log('ok oidc-totp-registration-wrong-code-retryable');
}

// assertRepeatedTOTPRegistrationIsRejected proves a completed setup cannot be replayed.
async function assertRepeatedTOTPRegistrationIsRejected(page, responseURL, code, csrfToken) {
  const endpoint = new URL(responseURL).pathname;
  const repeated = await page.evaluate(async ({endpoint: path, code: otpCode, csrfToken: csrf}) => {
    const response = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-CSRF-Token': csrf,
      },
      body: new URLSearchParams({code: otpCode}),
    });

    return {
      hxRedirect: response.headers.get('HX-Redirect') || '',
      status: response.status,
    };
  }, {endpoint, code, csrfToken});

  assert.equal(repeated.status, 409, 'repeated successful TOTP enrollment must be rejected as a replay');
  assert.equal(repeated.hxRedirect, '', 'repeated successful TOTP enrollment must not advance again');
  console.log('ok oidc-totp-registration-replay-rejected');
}

async function completeTOTPLogin(page, secret, options = {}) {
  const finalURLPattern = options.expectCallback === false ? /\/login/ : /callback/;
  await completeTOTPChallenge(page, secret, finalURLPattern);
}

// completeDelayedResponseTOTPFailure proves a valid second factor consumes the
// fail-latched challenge without authenticating the browser or issuing a code.
async function completeDelayedResponseTOTPFailure(page, secret) {
  await page.waitForURL(/\/login\/totp|\/login\/mfa|\/login\/webauthn|\/login\/recovery/, {timeout: 15000});
  if (!/\/login\/totp/.test(page.url())) {
    await selectMFAChallenge(page, 'totp');
  }

  const counter = Math.floor(Date.now() / 30000);
  const codes = [counter, counter - 1, counter + 1].map((value) => totp(secret, value));
  for (const code of codes) {
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes('/login/totp') && response.request().method() === 'POST',
    {timeout: 15000});
    await page.fill('input[name="code"]', code);
    await page.click('button[type="submit"]');
    const response = await responsePromise;
    if (response.status() === 401) {
      return response;
    }
    if (response.status() !== 200) {
      throw new Error(
        `delayed-response TOTP failed with status=${response.status()} ` +
        `body=${await compactResponseText(response)} page=${await visiblePageText(page)}`,
      );
    }
  }

  throw new Error(`delayed-response TOTP proof was not accepted at ${page.url()}`);
}

// completeTOTPStepUp finishes TOTP MFA and waits for the protected
// self-service return surface instead of an OIDC callback.
async function completeTOTPStepUp(page, secret, finalURLPattern) {
  await completeTOTPChallenge(page, secret, finalURLPattern);
}

// completeTOTPChallenge drives the browser TOTP page until the server accepts
// the code and redirects to the expected final URL.
async function completeTOTPChallenge(page, secret, finalURLPattern) {
  await page.waitForURL(/\/login\/totp|\/login\/mfa|\/login\/webauthn|\/login\/recovery/, {timeout: 15000});
  if (!/\/login\/totp/.test(page.url())) {
    const totpChoice = page.locator(
      'form[action*="/login/totp"] button, a[href*="/login/totp"]',
    ).first();
    await Promise.all([
      page.waitForURL(/\/login\/totp/, {timeout: 15000}),
      totpChoice.click(),
    ]);
  }

  const counter = Math.floor(Date.now() / 30000);
  const codes = [counter, counter - 1, counter + 1].map((value) => totp(secret, value));

  for (const code of codes) {
    const responsePromise = page.waitForResponse((response) =>
      response.url().includes('/login/totp') && response.request().method() === 'POST',
    {timeout: 15000});
    await page.fill('input[name="code"]', code);
    await page.click('button[type="submit"]');
    const response = await responsePromise;

    if (!response.ok() && response.status() !== 302) {
      throw new Error(
        `TOTP login failed with status=${response.status()} ` +
        `body=${await compactResponseText(response)} page=${await visiblePageText(page)}`,
      );
    }

    const reachedFinalURL = await page.waitForURL(finalURLPattern, {timeout: 3000})
      .then(() => true)
      .catch(() => false);
    if (reachedFinalURL) {
      return;
    }
  }

  throw new Error(`TOTP login did not advance from ${page.url()}: ${await visiblePageText(page)}`);
}

async function completeWebAuthnRegistration(page, options = {}) {
  if (!/\/mfa\/webauthn\/register/.test(page.url())) {
    await page.goto(`${edgeA}/mfa/webauthn/register`);
  }

  await page.fill('#device-name', options.deviceName || 'CDP virtual key');
  const beginResponsePromise = page.waitForResponse((response) =>
    response.url().includes('/mfa/webauthn/register/begin') &&
      response.request().method() === 'GET' &&
      response.status() !== 302,
  {timeout: 15000});
  const finishResponsePromise = page.waitForResponse((response) =>
    response.url().includes('/mfa/webauthn/register/finish') &&
      response.request().method() === 'POST',
  {timeout: 15000}).catch((error) => error);

  let resumeFinish;
  let cookieSnapshotPromise;
  if (options.assertHeavyCookie) {
    let resolveSnapshot;
    cookieSnapshotPromise = new Promise((resolve) => {
      resolveSnapshot = resolve;
    });
    const resumePromise = new Promise((resolve) => {
      resumeFinish = resolve;
    });
    await page.route(webAuthnRegistrationFinishRoute, async (route) => {
      resolveSnapshot(await page.context().cookies(edgeA));
      await resumePromise;
      await route.continue();
    });
  }

  await page.click('#register-button');
  const beginResponse = await beginResponsePromise;
  if (!beginResponse.ok()) {
    if (resumeFinish) {
      resumeFinish();
    }
    throw new Error(
      `WebAuthn registration begin failed with status=${beginResponse.status()} ` +
      `body=${await compactResponseText(beginResponse)} page=${await visiblePageText(page)}`,
    );
  }

  if (cookieSnapshotPromise) {
    const cookies = await cookieSnapshotPromise;
    try {
      assertHeavyWebAuthnCookieSnapshot(cookies);
    } finally {
      resumeFinish();
    }
  }

  const finishResponse = await finishResponsePromise;
  if (finishResponse instanceof Error) {
    throw finishResponse;
  }
  if (!finishResponse.ok()) {
    throw new Error(
      `WebAuthn registration finish failed with status=${finishResponse.status()} ` +
      `body=${await compactResponseText(finishResponse)} page=${await visiblePageText(page)}`,
    );
  }

  await page.waitForURL(/callback|\/mfa\/register\/continue|\/mfa\/register\/home|\/mfa\/recovery\/register|\/mfa\/webauthn\/devices/, {timeout: 15000});
  if (/\/mfa\/register\/continue/.test(page.url())) {
    await page.goto(`${edgeA}/mfa/register/continue`);
    await page.waitForURL(/callback|\/mfa\/recovery\/register|\/mfa\/register\/home/, {timeout: 15000});
  }
}

function heavyOIDCAuthorizeOverrides() {
  return {
    state: base64URL(crypto.randomBytes(512)),
    nonce: base64URL(crypto.randomBytes(256)),
  };
}

function assertHeavyWebAuthnCookieSnapshot(cookies) {
  const primary = cookies.find((cookie) => cookie.name === secureDataCookieName);
  const ceremony = cookies.find((cookie) => cookie.name === webAuthnCeremonyCookieName);

  assert.ok(primary, 'heavy OIDC WebAuthn flow must retain the primary secure cookie');
  assert.ok(primary.value.length < 512,
    `heavy OIDC primary cookie must remain an opaque bounded reference; got ${primary.value.length} bytes`);
  assert.equal(ceremony, undefined,
    'canonical WebAuthn begin must not emit the retired ceremony-reference cookie');
  console.log('ok oidc-heavy-webauthn-browser-cookies-bounded');
}

async function completeRecoveryRegistration(page) {
  if (/callback/.test(page.url())) {
    return [];
  }

  if (!/\/mfa\/recovery\/register/.test(page.url())) {
    await page.goto(`${edgeA}/mfa/register/continue`);
    await page.waitForURL(/callback|\/mfa\/recovery\/register/, {timeout: 15000});
  }

  if (/callback/.test(page.url())) {
    return [];
  }

  const codes = (await page.locator('#recovery-codes-grid div').allInnerTexts())
    .map((value) => value.trim())
    .filter(Boolean);
  const saveResponsePromise = page.waitForResponse((response) => response.url().includes('/mfa/recovery/register/save'));
  await page.click('#download-btn');
  const saveResponse = await saveResponsePromise;
  assert.equal(saveResponse.status(), 200, 'recovery-code save must complete successfully');
  await page.waitForSelector('#continue-btn:not([disabled])');
  await page.click('#continue-btn');
  await page.waitForURL(
    /callback|\/mfa\/register\/continue|\/mfa\/register\/home|\/login\/mfa|\/login\/totp/,
    {timeout: 15000},
  );

  return codes;
}

async function completeWebAuthnLogin(page, base) {
  await completeWebAuthnChallenge(page, base, /callback/);
}

// completeWebAuthnStepUp finishes WebAuthn MFA and waits for the protected
// self-service return surface instead of an OIDC callback.
async function completeWebAuthnStepUp(page, base, finalURLPattern) {
  await completeWebAuthnChallenge(page, base, finalURLPattern);
}

// completeWebAuthnChallenge drives the browser WebAuthn page until the server
// accepts the assertion and redirects to the expected final URL.
async function completeWebAuthnChallenge(page, base, finalURLPattern) {
  await page.waitForURL(/\/login\/webauthn|\/login\/mfa|\/login\/totp|\/login\/recovery/, {timeout: 15000});
  if (!/\/login\/webauthn/.test(page.url())) {
    await selectMFAChallenge(page, 'webauthn');
  }

  let finishResponseError;
  const beginResponsePromise = page.waitForResponse((response) =>
    response.url().includes('/login/webauthn/begin') &&
      response.request().method() === 'GET' &&
      response.status() !== 302,
  {timeout: 15000});
  const finishResponsePromise = page.waitForResponse((response) =>
    response.url().includes('/login/webauthn/finish') &&
      response.request().method() === 'POST',
  {timeout: 15000}).catch((error) => {
    finishResponseError = error;

    return undefined;
  });

  await page.click('#login-button');
  const beginResponse = await beginResponsePromise;
  if (!beginResponse.ok()) {
    await finishResponsePromise;

    throw new Error(
      `WebAuthn login begin failed with status=${beginResponse.status()} ` +
      `body=${await compactResponseText(beginResponse)} page=${await visiblePageText(page)}`,
    );
  }

  const finishResponse = await finishResponsePromise;
  if (finishResponseError) {
    throw finishResponseError;
  }

  if (!finishResponse.ok()) {
    throw new Error(
      `WebAuthn login finish failed with status=${finishResponse.status()} ` +
      `body=${await compactResponseText(finishResponse)} page=${await visiblePageText(page)}`,
    );
  }

  await page.waitForURL(finalURLPattern, {timeout: 15000});
}

// completeRecoveryLogin submits a recovery code and waits for either callback or fail-back to login.
async function completeRecoveryLogin(page, code, options = {}) {
  const expectCallback = options.expectCallback !== false;

  await page.waitForURL(/\/login\/webauthn|\/login\/mfa|\/login\/recovery/, {timeout: 15000});
  if (!/\/login\/recovery/.test(page.url())) {
    await selectMFAChallenge(page, 'recovery');
  }

  const responsePromise = page.waitForResponse((response) =>
    response.url().includes('/login/recovery') && response.request().method() === 'POST',
  {timeout: 15000});
  await page.fill('input[name="code"]', code);
  await page.click('button[type="submit"]');
  const response = await responsePromise;

  if (expectCallback) {
    await page.waitForURL(/callback/, {timeout: 15000});

    return response;
  }

  await page.waitForURL(/\/login/, {timeout: 15000});

  return response;
}

function buildAuthorizeURL(base, clientID, redirectURI, scope, overrides = {}) {
  const url = new URL('/oidc/authorize', base);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', clientID);
  url.searchParams.set('redirect_uri', redirectURI);
  url.searchParams.set('scope', scope);
  url.searchParams.set('state', base64URL(crypto.randomBytes(16)));
  url.searchParams.set('nonce', base64URL(crypto.randomBytes(16)));
  for (const [key, value] of Object.entries(overrides)) {
    if (value === null || value === undefined) {
      url.searchParams.delete(key);
      continue;
    }

    url.searchParams.set(key, value);
  }

  return url.toString();
}

function defaultRedirectURI() {
  return `https://${callbackPublicHost}:${callbackPort}/callback`;
}

async function withCallbackServer(label, run) {
  let resolveCallback;
  const callbackPromise = new Promise((resolve) => {
    resolveCallback = resolve;
  });
  const server = newCallbackServer(resolveCallback);

  await new Promise((resolve) => server.listen(callbackPort, callbackBindHost, resolve));
  const redirectURI = `https://${callbackPublicHost}:${callbackPort}/callback`;

  try {
    const result = await Promise.race([
      Promise.resolve(run(redirectURI, callbackPromise)),
      delay(callbackTimeoutMS).then(() => {
        throw new Error(`${label} OIDC callback timed out`);
      }),
    ]);

    return {...(result || {}), redirectURI};
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

// withPassiveCallbackServer accepts callback navigation without requiring the flow to finish there.
async function withPassiveCallbackServer(run) {
  const server = newCallbackServer(() => undefined);

  await new Promise((resolve) => server.listen(callbackPort, callbackBindHost, resolve));

  try {
    return await run(`https://${callbackPublicHost}:${callbackPort}/callback`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function newCallbackServer(resolveCallback) {
  return https.createServer({
    cert: fs.readFileSync(callbackCert),
    key: fs.readFileSync(callbackKey),
  }, (request, response) => {
    const url = new URL(request.url, `https://${callbackPublicHost}:${callbackPort}`);
    if (url.pathname !== '/callback') {
      response.writeHead(404);
      response.end();
      return;
    }

    resolveCallback({
      code: url.searchParams.get('code') || '',
      error: url.searchParams.get('error') || '',
      errorDescription: url.searchParams.get('error_description') || '',
      state: url.searchParams.get('state') || '',
    });
    response.writeHead(200, {'content-type': 'text/plain'});
    response.end('OK');
  });
}

async function exchangeCode(base, client, code, redirectURI, extraFields = {}) {
  return postForm(`${base}/oidc/token`, {
    grant_type: 'authorization_code',
    client_id: client.id,
    client_secret: client.secret,
    code,
    redirect_uri: redirectURI,
    ...extraFields,
  });
}

async function pollDeviceToken(base, client, deviceCode) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const token = await postForm(`${base}/oidc/token`, {
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      client_id: client.id,
      client_secret: client.secret,
      device_code: deviceCode,
    }, false);

    if (token.access_token) {
      return token;
    }

    await delay(1000);
  }

  throw new Error('device token polling timed out');
}

async function runInvalidDeviceUserCodeAttempt(browser, userCode, okName, logResult = true) {
  const context = await newBrowserContext(browser, edgeA);
  const page = await context.newPage();

  await page.goto(`${edgeA}/oidc/device/verify`);
  await page.fill('input[name="user_code"]', userCode);
  const responsePromise = page.waitForResponse((response) =>
    response.url().includes('/oidc/device/verify') && response.request().method() === 'POST',
  {timeout: 15000});
  await Promise.all([
    page.waitForLoadState('networkidle').catch(() => undefined),
    page.click('button[type="submit"]'),
  ]);
  const response = await responsePromise;
  assert.equal(response.status(), 409, 'invalid device user code must be rejected before login state is created');
  if (logResult) {
    console.log(`ok ${okName}`);
  }

  await context.close();
}

async function submitSameOriginForm(page, pathName, fields) {
  return page.evaluate(async ({pathName: targetPath, fields: formFields}) => {
    const body = new URLSearchParams();
    for (const [key, value] of Object.entries(formFields)) {
      body.append(key, value);
    }

    const response = await fetch(targetPath, {
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body,
    });

    return {
      status: response.status,
      text: await response.text(),
    };
  }, {pathName, fields});
}

// submitSelfServiceMutation sends an HTMX-style MFA self-service mutation.
async function submitSelfServiceMutation(page, method, pathName) {
  const csrfToken = await extractPageCSRFToken(page);

  return page.evaluate(async ({method: requestMethod, pathName: targetPath, csrf}) => {
    const response = await fetch(targetPath, {
      method: requestMethod,
      headers: {
        'content-type': 'application/x-www-form-urlencoded;charset=UTF-8',
        'hx-request': 'true',
        'x-csrf-token': csrf,
      },
      body: new URLSearchParams(),
    });

    return {
      status: response.status,
      text: await response.text(),
      hxRedirect: response.headers.get('HX-Redirect') || response.headers.get('hx-redirect') || '',
    };
  }, {method, pathName, csrf: csrfToken});
}

async function extractCSRFToken(page) {
  return page.locator('input[name="csrf_token"]').inputValue();
}

// extractPageCSRFToken supports normal forms, WebAuthn buttons, and HTMX buttons.
async function extractPageCSRFToken(page) {
  const formToken = await page.locator('input[name="csrf_token"]').first().inputValue({timeout: csrfProbeTimeoutMs}).catch(() => '');
  if (formToken) {
    return formToken;
  }

  const webAuthnToken = await page.locator('[data-webauthn-csrf]').first().getAttribute('data-webauthn-csrf', {timeout: csrfProbeTimeoutMs}).catch(() => '');
  if (webAuthnToken) {
    return webAuthnToken;
  }

  const hxHeaders = await page.locator('[hx-headers]').first().getAttribute('hx-headers', {timeout: csrfProbeTimeoutMs}).catch(() => '');
  if (hxHeaders) {
    const parsed = JSON.parse(hxHeaders);

    return parsed['X-CSRF-Token'] || parsed['x-csrf-token'] || '';
  }

  throw new Error(`no CSRF token found on ${page.url()}`);
}

function duplicateTokenForm(duplicateKey) {
  const form = new URLSearchParams();
  form.append('grant_type', 'authorization_code');
  form.append('client_id', browserClient.id);
  form.append('client_secret', browserClient.secret);
  form.append('code', 'invalid-code');
  form.append('redirect_uri', defaultRedirectURI());
  form.append(duplicateKey, 'attacker-value');

  return form;
}

async function expectJSONBodyOAuthError(url, payload, status, error, okName) {
  const response = await hostAwareFetch(url, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify(payload),
  });
  const text = await response.text();
  const parsed = JSON.parse(text);

  assert.equal(response.status, status, `${okName} returned unexpected HTTP status: ${text}`);
  assert.equal(parsed.error, error, `${okName} returned unexpected OAuth error`);
  console.log(`ok ${okName}`);
}

async function expectIntrospectionInactive(token, okName) {
  const result = await postFormResponse(`${edgeAAPI}/oidc/introspect`, {
    token,
    client_id: browserClient.id,
    client_secret: browserClient.secret,
  });

  assert.equal(result.status, 200, `${okName} returned unexpected HTTP status: ${result.text}`);
  assert.equal(result.payload.active, false, `${okName} must be inactive`);
  console.log(`ok ${okName}`);
}

async function postForm(url, fields, failOnError = true) {
  const result = await postFormResponse(url, fields);
  if (failOnError && !result.ok) {
    throw new Error(`${url} returned ${result.status}: ${JSON.stringify(result.payload)}`);
  }

  return result.payload;
}

async function postFormResponse(url, fields, init = {}) {
  const body = fields instanceof URLSearchParams ? fields : new URLSearchParams(fields);
  const response = await hostAwareFetch(url, {
    ...init,
    method: 'POST',
    headers: {
      ...init.headers,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body,
  });
  const text = await response.text();
  let payload = {};
  if (text !== '') {
    payload = JSON.parse(text);
  }

  return {
    ok: response.ok,
    status: response.status,
    payload,
    text,
  };
}

async function expectFormError(url, fields, status, error, okName, init = {}) {
  const result = await postFormResponse(url, fields, init);

  assert.equal(result.status, status, `${okName} returned unexpected HTTP status: ${result.text}`);
  assert.equal(result.payload.error, error, `${okName} returned unexpected OAuth error`);
  console.log(`ok ${okName}`);
}

async function expectJSONError(url, init, status, error, okName) {
  const response = await hostAwareFetch(url, init);
  const text = await response.text();
  const payload = JSON.parse(text);

  assert.equal(response.status, status, `${okName} returned unexpected HTTP status: ${text}`);
  assert.equal(payload.error, error, `${okName} returned unexpected JSON error`);
  console.log(`ok ${okName}`);
}

async function expectTextResponse(url, status, pattern, okName) {
  const response = await hostAwareFetch(url);
  const text = await response.text();

  assert.equal(response.status, status, `${okName} returned unexpected HTTP status: ${text}`);
  assert.match(text, pattern, `${okName} returned unexpected response body`);
  console.log(`ok ${okName}`);
}

function totp(secret, counter) {
  const key = base32Decode(secret.replace(/\s+/g, ''));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);

  return String(binary % 1000000).padStart(6, '0');
}

function base32Decode(value) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of value.toUpperCase().replace(/=+$/, '')) {
    const index = alphabet.indexOf(char);
    if (index < 0) {
      throw new Error(`invalid base32 character ${char}`);
    }

    bits += index.toString(2).padStart(5, '0');
  }

  const bytes = [];
  for (let offset = 0; offset + 8 <= bits.length; offset += 8) {
    bytes.push(Number.parseInt(bits.slice(offset, offset + 8), 2));
  }

  return Buffer.from(bytes);
}

function base64URL(value) {
  return Buffer.from(value).toString('base64url');
}

function base64URLJSON(value) {
  return base64URL(Buffer.from(JSON.stringify(value)));
}

// tamperBase64URLValue flips one bit while preserving the credential field shape.
function tamperBase64URLValue(value) {
  const decoded = Buffer.from(value || '', 'base64url');
  if (decoded.length === 0) {
    return base64URL(Buffer.from('tampered'));
  }

  decoded[decoded.length - 1] ^= 0x01;

  return base64URL(decoded);
}

function unsignedJWT(header, payload) {
  return `${base64URLJSON(header)}.${base64URLJSON(payload)}.`;
}

function decodeJWTClaims(token) {
  const parts = token.split('.');
  assert.equal(parts.length, 3, 'JWT must have three parts');

  return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
}

function pkceVerifier() {
  return base64URL(crypto.randomBytes(48));
}

function pkceChallenge(verifier) {
  return base64URL(crypto.createHash('sha256').update(verifier).digest());
}

function mutateWebAuthnClientData(body, mutate) {
  body.response = body.response || {};
  const clientData = JSON.parse(Buffer.from(body.response.clientDataJSON, 'base64url').toString('utf8'));
  mutate(clientData);
  body.response.clientDataJSON = base64URL(Buffer.from(JSON.stringify(clientData)));
}

function trace(message) {
  if (process.env.NAUTHILUS_E2E_TRACE === '1') {
    console.log(`trace ${message}`);
  }
}

// waitForMFARegistrationStep waits for the page a finished registration step continues to: nextStep when given,
// otherwise the next registration step, the portal or the client callback.
async function waitForMFARegistrationStep(page, nextStep) {
  await page.waitForURL(
    nextStep || /callback|\/mfa\/webauthn\/register|\/mfa\/recovery\/register|\/mfa\/register\/continue|\/mfa\/register\/home/,
    {timeout: 15000},
  );
}

async function visiblePageText(page) {
  const text = await page.locator('body').innerText().catch(() => '');

  return text.replace(/\s+/g, ' ').trim().slice(0, 500);
}

async function expectPageText(page, pattern) {
  assert.match(await visiblePageText(page), pattern);
}

async function expectWebAuthnError(page, pattern) {
  const text = await page.locator('#error-text').innerText();

  assert.match(text, pattern);
}

// The server answers every rejected login assertion, including a sign-count rollback, with one generic localized
// message; verification details stay in the log and must never reach the browser.
const webAuthnLoginRejectedText = 'The security key could not be verified. Please try again.';

async function expectWebAuthnRejected(page) {
  const text = await page.locator('#error-text').innerText();

  assert.equal(text.trim(), webAuthnLoginRejectedText);
}

async function traceCookieSizes(page, label) {
  if (process.env.NAUTHILUS_E2E_TRACE !== '1') {
    return;
  }

  const cookies = await page.context().cookies(edgeA);
  for (const cookie of cookies) {
    console.log(`trace cookie ${label} ${cookie.name} length=${cookie.value.length}`);
  }
}

async function compactResponseText(response) {
  const text = await response.text().catch(() => '');

  return text.replace(/\s+/g, ' ').trim().slice(0, 500);
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

main().catch((error) => {
  console.error(error);

  if (pageAnswerGuard.describe() !== '') {
    console.error(pageAnswerGuard.describe());
  }
  process.exitCode = 1;
});
