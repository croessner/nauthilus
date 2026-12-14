'use strict';

// Offline checks of the suite-wide guards in e2e-guards.js, run before the browser E2E starts.
const assert = require('node:assert/strict');
const {EventEmitter} = require('node:events');
const {PageAnswerGuard, RouteCoverage} = require('./e2e-guards');

const idp = 'https://idp.example.test';
const isIdPURL = (url) => new URL(url).origin === idp;

// checkRouteMatching proves that a request reaches the route Gin would pick and that localized and wildcard routes
// match their aliases.
function checkRouteMatching() {
  const coverage = new RouteCoverage({routes: [
    {method: 'GET', path: '/', localized: false},
    {method: 'GET', path: '/login', localized: true},
    {method: 'GET', path: '/login/totp', localized: true},
    {method: 'POST', path: '/mfa/webauthn/device/{id}/name', localized: true},
    {method: 'GET', path: '/.well-known/oauth-authorization-server/*issuerPath'},
    {method: 'GET', path: '/saml/sso', requires: 'saml'},
    {method: 'GET', path: '/oidc/jwks', exempt: 'not reachable'},
  ]}, isIdPURL);

  const key = (method, url) => coverage.match(method, new URL(url, idp).pathname)?.key ?? null;

  assert.equal(key('GET', '/login/totp'), 'GET /login/totp', 'a static route wins over the localized login page');

  // Gin decides segment by segment: the static second segment wins although both patterns have one parameter.
  const tie = new RouteCoverage({routes: [
    {method: 'GET', path: '/a/{id}/x'},
    {method: 'GET', path: '/a/b/{name}'},
  ]}, isIdPURL);
  assert.equal(tie.match('GET', '/a/b/x').key, 'GET /a/b/{name}');
  assert.equal(key('GET', '/login/de'), 'GET /login');
  assert.equal(key('GET', '/login/totp/de'), 'GET /login/totp');
  assert.equal(key('POST', '/mfa/webauthn/device/abc/name/de'), 'POST /mfa/webauthn/device/{id}/name');
  assert.equal(key('GET', '/.well-known/oauth-authorization-server/a/b'),
    'GET /.well-known/oauth-authorization-server/*issuerPath');
  assert.equal(key('GET', '/favicon.ico'), null, 'a route without a localized alias does not take a language tag');
  assert.equal(key('POST', '/login'), null, 'the method is part of the route');

  coverage.record('GET', `${idp}/login/de`, 200);
  coverage.record('GET', 'https://sp.example.test/login', 200);
  coverage.record('GET', `${idp}/login/totp`, 404);
  coverage.record('GET', `${idp}/login/totp/de`, 503);
  assert.deepEqual([...coverage.reached], ['GET /login'], 'only answered IdP requests count');

  const required = coverage.routes.filter((route) => route.required(new Set())).map((route) => route.key);
  assert.ok(!required.includes('GET /oidc/jwks'), 'an exempt route is never required');
  assert.ok(!required.includes('GET /saml/sso'), 'an optional route is required only when its part runs');
  assert.ok(coverage.routes.find((route) => route.key === 'GET /saml/sso').required(new Set(['saml'])));
  console.log('ok e2e-route-coverage-matching');
}

// fakeResponse builds the part of a Playwright response the page answer guard reads.
function fakeResponse({url, status = 200, contentType, contentLength, body = '<html>page</html>', navigation = true, page}) {
  return {
    url: () => url,
    status: () => status,
    headers: () => ({
      ...(contentType === undefined ? {} : {'content-type': contentType}),
      ...(contentLength === undefined ? {} : {'content-length': contentLength}),
    }),
    body: async () => Buffer.from(body),
    frame: () => ({page: () => page}),
    request: () => ({isNavigationRequest: () => navigation, method: () => 'GET'}),
  };
}

// fakePage records whether the guard closed it.
function fakePage() {
  const page = new EventEmitter();
  page.closedWith = null;
  page.close = async ({reason}) => {
    page.closedWith = reason;
  };

  return page;
}

// checkPageAnswerGuard proves that bare, empty and downloaded answers fail and that pages, redirects, script requests
// and foreign hosts pass.
async function checkPageAnswerGuard() {
  const passing = [
    {url: `${idp}/login/de`, contentType: 'text/html; charset=utf-8'},
    {url: `${idp}/login/de`, status: 302},
    {url: `${idp}/login/totp/de`, status: 409, navigation: false},
    {url: 'https://sp.example.test/callback', contentType: 'text/plain'},
  ];

  for (const answer of passing) {
    const guard = new PageAnswerGuard(isIdPURL);
    const page = fakePage();
    await guard.inspect(fakeResponse({...answer, page}));
    assert.doesNotThrow(() => guard.assertClean(), `${answer.url} ${answer.status ?? 200} must pass`);
    assert.equal(page.closedWith, null);
  }

  const failing = [
    {url: `${idp}/login/totp/de`, status: 409},
    {url: `${idp}/login/de`, contentType: 'text/html', contentLength: '0'},
    {url: `${idp}/login/de`, contentType: 'application/json', body: '{}'},
    {url: `${idp}/login/de`, contentType: 'text/html', body: ' \n'},
  ];

  for (const answer of failing) {
    const guard = new PageAnswerGuard(isIdPURL);
    const page = fakePage();
    await guard.inspect(fakeResponse({...answer, page}));
    assert.throws(() => guard.assertClean(), /page answer guard/, `${answer.url} must fail`);
    assert.match(page.closedWith, /page answer guard/, 'the guard stops the scenario by closing its page');
  }

  const guard = new PageAnswerGuard(isIdPURL);
  const context = new EventEmitter();
  const page = fakePage();
  guard.attach(context);
  context.emit('page', page);
  page.emit('download', {url: () => `${idp}/login/totp/de`, suggestedFilename: () => 'de'});
  assert.throws(() => guard.assertClean(), /downloaded .*"de"/, 'a download fails the run');

  // An answer whose body arrives after the last scenario still counts once the guard has settled.
  const lateGuard = new PageAnswerGuard(isIdPURL);
  const lateContext = new EventEmitter();
  lateGuard.attach(lateContext);
  lateContext.emit('response', {
    ...fakeResponse({url: `${idp}/login/de`, contentType: 'text/html', page: fakePage()}),
    body: () => new Promise((resolve) => setTimeout(() => resolve(Buffer.from('')), 20)),
  });
  assert.doesNotThrow(() => lateGuard.assertClean(), 'the late answer is still being inspected');
  await lateGuard.settled();
  assert.throws(() => lateGuard.assertClean(), /empty HTML page/, 'settled waits for the late answer');

  const pdfGuard = new PageAnswerGuard(isIdPURL);
  const pdfContext = new EventEmitter();
  const pdfPage = fakePage();
  pdfGuard.attach(pdfContext);
  pdfContext.emit('page', pdfPage);
  pdfPage.emit('download', {url: () => `blob:${idp}/0305bd26`, suggestedFilename: () => 'recovery-codes.pdf'});
  assert.doesNotThrow(() => pdfGuard.assertClean(), 'a download the page script builds itself is deliberate');
  console.log('ok e2e-page-answer-guard');
}

module.exports = checkPageAnswerGuard().then(checkRouteMatching);
