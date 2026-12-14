'use strict';

// Guards that hold for every scenario of the browser E2E instead of one: every page the IdP answers is an HTML page
// with content, no answer becomes a file download, and every route of the IdP router is reached by some scenario.

const fs = require('node:fs');
const path = require('node:path');

// PageAnswerGuard fails a scenario at once when the IdP answers a page navigation with something a browser does not
// render as a page. Browsers differ there: Chromium shows an empty answer as a blank page, Safari offers it as a
// download, so the guard checks the answer itself instead of the browser's reaction to it.
class PageAnswerGuard {
  constructor(isIdPURL) {
    this.isIdPURL = isIdPURL;
    this.violations = [];
    this.pending = new Set();
  }

  // attach watches the navigations and downloads of every page of the browser context. A download the page script
  // builds itself, such as the recovery-code PDF, comes from a blob: or data: URL and is deliberate; a download of a
  // server URL means the browser did not take an answer for a page.
  attach(context) {
    context.on('page', (page) => {
      page.on('download', (download) => {
        if (!/^(blob|data):/.test(download.url())) {
          this.fail(page, `the browser downloaded ${download.url()} as "${download.suggestedFilename()}"`);
        }
      });
    });
    context.on('response', (response) => {
      const inspection = this.inspect(response).catch((error) => {
        this.violations.push(`inspecting ${response.url()} failed: ${error.message}`);
      }).finally(() => this.pending.delete(inspection));

      this.pending.add(inspection);
    });
  }

  // settled waits for the answers still being inspected, so a violation of the last scenario is not missed.
  async settled() {
    await Promise.all([...this.pending]);
  }

  // inspect checks one answer: an IdP page navigation that is not a redirect must be HTML with a body.
  async inspect(response) {
    const request = response.request();
    const status = response.status();

    if (!request.isNavigationRequest() || !this.isIdPURL(response.url()) || (status >= 300 && status < 400)) {
      return;
    }

    const label = `${request.method()} ${response.url()} answered ${status}`;
    const contentType = response.headers()['content-type'] || '';

    if (!contentType.startsWith('text/html')) {
      this.fail(response.frame().page(), `${label} with content type "${contentType}" instead of an HTML page`);

      return;
    }

    if (response.headers()['content-length'] === '0') {
      this.fail(response.frame().page(), `${label} with an empty HTML page`);

      return;
    }

    const body = await response.body().catch(() => null);

    // A navigation the page already left may have no body to read; its content type and length were checked above.
    if (body !== null && body.toString('utf8').trim() === '') {
      this.fail(response.frame().page(), `${label} with an empty HTML page`);
    }
  }

  // fail records a violation and closes the page, so the waiting scenario stops with the reason instead of a timeout.
  fail(page, reason) {
    this.violations.push(reason);
    page.close({reason: `page answer guard: ${reason}`}).catch(() => undefined);
  }

  // describe lists the violations so far, or returns an empty string when there are none.
  describe() {
    return this.violations.length > 0 ? `page answer guard:\n  - ${this.violations.join('\n  - ')}` : '';
  }

  // assertClean fails when any page answer broke the rule, also one no scenario waited for.
  assertClean() {
    if (this.violations.length > 0) {
      throw new Error(this.describe());
    }
  }
}

// RouteCoverage records which routes of the IdP router the E2E reaches, by the browser or by Node-side requests, and
// fails when a route of the inventory was never reached. server/router keeps the inventory equal to the router. A
// route counts only when it answered: 404 and 405 may come from the router itself, and a server error proves nothing.
class RouteCoverage {
  constructor(inventory, isIdPURL) {
    this.isIdPURL = isIdPURL;
    this.routes = inventory.routes.map((route) => new InventoryRoute(route));
    this.reached = new Set();
  }

  // load reads the route inventory file.
  static load(file, isIdPURL) {
    return new RouteCoverage(JSON.parse(fs.readFileSync(file, 'utf8')), isIdPURL);
  }

  // attach records every answer the browser context receives.
  attach(context) {
    context.on('response', (response) => {
      this.record(response.request().method(), response.url(), response.status());
    });
  }

  // record marks the route an answered request to the IdP reached. Requests to paths outside the inventory, such as
  // static assets, reach no route.
  record(method, url, status) {
    if (!this.isIdPURL(url) || status === 404 || status === 405 || status >= 500) {
      return;
    }

    const route = this.match(method.toUpperCase(), new URL(url).pathname);
    if (route) {
      this.reached.add(route.key);
    }
  }

  // match resolves a request the way Gin does: segment by segment, a static segment wins over a parameter and a
  // parameter over a catch-all, so /login/totp reaches the TOTP step and not the localized login page.
  match(method, pathname) {
    let best = null;

    for (const route of this.routes) {
      const rank = route.match(method, pathname);
      if (rank !== null && (best === null || InventoryRoute.compareRanks(rank, best.rank) < 0)) {
        best = {route, rank};
      }
    }

    return best ? best.route : null;
  }

  // assertComplete writes the coverage report and fails when a route that is neither exempt nor optional in this run
  // was never reached.
  assertComplete(reportFile, available) {
    const missing = this.routes.filter((route) => route.required(available) && !this.reached.has(route.key));

    fs.mkdirSync(path.dirname(reportFile), {recursive: true});
    fs.writeFileSync(reportFile, `${JSON.stringify({
      reached: [...this.reached].sort(),
      missing: missing.map((route) => route.key),
    }, null, 2)}\n`);

    if (missing.length > 0) {
      throw new Error(`route coverage: the E2E never reached these IdP routes (report in ${reportFile}):\n  - `
        + `${missing.map((route) => route.key).join('\n  - ')}`);
    }
  }
}

// InventoryRoute is one route of the inventory with the path patterns the router serves for it.
class InventoryRoute {
  constructor({method, path: routePath, localized = false, exempt = '', requires = ''}) {
    this.method = method;
    this.key = `${method} ${routePath}`;
    this.exempt = exempt;
    this.requires = requires;
    this.patterns = [routePath];

    if (localized) {
      this.patterns.push(`${routePath.replace(/\/$/, '')}/{languageTag}`);
    }

    this.patterns = this.patterns.map((pattern) => ({
      regex: new RegExp(`^${pattern.split('/').map(InventoryRoute.segmentPattern).join('/')}$`),
      rank: pattern.split('/').map(InventoryRoute.segmentRank),
    }));
  }

  // segmentRank orders the kinds of a path segment by Gin's priority: static, then parameter, then catch-all.
  static segmentRank(segment) {
    if (segment.startsWith('{')) {
      return 1;
    }

    return segment.startsWith('*') ? 2 : 0;
  }

  // compareRanks compares two segment ranks position by position; the first difference decides.
  static compareRanks(left, right) {
    for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
      if (left[index] !== right[index]) {
        return left[index] - right[index];
      }
    }

    return left.length - right.length;
  }

  // segmentPattern turns one path segment into a regular expression: {name} matches one segment, *name the rest.
  static segmentPattern(segment) {
    if (segment.startsWith('{')) {
      return '[^/]+';
    }

    if (segment.startsWith('*')) {
      return '.+';
    }

    return segment.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  // match returns the segment rank of the best matching pattern, or null when none matches.
  match(method, pathname) {
    if (method !== this.method) {
      return null;
    }

    const ranks = this.patterns.filter((pattern) => pattern.regex.test(pathname)).map((pattern) => pattern.rank);

    return ranks.length > 0 ? ranks.sort(InventoryRoute.compareRanks)[0] : null;
  }

  // required says whether this run must reach the route: exempt routes never, optional ones only when available.
  required(available) {
    return this.exempt === '' && (this.requires === '' || available.has(this.requires));
  }
}

module.exports = {PageAnswerGuard, RouteCoverage};
