// The cookie cases of the web platform tests, and the cases of the Public Suffix List, against
// the jar of this library (jar.c). Run by tools/oracle/cookies.sh:
//
//     node cookies.mjs <directory with wpt/, psl.dat and test_psl.txt> >jar's input <jar's output
//
// The cases are pages that ask a browser and a server. This is as much of both as they need:
// `fetch` knows what the test server's programs do, `document.cookie` is the jar as a script
// sees it, and a frame is a page of its own. Nothing goes over a network. What is looked at is
// what the jar keeps and what it gives; which requests a browser makes is not.

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const DIR = process.argv[2];
const WPT = path.join(DIR, 'wpt');
const HOST = 'web-platform.test';
const HTTP = 8000, HTTPS = 8443;

// Files that are not run, and why.
const LEFT_OUT = {
  'attributes/domain.sub.html': 'only opens attributes/resources/domain-child.sub.html',
  'domain/domain-attribute-idn-host.sub.https.html': 'only opens domain/support/idn-child.sub.https.html',
  'samesite/multiple-samesite-attributes.https.html':
    'about which requests of windows, frames and redirects are of the same site; tests/unit has SameSite',
};
// Where a file's page is, when that is not its own path at the test's host.
const PAGES = {
  'attributes/resources/domain-child.sub.html': ['http', 'www.' + HOST],
  'ordering/resources/ordering-child.sub.html': ['http', 'www.' + HOST],
  'attributes/resources/secure-non-secure-child.html': ['http', HOST],
  'size/attributes.www.sub.html': ['http', 'www.' + HOST],
  'domain/support/idn-child.sub.https.html': ['https', 'xn--lve-6lad.' + HOST],
};

// Cases whose answer is another one here, with the reason: <file> <case> -> why. A case here
// that passes is a failure too.
const KNOWN = new Map(fs.readFileSync(new URL('cookies-known-differences.tsv', import.meta.url), 'utf8')
  .split('\n').filter((l) => l && !l.startsWith('#')).map((l) => {
    const [file, name, why] = l.split('\t');
    if (!why || why.length < 20) throw new Error('a difference needs its reason: ' + l);
    return [file + '\t' + name, why];
  }));

// ---- The jar ----------------------------------------------------------------------------

const hex = (s) => s.length ? Buffer.from(s, 'latin1').toString('hex') : '-';
const plain = (s) => s === '-' ? '' : Buffer.from(s, 'hex').toString('latin1');
const utf8 = (s) => Buffer.from(s, 'utf8').toString('latin1');
const text = (s) => Buffer.from(s, 'latin1').toString('utf8');

function jar(line) {
  fs.writeSync(1, line + '\n');
  const parts = [];
  const some = Buffer.alloc(65536);
  for (;;) {
    const n = fs.readSync(0, some);
    if (n === 0) throw new Error('the jar is gone');
    parts.push(some.toString('latin1', 0, n));
    if (some[n - 1] === 10) return parts.join('').slice(0, -1);
  }
}
const receive = (script, url, field) => jar(`S ${script} ${hex(url)} ${hex(field)}`) === '1';
const send = (script, url) => plain(jar(`G ${script} ${hex(url)}`));

// ---- The test server ----------------------------------------------------------------------

// The octets of a parameter, one to a character.
function parameter(query, name) {
  for (const part of query.replace(/^\?/, '').split('&')) {
    const at = part.indexOf('=');
    if ((at < 0 ? part : part.slice(0, at)) === name) {
      return at < 0 ? '' : part.slice(at + 1).replace(/%([0-9a-fA-F]{2})/g,
        (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
  }
  return null;
}

function idn(q, host) {
  const names = {'utf8': utf8('élève.'), 'utf8-dot': utf8('élève。'),
    'wrong-utf8': utf8('ÿlève.'), 'punycode': 'xn--lve-6lad.',
    'wrong-punycode': 'xn--lve-6la7i.', 'invalid-byte': utf8('élève') + '\xFF.'};
  for (const [name, below] of Object.entries(names)) {
    if (parameter(q, 'set-' + name) !== null) return `${name}=set;Domain=${below}${host}`;
    if (parameter(q, 'delete-' + name) !== null) {
      return `${name}=unset;Max-Age=0;Domain=${below}${host}`;
    }
  }
  return null;
}

// What the server says, after the jar has taken what it set.
function serve(url) {
  const at = url.pathname.split('/').pop();
  const sent = send(0, url.href);
  if (at === 'cookie.py') {
    const all = JSON.parse(parameter(url.search, 'set'));
    for (const one of Array.isArray(all) ? all : [all]) receive(0, url.href, one);
    return '';
  }
  if (at === 'set.py') {
    receive(0, url.href, parameter('x=' + url.search.slice(1).replace(/&/g, '%26'), 'x'));
    return '';
  }
  if (at === 'list.py') {
    const all = {};
    for (const pair of sent === '' ? [] : sent.split('; ')) {
      const eq = pair.indexOf('=');
      all[text(pair.slice(0, Math.max(eq, 0)))] = text(pair.slice(eq + 1));
    }
    return JSON.stringify(all);
  }
  if (at === 'echo.py') return text(sent);
  if (at === 'cookie_helper.py') return 'cookie=' + encodeURIComponent(text(sent));
  if (at === 'idn.py') {
    const field = idn(url.search, parameter(url.search, 'host'));
    if (field !== null) receive(0, url.href, field);
    return field === null ? text(sent) || 'no cookies' : field.includes('=set;') ? 'set' : 'delete';
  }
  throw new Error('the server has no ' + url.pathname);
}

// ---- The browser --------------------------------------------------------------------------

class Failed extends Error {}

function page(address) {
  const url = new URL(address);
  return {
    location: Object.assign(Object.create(null), {
      href: url.href, origin: url.origin, hostname: url.hostname, pathname: url.pathname,
      protocol: url.protocol}),
    get cookie() { return text(send(1, url.href)); },
    set cookie(c) { receive(1, url.href, utf8(String(c))); },
  };
}

// What the frames of these pages are asked to do.
function frame(address, window) {
  const document = page(address);
  return {
    document, location: document.location,
    getCookies: () => document.cookie,
    expireCookies: async () => { jar('C'); },
    setCookie: (name, where) => { document.cookie = `${name}=1; Path=${where}`; },
    isCookieSet: (name) => document.cookie.split('; ').find((p) => p.startsWith(name + '=')) ?? null,
    fetchCookieThen: async (name, where) => window.fetch(
      new URL(`/cookies/resources/set.py?${name}=1;%20Path=${where}`, address).href),
  };
}

async function run(file) {
  const [scheme, host] = PAGES[file] ?? [file.includes('.https.') ? 'https' : 'http', HOST];
  const address = `${scheme}://${host}:${scheme === 'https' ? HTTPS : HTTP}/cookies/${file}`;
  const results = [];
  const whenDone = [];
  const queue = [];
  const listeners = [];

  const done = (name, why) => {
    results.push({name, why});
    for (const f of whenDone) f();
  };
  const finish = async (t, why) => {
    for (const c of t.cleanups.reverse()) await c();
    jar('C');
    done(t.name, why);
  };
  const make = (name) => ({name, cleanups: [], add_cleanup(f) { this.cleanups.push(f); }});
  const say = (e) => e instanceof Failed ? e.message : String(e?.stack ?? e);
  // One that says itself when it is over.
  const asynchronous = (name) => {
    let over;
    const t = make(name);
    t.ended = new Promise((r) => { over = r; });
    t.step = (f) => { try { return f.call(t, t); } catch (e) { over(say(e)); } };
    t.step_func = (f) => (...a) => { try { return f.apply(t, a); } catch (e) { over(say(e)); } };
    t.step_func_done = (f) => (...a) => { t.step_func(f)(...a); over(null); };
    t.unreached_func = () => () => over('not to be reached');
    t.done = () => over(null);
    return t;
  };
  const fail = (why, what) => { throw new Failed(what === undefined ? why : `${why} (${what})`); };
  const window = {
    URL, encodeURIComponent, decodeURIComponent, setTimeout, console, Promise, JSON,
    document: page(address),
    fetch: async (to) => {
      const at = new URL(to, address);
      const body = serve(at);
      return {ok: true, text: async () => body, json: async () => JSON.parse(body)};
    },
    navigator: {serviceWorker: {register: async () => ({active: {state: 'activated'}, unregister: async () => true})}},
    test_driver: {delete_all_cookies: async () => { jar('C'); }},
    addEventListener: (type, f) => listeners.push(f),
    removeEventListener: (type, f) => listeners.splice(listeners.indexOf(f), 1),
    promise_setup: (f) => queue.push(async () => { await f(); }),
    promise_test: (f, name) => queue.push(async () => {
      const t = make(name);
      let why = null;
      try { await f(t); } catch (e) { why = say(e); }
      await finish(t, why);
    }),
    test: (f, name) => queue.push(async () => {
      const t = make(name);
      let why = null;
      try { f(t); } catch (e) { why = say(e); }
      done(name, why);
    }),
    async_test: (f, name) => {
      const t = asynchronous(typeof f === 'function' ? name : f);
      queue.push(async () => {
        if (typeof f === 'function') t.step(f);
        const late = setTimeout(() => t.unreached_func()(), 5000);
        const why = await t.ended;
        clearTimeout(late);
        if (typeof f === 'function') done(t.name, why); else await finish(t, why);
      });
      return t;
    },
    add_result_callback: (f) => whenDone.push(f),
    add_completion_callback: () => {},
    assert_equals: (a, b, why) => { if (!Object.is(a, b)) fail(`${JSON.stringify(a)}, not ${JSON.stringify(b)}`, why); },
    assert_not_equals: (a, b, why) => { if (Object.is(a, b)) fail(`it is ${JSON.stringify(a)}`, why); },
    assert_true: (a, why) => { if (a !== true) fail(`${a}, not true`, why); },
    assert_false: (a, why) => { if (a !== false) fail(`${a}, not false`, why); },
    // resources/cookie-helper.sub.js
    SECURE_SUBDOMAIN_ORIGIN: `https://www1.${HOST}:${HTTPS}`,
    SECURE_CROSS_SITE_ORIGIN: `https://not-${HOST}:${HTTPS}`,
    CROSS_SITE_HOST: 'not-' + HOST,
    assert_dom_cookie: (name, value, there) => {
      const has = window.document.cookie.split('; ').includes(`${name}=${value}`);
      if (has !== there) fail(`the script has ${window.document.cookie}`);
    },
  };
  window.document.location = window.location = page(address).location;
  window.origin = window.location.origin;
  window.self = window.window = window;
  window.document.createElement = () => {
    const at = {style: '', heard: {}};
    at.addEventListener = (type, f) => { at.heard[type] = f; };
    at.remove = () => {};
    return at;
  };
  const appended = (f) => setTimeout(() => {
    const to = new URL(f.src, address);
    f.contentWindow = frame(to.href, window);
    if (to.pathname.includes('/resources/probe/')) {
      const event = {source: f.contentWindow,
        data: {path: to.pathname, cookie: f.contentWindow.document.cookie}};
      for (const l of [...listeners]) l(event);
      return;
    }
    if (to.pathname.endsWith('/set.py')) serve(to);
    (f.onload ?? f.heard.load)({target: f});
  }, 0);
  window.document.body = {appendChild: appended};
  window.document.getElementsByTagName = () => [window.document.body];

  // The pages' own helpers, as far as they are about a browser's.
  const near = (name) => new URL(name, address).href;
  const setting = near('/cookies/resources/cookie.py');
  const several = (c) => Array.isArray(c) ? c : [c];
  const helpers = {
    setTestContextUsingRootWindow: () => {},
    httpCookieTest: (cookie, expected, name, defaultPath = true, mayFail = false) => window.promise_test(async () => {
      jar('C');
      // HTTP has no such field (RFC 9110 section 5.5), and the case allows that.
      if (mayFail && /[\0\r\n]/.test(cookie)) return;
      // A line feed is the end of a field, wherever it came from.
      for (const c of several(cookie)) receive(0, setting, utf8(c.split('\n')[0]));
      const at = defaultPath ? near('/cookies/resources/echo-cookie.html') : address;
      window.assert_equals(page(at).cookie, expected);
    }, name),
    httpRedirectCookieTest: (cookie, expected, name, to) => window.promise_test(async () => {
      jar('C');
      for (const c of several(cookie)) receive(0, setting, utf8(c));
      window.assert_equals(page(near(to)).cookie, expected);
    }, name),
    domCookieTest: (cookie, expected, name) => window.promise_test(async () => {
      jar('C');
      for (const c of several(cookie)) window.document.cookie = c;
      window.assert_equals(window.document.cookie, expected);
    }, name),
    set_prefixed_cookie_via_dom_test: (o) => window.promise_test(async () => {
      window.document.cookie = `${o.prefix}case=1; ${o.params}`;
      const at = near('/cookies/resources/list.py');
      window.assert_dom_cookie(o.prefix + 'case', '1', o.shouldExistInDOM);
      window.assert_equals(send(0, at) === `${o.prefix}case=1`, o.shouldExistViaHTTP);
    }, o.title),
    set_prefixed_cookie_via_http_test: (o) => window.promise_test(async () => {
      receive(0, `${o.origin}/cookies/resources/set.py`, `${o.prefix}case=1; ${o.params}`);
      window.assert_equals(
        send(0, `${o.origin}/cookies/resources/list.py`) === `${o.prefix}case=1`, o.shouldExistViaHTTP);
    }, o.title),
  };

  const source = fs.readFileSync(path.join(WPT, file), 'utf8');
  const fill = (s) => s.replaceAll('{{host}}', HOST).replaceAll('{{ports[http][0]}}', String(HTTP))
    .replace(/\{\{domains\[([a-z0-9.]+)\]\}\}/g, (_, n) => `${n}.${HOST}`);
  const headers = path.join(WPT, file + '.sub.headers');
  if (fs.existsSync(headers)) {
    for (const l of fill(fs.readFileSync(headers, 'utf8')).split('\n')) {
      const m = /^Set-Cookie: (.*)$/.exec(l);
      if (m) receive(0, address, m[1]);
    }
  }
  const scripts = file.endsWith('.js') ? [source]
    : [...source.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
  if (scripts.length === 0) throw new Error(file + ' has no script');
  const context = vm.createContext(window);
  for (const helper of ['cookie-test.js', 'testharness-helpers.js']) {
    vm.runInContext(fs.readFileSync(path.join(WPT, 'resources', helper), 'utf8'), context);
  }
  Object.assign(window, helpers);
  for (const s of scripts) vm.runInContext(fill(s), context, {filename: file});
  for (let i = 0; i < queue.length; i++) await queue[i]();
  jar('C');
  return results;
}

// ---- All of them ----------------------------------------------------------------------------

const files = fs.readdirSync(WPT, {recursive: true}).filter((f) => /\.(html|js)$/.test(f) &&
  !f.startsWith('resources/')).sort();
let cases = 0, failed = 0, differ = 0;
const seen = new Set();
for (const file of files) {
  if (LEFT_OUT[file]) {
    console.error(`left out: ${file}: ${LEFT_OUT[file]}`);
    continue;
  }
  const results = await run(file);
  if (results.length === 0) {
    failed++;
    console.error(`${file}: it has no case`);
  }
  for (const {name, why} of results) {
    const key = file + '\t' + name;
    cases++;
    seen.add(key);
    if (why === null ? KNOWN.has(key) : !KNOWN.has(key)) {
      failed++;
      console.error(`${file}: ${JSON.stringify(name)}: ${why ?? 'it passes, and is listed as one that differs'}`);
    }
    differ += why !== null && KNOWN.has(key) ? 1 : 0;
  }
}
for (const key of KNOWN.keys()) {
  if (!seen.has(key)) {
    failed++;
    console.error(`${JSON.stringify(key)}: a line without a case`);
  }
}
console.error(`web platform tests: ${cases} cases of ${files.length} files, ${differ} differ as listed`);

// The list's own cases: checkPublicSuffix(<host>, <what is registered, or null>).
let suffixes = 0;
for (const line of fs.readFileSync(path.join(DIR, 'test_psl.txt'), 'utf8').split('\n')) {
  const m = /^checkPublicSuffix\((null|'([^']*)'), (null|'([^']*)')\);/.exec(line);
  if (!m) {
    if (/^\s*[^/\s]/.test(line)) throw new Error('not a case: ' + line);
    continue;
  }
  if (m[1] === 'null') continue; // no host at all
  suffixes++;
  // A host here is as a URL has it: in lower case and in ASCII. One that a URL cannot have is
  // asked for as it is.
  const ascii = (s) => { try { return new URL(`https://${s}/`).hostname; } catch { return s; } };
  const got = plain(jar(`R ${hex(ascii(m[2]))}`));
  const want = m[4] === undefined ? '' : ascii(m[4]);
  if (got !== want) {
    failed++;
    console.error(`public suffixes: ${m[2]}: ${got || 'nothing'}, not ${want || 'nothing'}`);
  }
}
console.error(`public suffixes: ${suffixes} cases`);
if (suffixes < 50 || cases < 200) {
  failed++;
  console.error('that is too few: the cases were not found');
}
console.error(`cookies: ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
