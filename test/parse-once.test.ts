// How many times each public question parses the body it is handed, counted at
// the parser itself. Its own file because `vi.mock` replaces `htmlparser2` for
// every module a test file loads, and the rest of the suite should run against
// the real one.
//
// The regression: Sarv Inbox froze for 51 seconds opening a 56-reply Gmail
// thread whose newest message was 2.7 MB of HTML, and a profile put the time
// in `assessEmailSecurity` — which read that body three times, once each
// through `linkMismatches`, `summarizeLinkDomains` and `linkDomainsAllMatch`.
// Parsing is the expensive part of every check here, so the count is the
// thing to pin: a refactor that quietly brings a second parse back costs a
// shield another full read of every long thread, and no answer changes to
// show it.
import type * as Htmlparser2 from 'htmlparser2';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const parses = vi.hoisted(() => ({ count: 0 }));

vi.mock('htmlparser2', async (importOriginal) => {
  const actual = await importOriginal<typeof Htmlparser2>();
  class CountingParser extends actual.Parser {
    constructor(...args: ConstructorParameters<typeof actual.Parser>) {
      super(...args);
      parses.count += 1;
    }
  }
  return { ...actual, Parser: CountingParser };
});

const { assessEmailSecurity } = await import('../src/security.js');
const {
  assessLinks,
  assessPhishing,
  linkDomains,
  linkDomainsAllMatch,
  linkMismatches,
  summarizeLinkDomains,
} = await import('../src/links.js');
const { assessContentSignals, bodyContent } = await import('../src/content/rules.js');
const { scan } = await import('../src/scan.js');
const { replyChain } = await import('./reply-chain-fixture.js');

const PASS = { spf: 'pass', dkim: 'pass', dmarc: 'pass', overall: 'pass' } as const;
const SENDER = { fromName: 'Alice Example', fromAddress: 'alice@example.net' };
const HOME = '<p>See <a href="https://example.net/docs">our docs</a>.</p>';
const DECEPTIVE = '<p><a href="https://evil.ru/x">paypal.com</a></p>';

/** How many parsers `run` constructed. */
function parsesDuring(run: () => unknown): number {
  const before = parses.count;
  run();
  return parses.count - before;
}

beforeEach(() => {
  parses.count = 0;
});

describe('assessEmailSecurity reads the body once', () => {
  // The path that used to read it three times: a clean, authenticated message
  // gets as far as the verified/authenticated decision, and each of the three
  // link questions on the way parsed the HTML for itself.
  it('on the way to the top level', () => {
    let level = '';
    expect(
      parsesDuring(() => {
        level = assessEmailSecurity({ ...SENDER, auth: PASS, html: HOME }).level;
      }),
    ).toBe(1);
    expect(level).toBe('verified');
  });

  // A deceptive link stops it at caution before the last question is asked;
  // that path used to read the body twice.
  it('when a deceptive link stops it at caution', () => {
    let level = '';
    expect(
      parsesDuring(() => {
        level = assessEmailSecurity({ ...SENDER, auth: PASS, html: DECEPTIVE }).level;
      }),
    ).toBe(1);
    expect(level).toBe('caution');
  });

  // THE regression, at its real size: one read of the 2.7 MB newest message
  // of a 56-reply thread, where there were three.
  it('for the newest message of a 56-reply thread', () => {
    for (const mismatches of [true, false]) {
      expect(
        parsesDuring(() =>
          assessEmailSecurity({
            fromName: 'Person 56',
            fromAddress: 'person56@example.com',
            auth: PASS,
            html: replyChain({ mismatches }),
          }),
        ),
      ).toBe(1);
    }
  });

  // A body that has not been downloaded is not read at all — there is
  // nothing to read, and the level says "pending" without it.
  it('and not at all before it has been downloaded', () => {
    expect(
      parsesDuring(() =>
        assessEmailSecurity({ ...SENDER, auth: PASS, html: HOME, bodyLoaded: false }),
      ),
    ).toBe(0);
  });
});

describe('every other public question reads the body at most once', () => {
  // Each of these is one question about one body, and none of them may cost
  // more than one parse of it.
  it('the link checks', () => {
    expect(parsesDuring(() => linkMismatches(DECEPTIVE))).toBe(1);
    expect(parsesDuring(() => assessLinks(DECEPTIVE))).toBe(1);
    expect(parsesDuring(() => assessPhishing({ ...SENDER, html: DECEPTIVE }))).toBe(1);
    expect(parsesDuring(() => summarizeLinkDomains(HOME, 'example.net'))).toBe(1);
    expect(parsesDuring(() => linkDomainsAllMatch(HOME, 'example.net'))).toBe(1);
    expect(parsesDuring(() => linkDomains(HOME))).toBe(1);
  });

  // Regression: `linkDomainsAllMatch` answers without the body when it can —
  // no body is true, no sender domain is false — and moving its rule into a
  // shared helper must not make it read the HTML for an answer already known.
  it('and not at all when the answer does not depend on the body', () => {
    expect(parsesDuring(() => linkDomainsAllMatch(HOME, null))).toBe(0);
    expect(parsesDuring(() => linkDomainsAllMatch('', 'example.net'))).toBe(0);
    expect(parsesDuring(() => linkDomains('just text, https://example.net/a'))).toBe(0);
  });

  it('the body-content stage', () => {
    expect(parsesDuring(() => bodyContent({ html: HOME }))).toBe(1);
    expect(parsesDuring(() => assessContentSignals({ subject: 'Hi', html: DECEPTIVE }))).toBe(1);
  });

  it('a whole-message scan', async () => {
    const raw = [
      'From: Alice Example <alice@example.net>',
      'To: bob@example.org',
      'Subject: Docs',
      'Message-ID: <a@example.net>',
      'Date: Tue, 23 Sep 2026 03:57:00 +0000',
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      DECEPTIVE,
    ].join('\r\n');
    const before = parses.count;
    await scan(raw);
    expect(parses.count - before).toBe(1);
  });
});
