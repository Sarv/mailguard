// How much work `htmlparser2` does on its own stack of open elements while
// `extractHtml` reads a body, counted at the stack itself. Its own file because
// `vi.mock` replaces `htmlparser2` for every module a test file loads.
//
// The regression: the parser `unshift`s every start tag onto that stack and
// `indexOf`s it for every end tag, so each costs as much as the document is
// deep. A body that opens elements and never closes them, or follows them
// with end tags that close nothing, cost the square of its length: 3 MB of it
// held `extractHtml` for 58 s, and `scan()` reads every message that arrives.
// Counted in entries moved and searched rather than timed: the count is the
// work, and it cannot flake on a slow machine.
//
// This reads the parser's private `stack` on purpose: its cost is the thing
// pinned here, and nothing public reports it.
import type * as Htmlparser2 from 'htmlparser2';
import { describe, expect, it, vi } from 'vitest';

const work = vi.hoisted(() => ({ entries: 0, deepest: 0 }));

vi.mock('htmlparser2', async (importOriginal) => {
  const actual = await importOriginal<typeof Htmlparser2>();
  class MeasuredParser extends actual.Parser {
    constructor(...args: ConstructorParameters<typeof actual.Parser>) {
      super(...args);
      const stack = (this as unknown as { stack: string[] }).stack;
      // Each records the entries the real operation moves or reads.
      stack.unshift = (...items: string[]): number => {
        work.entries += stack.length;
        const length = Array.prototype.unshift.apply(stack, items);
        work.deepest = Math.max(work.deepest, length);
        return length;
      };
      stack.shift = (): string | undefined => {
        work.entries += Math.max(0, stack.length - 1);
        return Array.prototype.shift.call(stack) as string | undefined;
      };
      stack.indexOf = (name: string): number => {
        const at = Array.prototype.indexOf.call(stack, name);
        work.entries += at === -1 ? stack.length : at + 1;
        return at;
      };
    }
  }
  return { ...actual, Parser: MeasuredParser };
});

const { Parser } = await import('htmlparser2');
const { extractHtml } = await import('../src/content/html-text.js');
const { MAX_PARSER_DEPTH, normalizeHtmlStructure } = await import('../src/html.js');

interface Work {
  entries: number;
  deepest: number;
}

/** The stack work, and the deepest the stack got, while `run` ran. */
function workOf(run: () => unknown): Work {
  work.entries = 0;
  work.deepest = 0;
  run();
  return { ...work };
}

/** The stack work while `extractHtml` read `html`. */
const measure = (html: string): Work => workOf(() => extractHtml(html));

/** A plain parser, as any other library reading the body would use it. */
function parsePlainly(html: string): void {
  const parser = new Parser({}, { decodeEntities: true });
  parser.write(html);
  parser.end();
}

/** Each hostile shape, as the unit it repeats. */
const BODIES: [string, (n: number) => string][] = [
  ['elements that are never closed', (n) => '<span>word '.repeat(n)],
  ['end tags that close nothing', (n) => '<span>word </b>'.repeat(n)],
  ['links that are never closed', (n) => '<a href="https://example.com/">link '.repeat(n)],
];

/** `body` at about `bytes` long. */
const sized = (body: (n: number) => string, bytes: number): string =>
  body(Math.floor(bytes / body(1).length));

describe('extractHtml keeps the parser’s stack work linear', () => {
  // THE regression, once per shape: doubling the body may at most double
  // the work, where it used to quadruple it, and the stack never holds more
  // than the bound, where it used to hold the whole body.
  it.each(BODIES)('on a body of %s', (_shape, body) => {
    const n = 4000;
    const once = measure(body(n));
    const twice = measure(body(2 * n));
    expect(twice.entries).toBeLessThanOrEqual(2 * once.entries);
    expect(once.entries).toBeLessThanOrEqual(MAX_PARSER_DEPTH * n);
    expect(twice.deepest).toBeLessThanOrEqual(MAX_PARSER_DEPTH);
  });

  // Regression: a `</p>` with nothing to close is answered with an empty
  // paragraph, and the parser searched its whole stack before giving one.
  // Under 511 open elements, each cost about 1,500 entries of work. It now
  // costs none: past the elements themselves, the count does not grow.
  it('answers a stray </p> without searching the stack', () => {
    const open = '<div>'.repeat(MAX_PARSER_DEPTH - 1);
    const opening = measure(open).entries;
    expect(measure(`${open}${'</p>'.repeat(4000)}`).entries).toBe(opening);
  });

  // The bound must not cost well-formed mail anything: on a deep but
  // ordinary body the stack does exactly the work the parser alone does.
  it('does the parser’s own work, no more, on a well-formed body', () => {
    const depth = 200;
    const html = `${'<div><span>x</span>'.repeat(depth)}${'</div>'.repeat(depth)}`;
    const bounded = measure(html);
    work.entries = 0;
    const parser = new Parser({}, { decodeEntities: true });
    parser.write(html);
    parser.end();
    expect(bounded.entries).toBe(work.entries);
    expect(bounded.deepest).toBe(depth + 1);
  });
});

describe('normalizeHtmlStructure keeps the work linear, its own and the next parser’s', () => {
  // Why it exists, measured: a plain parser handed one of these bodies does
  // work that quadruples when the body doubles. That is what html-to-text,
  // and so mailparser, does with every HTML-only message that arrives.
  it.each(BODIES)('(a plain parser reading a body of %s as it is: quadratic)', (_shape, body) => {
    const once = workOf(() => parsePlainly(body(4000)));
    const twice = workOf(() => parsePlainly(body(8000)));
    expect(twice.entries).toBeGreaterThan(3 * once.entries);
  });

  // THE contract, at 0.76, 1.52 and 3 MB: normalising does linear work, and
  // so does a plain parser reading what it returns, whose stack never holds
  // more than the bound. Doubling the body may at most double either.
  it.each(BODIES)(
    'on a body of %s at 0.76, 1.52 and 3 MB',
    (_shape, body) => {
      let previous: { own: Work; next: Work } | undefined;
      for (const bytes of [760_000, 1_520_000, 3_040_000]) {
        let normalized = '';
        const own = workOf(() => {
          normalized = normalizeHtmlStructure(sized(body, bytes));
        });
        const next = workOf(() => parsePlainly(normalized));
        expect(own.deepest).toBeLessThanOrEqual(MAX_PARSER_DEPTH);
        expect(next.deepest).toBeLessThanOrEqual(MAX_PARSER_DEPTH);
        if (previous) {
          expect(own.entries).toBeLessThanOrEqual(2 * previous.own.entries);
          expect(next.entries).toBeLessThanOrEqual(2 * previous.next.entries);
        }
        previous = { own, next };
      }
    },
    // Not a time limit on the work, which is counted: room for a slow machine
    // to build and read 3 MB bodies.
    60_000,
  );
});
