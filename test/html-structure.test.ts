// The contract `normalizeHtmlStructure` exists for: a consumer that hands a
// body to `html-to-text` (as `mailparser` does for every HTML-only message,
// at ingest) gets the same text from the normalised body as from the
// original, and on a hostile body gets an answer instead of a parse that
// grows with the square of the body. `html-to-text` 10.0.1 is the version
// `mailparser` 3.9.36 uses, called as it calls it, with no options.
import { htmlToText } from 'html-to-text';
import { Parser, type Handler } from 'htmlparser2';
import { describe, expect, it } from 'vitest';

import { MAX_PARSER_DEPTH, normalizeHtmlStructure } from '../src/html.js';

import { HTML_CORPUS, parserEvents, type ParserEvent } from './html-corpus.js';
import { replyChain } from './reply-chain-fixture.js';

const plain = (handler: Partial<Handler>): Parser => new Parser(handler, { decodeEntities: true });

/** A parser's events, with text split by a dropped tag joined back up, as a DOM builder joins it. */
function readAs(html: string): ParserEvent[] {
  const joined: ParserEvent[] = [];
  for (const event of parserEvents(plain, html)) {
    const last = joined[joined.length - 1];
    if (event[0] === 'text' && last?.[0] === 'text') {
      joined[joined.length - 1] = ['text', `${String(last[1])}${String(event[1])}`];
    } else {
      joined.push(event);
    }
  }
  return joined;
}

describe('normalizeHtmlStructure — ordinary mail reads the same', () => {
  // THE contract. A plain parser must read the normalised body as it reads
  // the original, so that everything built on one (html-to-text, a DOM, a
  // sanitiser) gives the same answer. A difference here means the guard
  // changed somebody's mail.
  it('gives a plain parser, and html-to-text, the same reading of every body in the corpus', () => {
    for (const html of HTML_CORPUS) {
      const normalized = normalizeHtmlStructure(html);
      expect(readAs(normalized), html.slice(0, 80)).toEqual(readAs(html));
      expect(htmlToText(normalized), html.slice(0, 80)).toBe(htmlToText(html));
    }
  });

  // Regression: a well-formed body is returned as it was, byte for byte,
  // however long: the 2.7 MB, 56-reply thread is not one character shorter.
  it('returns a well-formed body unchanged', () => {
    const thread = replyChain();
    expect(normalizeHtmlStructure(thread)).toBe(thread);
    const written = "<!DOCTYPE html><!-- c --><p class='x' data-y=z>caf&eacute; &amp; <br/>ok</p>";
    expect(normalizeHtmlStructure(written)).toBe(written);
    expect(normalizeHtmlStructure('')).toBe('');
  });
});

describe('normalizeHtmlStructure — what it changes', () => {
  // Regression: an end tag that closes nothing is dropped, because a parser
  // searches its whole stack before ignoring it. The ones that do something
  // even then stay: `</p>` and `</br>` become elements, and an SVG or MathML
  // end tag moves the parser's record of being inside one.
  it('drops the end tags that close nothing, and keeps the ones that do something anyway', () => {
    expect(normalizeHtmlStructure('a</b>b</div  >c</img>d</p>e</br>f</svg>g')).toBe(
      'abcd</p>e</br>f</svg>g',
    );
    expect(normalizeHtmlStructure('<div></div  ></b><span>s</span>')).toBe(
      '<div></div  ><span>s</span>',
    );
  });

  // Regression: past the bound an element loses its tags and keeps its
  // content, in order, inside the deepest element kept; its end tag goes with
  // it, so the elements kept close where they did. Inline elements leave
  // nothing in their place, so a word split by one stays one word.
  it('flattens what nests deeper than maxDepth, keeping every word in order', () => {
    expect(normalizeHtmlStructure('<a><b><c><d>x</d>y</c>z</b></a>', { maxDepth: 2 })).toBe(
      '<a><b>xyz</b></a>',
    );
    expect(normalizeHtmlStructure('<p>Hel<b><i>l</i>o</b></p>', { maxDepth: 1 })).toBe(
      '<p>Hello</p>',
    );
  });

  // Changed (mailguard 0.4.4 review): a flattened block element left nothing
  // in its place, so `<div>Invoice</div><div>Total</div>` past the bound read
  // `InvoiceTotal` — in the text a mail client stores, searches, shows as a
  // snippet and gives to a model. Breaks if the words on either side of a
  // block's tags run together again, or if a run of them makes a run of
  // blank lines.
  it('puts a line break where a flattened block element began or ended, once per run', () => {
    expect(
      normalizeHtmlStructure('<div><div>Invoice</div><div>Total</div></div>', { maxDepth: 1 }),
    ).toBe('<div><br>Invoice<br>Total<br></div>');
    expect(
      normalizeHtmlStructure('<div><table>\n <tr><td>a</td>\n<td>b</td></tr></table></div>', {
        maxDepth: 1,
      }),
    ).toBe('<div><br>\n a<br>\nb<br></div>');
    const deep = `${'<div>'.repeat(MAX_PARSER_DEPTH + 3)}words${'</div>'.repeat(MAX_PARSER_DEPTH + 3)}`;
    expect(normalizeHtmlStructure(deep)).toBe(
      `${'<div>'.repeat(MAX_PARSER_DEPTH)}<br>words<br>${'</div>'.repeat(MAX_PARSER_DEPTH)}`,
    );
    expect(
      htmlToText(
        normalizeHtmlStructure('<div><p>Invoice</p><p>Total</p></div>', { maxDepth: 1 }),
      ).trim(),
    ).toBe('Invoice\nTotal');
  });

  // Breaks if a flattened block that is closed by the end of an element
  // around it, not by its own end tag, runs into the words after that
  // element: a `</b>` that ends an unclosed `<div>`, an end tag past the
  // bound that ends one inside it, or an `<li>` that ends the list item a
  // flattened `<div>` was in. Nothing follows the end of the source.
  it('separates where a flattened block is closed by something else', () => {
    expect(normalizeHtmlStructure('<b><div>x</b>y', { maxDepth: 1 })).toBe('<b><br>x<br></b>y');
    expect(normalizeHtmlStructure('<b><i><div>x</i>y</b>', { maxDepth: 1 })).toBe(
      '<b><br>x<br>y</b>',
    );
    expect(normalizeHtmlStructure('<li><div>x<li>y', { maxDepth: 1 })).toBe('<li><br>x<br><li>y');
    expect(normalizeHtmlStructure('<b><div>x', { maxDepth: 1 })).toBe('<b><br>x');
  });

  // Regression: the content of a `<script>` or a `<style>` is raw text to
  // the tokenizer. With its tags gone it would be read as markup, and a
  // script full of `<span>` would rebuild the very nesting just flattened.
  // Changed (mailguard 0.4.4 review): it was escaped and kept, which made a
  // style sheet past the bound VISIBLE text to an HTML-to-text converter;
  // no reader shows it, so it goes with its tags. The text of a `<title>`,
  // `<textarea>` or `<xmp>` is escaped and stays the text it was; a
  // `<title>` already decodes entities, so only its `<` is escaped.
  // Self-closing, a `<script/>` holds no raw text.
  it('drops a flattened script or style, and escapes other raw text so it stays text', () => {
    expect(
      normalizeHtmlStructure('<div><script>if (a < b && c) {}</script></div>after', {
        maxDepth: 1,
      }),
    ).toBe('<div></div>after');
    expect(
      normalizeHtmlStructure('<div><title>a &amp; b < c</title><script/>x</script>y</div>', {
        maxDepth: 1,
      }),
    ).toBe('<div>a &amp; b &lt; cxy</div>');
    expect(normalizeHtmlStructure('<div><xmp>a<b & c</xmp></div>', { maxDepth: 1 })).toBe(
      '<div><br>a&lt;b &amp; c<br></div>',
    );
    // Raw text the body never closes runs to its end, dropped or escaped.
    expect(normalizeHtmlStructure('<i><style>a<b', { maxDepth: 1 })).toBe('<i>');
    expect(normalizeHtmlStructure('<i><textarea>a<b', { maxDepth: 1 })).toBe('<i><br>a&lt;b');
    const page =
      '<html><body><style>.x{color:red}</style><div>Invoice</div><script>var y</script><div>Total</div></body></html>';
    expect(htmlToText(normalizeHtmlStructure(page, { maxDepth: 2 })).trim()).toBe('Invoice\nTotal');
  });

  // Regression: a bound that is not a whole number of at least 1 would keep
  // nothing or everything.
  it('refuses a maxDepth that is not a whole number of at least 1', () => {
    for (const maxDepth of [0, 2.5, Number.POSITIVE_INFINITY]) {
      expect(() => normalizeHtmlStructure('<p>x</p>', { maxDepth })).toThrow(RangeError);
    }
  });
});

describe('normalizeHtmlStructure — hostile mail', () => {
  const ATTACKS: [string, string][] = [
    ['elements never closed', '<span>word '],
    ['end tags that close nothing', '<span>word </b>'],
    ['links never closed', '<a href="https://example.com/">link '],
  ];

  // Regression: html-to-text, given one of these bodies as it is, spends time
  // growing with the square of its size and then overflows its stack on the
  // depth (18.8 s, then a RangeError, at 1.52 MB). Normalised, it reads it
  // and keeps every word. How much work the parser does is counted in
  // parser-depth.test.ts; this is that the answer is right.
  it.each(ATTACKS)('lets html-to-text read a body of %s and keep every word', (_shape, unit) => {
    const units = Math.floor(760_000 / unit.length);
    const text = htmlToText(normalizeHtmlStructure(unit.repeat(units)));
    const word = unit.includes('link') ? 'link' : 'word';
    expect(text.split(/\s+/).filter((token) => token.startsWith(word))).toHaveLength(units);
  });
});
