import { Parser, type Handler } from 'htmlparser2';
import { describe, expect, it } from 'vitest';

import { BoundedParser, MAX_PARSER_DEPTH, type OmittedTag } from '../src/content/bounded-parser.js';

import { HTML_CORPUS, parserEvents as events, type ParserEvent as Event } from './html-corpus.js';

const plain = (handler: Partial<Handler>): Parser => new Parser(handler, { decodeEntities: true });
const bounded = (handler: Partial<Handler>): Parser => new BoundedParser(handler);

/**
 * `depth` levels of explicit structure, past the bound when `depth` is large:
 * text, a closed child, a void element, end tags that close nothing, `</p>`
 * and `</br>` (which the parser answers with elements), and links that are
 * never closed. Then half the levels are closed, one end tag closes an
 * element near the bottom and everything above it, and shallow markup
 * follows. Nothing past the bound relies on a start tag closing the element
 * before it, which is the one thing the bound changes.
 */
function deep(depth: number): string {
  let html = '<section>start ';
  for (let i = 0; i < depth; i += 1) {
    html += `<div class="d${i}">t${i} <span>s${i}</span><img src="x${i}.png">`;
    if (i % 7 === 0) html += '</b>';
    if (i % 11 === 0) html += '</p>';
    if (i % 13 === 0) html += '</br>';
    if (i % 17 === 0) html += `<a href="https://e${i}.example">a${i} `;
  }
  for (let i = 0; i < depth / 2; i += 1) html += `</div>tail${i} `;
  return `${html}</section>after <ul><li>one<li>two</ul><p>para<div>block</div>`;
}

describe('BoundedParser — under the bound', () => {
  // Regression: the bound must be invisible to every body that stays inside
  // it, which is all real mail. Each of these is a parser rule the subclass
  // could break by answering `isVoidElement` wrongly: void elements and their
  // end tags, `</p>` and `</br>` with nothing open, the start tags that close
  // the element before them, self-closing tags in SVG and MathML, end tags
  // that close several elements, a tag cut off by the end of the body.
  it('sends exactly the events the parser sends', () => {
    for (const html of HTML_CORPUS) {
      expect(events(bounded, html), html.slice(0, 80)).toEqual(events(plain, html));
    }
  });

  // Regression: a body that comes up to the bound and back down again keeps
  // using the parser's own stack, and the bound is counted from where it
  // is, not from the deepest it has been.
  it('sends the same events at the bound and after coming back from it', () => {
    const down = '<div>'.repeat(MAX_PARSER_DEPTH);
    const up = '</div>'.repeat(MAX_PARSER_DEPTH);
    const html = `${down}at the bound</p><i>x</i></b>${up}${down}again`;
    expect(events(bounded, html)).toEqual(events(plain, html));
  });
});

describe('BoundedParser — past the bound', () => {
  // Regression: elements past the bound are kept by this class instead of
  // the parser. Kept wrongly, an element is closed too early or too late and
  // every rule that reads nesting (quoted, hidden, an anchor's label) reads a
  // different document. Built so that nothing past the bound needs the rules
  // the bound gives up, these must match the parser event for event.
  it('sends exactly the events the parser sends', () => {
    for (const depth of [MAX_PARSER_DEPTH - 1, MAX_PARSER_DEPTH, MAX_PARSER_DEPTH + 1, 1500]) {
      const html = deep(depth);
      expect(events(bounded, html), `depth ${depth}`).toEqual(events(plain, html));
    }
  });

  // Regression: a body that leaves everything open is closed at its end,
  // innermost first, whichever stack holds each element.
  it('closes every element left open at the end, innermost first', () => {
    const html = `${'<span>word '.repeat(2000)}<a href="https://e.example">end`;
    expect(events(bounded, html)).toEqual(events(plain, html));
  });

  // A deliberate limit of the bound, recorded so that it reads as one: past
  // it, a start tag does not close the element before it, so a second `<li>`
  // opens inside the first instead of beside it, and `</ul>` closes both.
  // Only bodies nested more than 512 deep are read differently, and only in
  // which element holds what: no text and no element is lost.
  it('KNOWN LIMIT: past the bound, a start tag does not close the element before it', () => {
    const html = `${'<div>'.repeat(MAX_PARSER_DEPTH)}<ul><li>one<li>two</ul>`;
    const items = (log: Event[]): Event[] =>
      log.filter(
        (event) => event[0] === 'text' || (event[1] === 'li' && event[0] !== 'opentagname'),
      );
    expect(items(events(plain, html))).toEqual([
      ['opentag', 'li', {}, false],
      ['text', 'one'],
      ['closetag', 'li', true],
      ['opentag', 'li', {}, false],
      ['text', 'two'],
      ['closetag', 'li', true],
    ]);
    expect(items(events(bounded, html))).toEqual([
      ['opentag', 'li', {}, false],
      ['text', 'one'],
      ['opentag', 'li', {}, false],
      ['text', 'two'],
      ['closetag', 'li', true],
      ['closetag', 'li', true],
    ]);
  });

  // Regression: a handler need not listen to every event. Elements past the
  // bound, and the paragraph a stray `</p>` stands for, are reported only to
  // a handler that asks.
  it('reports only to the events a handler listens to', () => {
    const texts: string[] = [];
    const parser = new BoundedParser({ ontext: (text) => texts.push(text) });
    parser.write(`${'<i>'.repeat(MAX_PARSER_DEPTH + 2)}a</p>b</i>c`);
    parser.end();
    expect(texts.join('')).toBe('abc');
  });
});

describe('BoundedParser — options and reuse', () => {
  // Regression: the bound is the caller's to choose, and a bound that is not
  // a whole number of at least 1 would either keep nothing or keep
  // everything, which is the quadratic this class exists to prevent.
  it('takes its bound from maxDepth, and refuses one that is not a whole number of at least 1', () => {
    const shallow = (handler: Partial<Handler>): Parser =>
      new BoundedParser(handler, { maxDepth: 2 });
    const html = '<div><span><b><i>deep</i></b></span></div>';
    expect(events(shallow, html)).toEqual(events(plain, html));
    for (const maxDepth of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => new BoundedParser({}, { maxDepth })).toThrow(RangeError);
    }
  });

  // Regression: `parseComplete` resets the parser and reads again. Counts
  // left over from the first body would push the second past the bound
  // early, or close elements that were never opened.
  it('starts every count afresh when the parser is reset', () => {
    const texts: string[] = [];
    const closes: string[] = [];
    const parser = new BoundedParser(
      { ontext: (text) => texts.push(text), onclosetag: (name) => closes.push(name) },
      { maxDepth: 2 },
    );
    parser.parseComplete('<i><i><i>unclosed');
    closes.length = 0;
    texts.length = 0;
    parser.parseComplete('<b>one</b><i>two</i>');
    expect(texts).toEqual(['one', 'two']);
    expect(closes).toEqual(['b', 'i']);
  });
});

describe('BoundedParser — what it leaves out', () => {
  /** The tags a parser reading `html` reports as left out. */
  function omitted(html: string, maxDepth?: number): OmittedTag[] {
    const tags: OmittedTag[] = [];
    class Recorder extends BoundedParser {
      protected override omitted(tag: OmittedTag): void {
        tags.push(tag);
      }
    }
    new Recorder({}, maxDepth === undefined ? {} : { maxDepth }).end(html);
    return tags;
  }
  const at = (html: string, tag: OmittedTag): string => html.slice(tag.start, tag.end + 1);

  // Regression: a subclass that drops these tags from the source must be
  // given exactly their bounds. The parser's own `startIndex` points inside
  // an end tag written with a space before its `>`, and an end tag may hold
  // a `>` in quotes that the tokenizer stops at; either would cut a kept
  // tag or keep part of a dropped one.
  it('reports each end tag that closes nothing, with its exact bounds', () => {
    const html = '<div></div  ></b><span></  span ></i  x="1>2">x</img>y</b ';
    const tags = omitted(html);
    expect(tags.map((tag) => [tag.kind, tag.name, at(html, tag)])).toEqual([
      ['stray', 'b', '</b>'],
      ['stray', 'i', '</i  x="1>'],
      ['stray', 'img', '</img>'],
      ['stray', 'b', '</b '],
    ]);
  });

  // Regression: these end tags do something even with nothing to close —
  // `</p>` and `</br>` become elements, and an SVG or MathML end tag moves
  // the parser's record of being inside one. Dropping them would change
  // what a parser reads next.
  it('does not report the end tags that change what the parser reads next', () => {
    expect(omitted('a</p>b</br>c</svg>d</math></desc></title>e')).toEqual([]);
  });

  // Regression: the tags of an element past the bound are left out, and the
  // tokenizer reads the content of some of them as raw text. A subclass that
  // drops their tags must know which, or that content becomes markup.
  it('reports both tags of an element past the bound, and whether its content is raw text', () => {
    const html = '<div><script>a<b</script><title>t</title><script/>x</script><span>s</span></div>';
    const tags = omitted(html, 1);
    expect(tags.map((tag) => [tag.kind, tag.name, tag.rawText, at(html, tag)])).toEqual([
      ['beyond-start', 'script', true, '<script>'],
      ['beyond-end', 'script', false, '</script>'],
      ['beyond-start', 'title', true, '<title>'],
      ['beyond-end', 'title', false, '</title>'],
      ['beyond-start', 'script', false, '<script/>'],
      ['beyond-end', 'script', false, '</script>'],
      ['beyond-start', 'span', false, '<span>'],
      ['beyond-end', 'span', false, '</span>'],
    ]);
  });
});

describe('BoundedParser — SVG past the bound', () => {
  // Regression: the parser records being inside SVG when it opens `<svg>`
  // and forgets it when it reads `</svg>`. An `<svg>` past the bound is
  // never opened in the parser, so its `</svg>` must never reach it either:
  // read there, it would forget the SVG the body is still in, and a
  // `<path/>` after it would stop closing itself.
  it('keeps the parser’s record of being inside SVG when an SVG past the bound closes', () => {
    const down = '<g>'.repeat(MAX_PARSER_DEPTH);
    const up = '</g>'.repeat(MAX_PARSER_DEPTH);
    const html = `<svg>${down}<svg><circle></circle></svg>${up}<path/><rect/></svg>`;
    expect(events(bounded, html)).toEqual(events(plain, html));
  });

  // The documented limit: past the bound a self-closing tag opens an element
  // that its end tag, or the end of an element below it, closes.
  it('KNOWN LIMIT: past the bound, a self-closing tag is read as a start tag', () => {
    const html = `<svg>${'<g>'.repeat(MAX_PARSER_DEPTH)}<path/>x</g></svg>`;
    const log = events(bounded, html);
    const path = log.findIndex((event) => event[0] === 'opentag' && event[1] === 'path');
    expect(log.slice(path, path + 3)).toEqual([
      ['opentag', 'path', {}, false],
      ['text', 'x'],
      ['closetag', 'path', true],
    ]);
  });
});
