import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { collapseWhitespace, extractHtml } from '../src/content/html-text.js';

import { replyChain } from './reply-chain-fixture.js';

describe('extractHtml', () => {
  it('returns nothing for no HTML at all', () => {
    const nothing = { text: '', quotedText: '', hiddenText: '', anchors: [], links: [] };
    expect(extractHtml(null)).toEqual(nothing);
    expect(extractHtml('')).toEqual(nothing);
  });

  // Regression: without a separator between block elements, `<p>pay</p><p>pal</p>`
  // reads as the single word `paypal`. Welding two words into a third is how a
  // corpus match appears in a message that never contained the phrase.
  it('breaks lines at block elements so adjacent words stay separate words', () => {
    expect(extractHtml('<p>pay</p><p>pal</p>').text).toBe('pay pal');
    expect(extractHtml('one<br>two').text).toBe('one two');
  });

  // Regression: a stylesheet is not prose. Counting it would fire the
  // hidden-text rule on every HTML newsletter ever sent.
  it('drops script, style and head content entirely rather than calling it hidden', () => {
    const extract = extractHtml(
      '<head><title>t</title></head><body><style>.a{color:red}</style><script>var x=1</script><noscript>js off</noscript>Hello</body>',
    );
    expect(extract.text).toBe('Hello');
    expect(extract.hiddenText).toBe('');
  });

  // Regression: the quoted history is somebody else's writing. Score it and a
  // thread gets worse every time a person replies to it.
  it('separates quoted history from the sender own words', () => {
    const extract = extractHtml(
      '<div>My answer</div><blockquote>You have won a prize</blockquote>',
    );
    expect(extract.text).toBe('My answer');
    expect(extract.quotedText).toBe('You have won a prize');
  });

  // Clients that wrap the history in a plain div instead of a blockquote, and
  // the prefixed forms they acquire after an Exchange or Gmail round-trip.
  it('recognises the client quote containers, prefixed or not', () => {
    expect(extractHtml('<div>mine</div><div class="gmail_quote">theirs</div>').quotedText).toBe(
      'theirs',
    );
    expect(extractHtml('<div>mine</div><div class="x_gmail_quote">theirs</div>').quotedText).toBe(
      'theirs',
    );
    expect(extractHtml('<div>mine</div><div id="divRplyFwdMsg">theirs</div>').quotedText).toBe(
      'theirs',
    );
    expect(
      extractHtml('<div>mine</div><div class="protonmail_quote">theirs</div>').quotedText,
    ).toBe('theirs');
  });

  // Regression: the hidden-text rule exists because there is no honest reason
  // to hide a paragraph. Each of these is a way mail actually does it.
  it('collects text the styling hides from the reader', () => {
    expect(extractHtml('<div style="display:none">secret</div>shown').hiddenText).toBe('secret');
    expect(extractHtml('<div style="display : none">secret</div>').hiddenText).toBe('secret');
    expect(extractHtml('<div style="visibility:hidden">secret</div>').hiddenText).toBe('secret');
    expect(extractHtml('<div style="opacity:0">secret</div>').hiddenText).toBe('secret');
    expect(extractHtml('<span style="font-size:0px">secret</span>').hiddenText).toBe('secret');
    expect(extractHtml('<div style="max-height:0">secret</div>').hiddenText).toBe('secret');
    expect(extractHtml('<div hidden>secret</div>').hiddenText).toBe('secret');
  });

  // Regression: hiding is inherited. A paragraph inside a hidden div is hidden
  // even though the paragraph's own markup says nothing.
  it('inherits hidden, quoted and non-prose down the tree', () => {
    const extract = extractHtml(
      '<div style="display:none"><p>deep secret</p></div><blockquote><p>deep quote</p></blockquote>',
    );
    expect(extract.hiddenText).toBe('deep secret');
    expect(extract.quotedText).toBe('deep quote');
    expect(extract.text).toBe('');
  });

  // Regression: `<a href><span>paypal.com</span></a>` is how real mail marks
  // up a link. Reading only text that is an immediate child of the anchor
  // reports an empty label, and an empty label can never be a mismatch.
  it('gives an anchor the label the reader sees, however deeply nested', () => {
    expect(
      extractHtml('<a href="https://evil.ru"><span><b>paypal.com</b></span></a>').anchors,
    ).toEqual([{ href: 'https://evil.ru', text: 'paypal.com', quoted: false }]);
  });

  it('flags anchors inside the quoted history as quoted', () => {
    const { anchors } = extractHtml(
      '<a href="https://a.example">mine</a><blockquote><a href="https://b.example">theirs</a></blockquote>',
    );
    // Anchors are reported as they CLOSE, so the sender's own link — which
    // opened and closed before the blockquote did — comes first.
    expect(anchors).toEqual([
      { href: 'https://a.example', text: 'mine', quoted: false },
      { href: 'https://b.example', text: 'theirs', quoted: true },
    ]);
  });

  // An anchor is still the link it is even when it sits inside invisible text.
  it('keeps an anchor that is hidden', () => {
    expect(
      extractHtml('<div style="display:none"><a href="https://evil.ru">x</a></div>').anchors,
    ).toEqual([{ href: 'https://evil.ru', text: 'x', quoted: false }]);
  });

  it('ignores an anchor with no href, which is not a link', () => {
    expect(extractHtml('<a name="top">anchor</a>').anchors).toEqual([]);
  });

  // Regression: mail HTML is the worst HTML there is. Every one of these is a
  // way to show a reader one thing and a naive scanner another; a tolerant
  // parser has to resolve them the way a mail client would, without throwing.
  it('survives the malformed markup that real mail is made of', () => {
    expect(extractHtml('<p>unclosed <b>bold').text).toBe('unclosed bold');
    expect(extractHtml('</div>stray close').text).toBe('stray close');
    expect(extractHtml('<a href=https://evil.ru>paypal.com</a>').anchors[0]?.href).toBe(
      'https://evil.ru',
    );
    expect(extractHtml('<!-- comment -->visible<!-- more -->').text).toBe('visible');
    expect(extractHtml('bare text with no tags at all').text).toBe('bare text with no tags at all');
    expect(extractHtml('<<<>>>').text).toBe('<<<>>>');
  });

  // Regression: entity-encoded text is what the reader sees. Leave it encoded
  // and `&#118;iagra` matches nothing in the corpus.
  it('decodes entities, because that is what the reader reads', () => {
    expect(extractHtml('<p>caf&eacute; &amp; bar</p>').text).toBe('café & bar');
    expect(extractHtml('<p>&#118;erify your password</p>').text).toBe('verify your password');
  });
});

describe('extractHtml — links', () => {
  // Regression: an image map is a click target with no text, so it has no
  // anchor to be read as one; miss it and a mail whose only link is a picture
  // reports no destinations at all.
  it('counts an image map area as a destination', () => {
    const extract = extractHtml('<map><area href="https://evil.ru/go" coords="0,0,10,10"></map>');
    expect(extract.links).toEqual([{ href: 'https://evil.ru/go', quoted: false, from: 'area' }]);
    expect(extract.anchors).toEqual([]);
  });

  // Regression: a form action is where a credential-harvesting page posts what
  // the reader typed — the most consequential destination in a phishing mail,
  // and the one that is never an anchor.
  it('counts where a form would post', () => {
    const extract = extractHtml('<form action="https://harvest.example/post"><input></form>');
    expect(extract.links).toEqual([
      { href: 'https://harvest.example/post', quoted: false, from: 'form' },
    ]);
  });

  // Regression: `links` is the superset `anchors` is not — widening `anchors`
  // instead would have changed what the deceptive-link check reads.
  it('keeps every destination in document order, anchors included', () => {
    const extract = extractHtml(
      '<a href="https://one.example">one</a>' +
        '<form action="https://two.example"></form>' +
        '<area href="https://three.example">',
    );
    expect(extract.links.map((link) => link.from)).toEqual(['a', 'form', 'area']);
    expect(extract.links.map((link) => link.href)).toEqual([
      'https://one.example',
      'https://two.example',
      'https://three.example',
    ]);
  });

  // Regression: a reply carries the mail it answers, links and all. Without
  // the flag the forwarder gets charged for the phish they forwarded.
  it('flags the destinations that came from quoted history', () => {
    const extract = extractHtml(
      '<p><a href="https://mine.example">mine</a></p>' +
        '<blockquote><a href="https://theirs.example">theirs</a></blockquote>' +
        '<div class="x_gmail_quote"><form action="https://alsotheirs.example"></form></div>',
    );
    expect(extract.links).toEqual([
      { href: 'https://mine.example', quoted: false, from: 'a' },
      { href: 'https://theirs.example', quoted: true, from: 'a' },
      { href: 'https://alsotheirs.example', quoted: true, from: 'form' },
    ]);
  });

  // Regression: an `<a>` with no href is a named jump target, and a `<form>`
  // with no action posts to the page it is already on. Neither is a place a
  // mail can send anybody, and an empty string would be one more candidate to
  // spend the domain cap on.
  it('ignores an element that offers no destination', () => {
    expect(extractHtml('<a name="top">top</a><form></form><area>').links).toEqual([]);
    expect(extractHtml('<a href="">x</a><form action=""></form>').links).toEqual([]);
  });

  // Regression: an unclosed `<form>` still names where it would post. Waiting
  // for a closing tag, as anchors must, would drop it.
  it('records a destination even when the element is never closed', () => {
    expect(extractHtml('<form action="https://harvest.example">').links).toHaveLength(1);
  });

  // Regression: `<iframe src>` and `<img src>` are fetched by the client, not
  // navigated to by the reader. Counting them would put every tracking
  // pixel's host into the answer, which on ordinary marketing mail is most of
  // the hosts there are.
  it('leaves out what the client fetches rather than what the reader clicks', () => {
    const extract = extractHtml(
      '<img src="https://pixel.example/t.gif"><iframe src="https://frame.example"></iframe>' +
        '<link href="https://style.example/a.css">',
    );
    expect(extract.links).toEqual([]);
  });
});

describe('extractHtml — anchor labels', () => {
  // A deliberate change in 0.4.4 (it used to read `paypal.com now` for
  // evil.ru): a browser closes an open `<a>` when the next one begins, so the
  // reader gets `pay` going to evil.ru, `pal.com` going to paypal.com and
  // ` now` going nowhere. Fails if an anchor's label runs on into the anchors
  // after it again, which is what made unclosed anchors quadratic. No phish
  // gets through by it: with both anchors closed, which any sender can write,
  // the same words always read this way.
  it('ends an anchor’s label where the next <a> begins, as a browser does', () => {
    expect(
      extractHtml('<a href="https://evil.ru">pay<a href="https://paypal.com">pal.com</a> now</a>')
        .anchors,
    ).toEqual([
      { href: 'https://evil.ru', text: 'pay', quoted: false },
      { href: 'https://paypal.com', text: 'pal.com', quoted: false },
    ]);
  });

  // Regression: each anchor's label starts where IT opened. Started anywhere
  // earlier, the second link in a message is labelled with the first one's
  // words and everything between them, and names domains it never showed. An
  // anchor whose next `<a>` comes before any word of its own shows nothing.
  it('starts every label at its own anchor', () => {
    const labels = (html: string): string[] => extractHtml(html).anchors.map((a) => a.text);
    expect(
      labels('<a href="https://one.example">one</a> between <a href="https://two.example">two</a>'),
    ).toEqual(['one', 'two']);
    expect(
      labels(
        '<a href="https://x.example"><a href="https://y.example">a</a>b</a> c ' +
          '<a href="https://z.example">d</a>',
      ),
    ).toEqual(['', 'a', 'd']);
  });

  // Regression: an entity is its own text node, so `pay&#112;al.com` arrives
  // in three pieces. A label built from the last piece alone reads `al.com`.
  it('joins a label the entities split into pieces', () => {
    expect(extractHtml('<a href="https://evil.ru">pay&#112;al.com</a>').anchors[0]?.text).toBe(
      'paypal.com',
    );
  });

  // Regression: a stylesheet or a script inside an anchor is not a word on it.
  it('leaves code and styling out of a label', () => {
    expect(
      extractHtml(
        '<a href="https://evil.ru">paypal<style>.x{}</style>.com<script>evil.ru</script></a>',
      ).anchors[0]?.text,
    ).toBe('paypal.com');
  });

  // An anchor nobody closed is closed by the parser — at the end of the
  // element around it, or of the document — and, with no `<a>` before then,
  // its label runs to there.
  it('labels an anchor that is never closed with everything up to where it ends', () => {
    expect(
      extractHtml('<div><a href="https://evil.ru">paypal.com</div> after').anchors[0]?.text,
    ).toBe('paypal.com');
    expect(extractHtml('<a href="https://evil.ru">paypal.com and more').anchors[0]?.text).toBe(
      'paypal.com and more',
    );
  });

  // Regression: the anchor at the bottom of a long thread sits under every
  // reply's blockquote. Depth must not lose it, its label or its quoting.
  it('reads an anchor thousands of elements deep', () => {
    const depth = 5000;
    const extract = extractHtml(
      `${'<blockquote><div>'.repeat(depth)}<a href="https://evil.ru">paypal.com</a>${'</div></blockquote>'.repeat(depth)}`,
    );
    expect(extract.anchors).toEqual([
      { href: 'https://evil.ru', text: 'paypal.com', quoted: true },
    ]);
    expect(extract.quotedText).toBe('paypal.com');
  });

  // Regression: past the parser's depth bound (512 open elements), mailguard
  // keeps the elements instead of the parser. Quoting, hiding and labels must
  // read there exactly as they do above it, or a phish nested 600 deep would
  // keep its link text, or its hidden paragraph, from every rule.
  it('reads quoting, hiding and labels the same past the parser’s depth bound', () => {
    const depth = 600;
    const extract = extractHtml(
      `${'<div>'.repeat(depth)}<blockquote>quoted <a href="https://evil.ru">paypal.com</a>` +
        `<span style="display:none">hidden</span></blockquote>mine${'</div>'.repeat(depth)} after`,
    );
    expect(extract.anchors).toEqual([
      { href: 'https://evil.ru', text: 'paypal.com', quoted: true },
    ]);
    expect(extract.quotedText).toBe('quoted paypal.com');
    expect(extract.hiddenText).toBe('hidden');
    expect(extract.text).toBe('mine after');
  });
});

describe('extractHtml — an <a> inside an open <a>', () => {
  const labelled = (html: string): [string, string][] =>
    extractHtml(html).anchors.map((anchor) => [anchor.href, anchor.text]);

  // Regression: a broken signature or template leaves an anchor open, and
  // every link after it used to be read as inside it: the first anchor was
  // labelled with all of their words and reported last. A browser shows each
  // link with its own words, in the order they appear.
  it('labels each anchor nobody closed with its own words, in document order', () => {
    expect(
      labelled(
        '<a href="https://one.example">one <a href="https://two.example">two ' +
          '<a href="https://three.example">three',
      ),
    ).toEqual([
      ['https://one.example', 'one'],
      ['https://two.example', 'two'],
      ['https://three.example', 'three'],
    ]);
  });

  // Regression: a browser closes the open anchor at ANY `<a>`, a named jump
  // target included. Ending labels only at anchors with an href would let a
  // run of `<a name>` tags nest the text again.
  it('ends the label at an <a> with no href too', () => {
    expect(labelled('<a href="https://one.example">one<a name="top">two</a>three')).toEqual([
      ['https://one.example', 'one'],
    ]);
  });

  // Regression: the open anchor is usually not the innermost element. Its
  // label must end at the next `<a>` whatever was opened in between.
  it('ends the label of an anchor still open around other elements', () => {
    expect(
      labelled(
        '<a href="https://one.example"><span><b>one<a href="https://two.example">two</a></b>',
      ),
    ).toEqual([
      ['https://one.example', 'one'],
      ['https://two.example', 'two'],
    ]);
  });

  // Regression: only labels change. Which text is quoted history is still
  // read from the elements around it, so a link inside the history stays
  // quoted, and the sender's own unclosed link does not become history.
  it('leaves which words and links are quoted as they were', () => {
    const extract = extractHtml(
      '<a href="https://mine.example">mine <blockquote>theirs ' +
        '<a href="https://theirs.example">quoted</a></blockquote>',
    );
    expect(extract.anchors).toEqual([
      { href: 'https://mine.example', text: 'mine theirs', quoted: false },
      { href: 'https://theirs.example', text: 'quoted', quoted: true },
    ]);
    expect(extract.text).toBe('mine');
    expect(extract.quotedText).toBe('theirs quoted');
  });

  // THE regression, a denial of service on every message that arrives: each
  // anchor nobody closed was read as holding every anchor after it, so a body
  // of N of them built labels totalling about N²/2 copies of its text (5.8 s
  // in this function and 17 s in `assessEmailSecurity` for 760 KB), and every
  // rule that reads a label paid for that again. Counted, not timed: the
  // label text IS the work, and a count cannot flake on a slow machine.
  it('builds labels no longer than the body, however many anchors are left open', () => {
    const body = (n: number): string =>
      Array.from({ length: n }, (_unused, i) => `<a href="https://example.com/${i}">link `).join(
        '',
      );
    const labelChars = (n: number): number =>
      extractHtml(body(n)).anchors.reduce((total, anchor) => total + anchor.text.length, 0);

    expect(labelChars(4000)).toBe(4 * 4000);
    expect(labelChars(8000)).toBe(2 * labelChars(4000));
    const { anchors } = extractHtml(body(4000));
    expect(anchors.map((anchor) => anchor.href)).toEqual(
      Array.from({ length: 4000 }, (_unused, i) => `https://example.com/${i}`),
    );
    expect(new Set(anchors.map((anchor) => anchor.text))).toEqual(new Set(['link']));
  });
});

describe('extractHtml — a 56-reply thread', () => {
  const extract = extractHtml(replyChain());

  // THE equivalence lock for the linear rewrite. This digest is what 0.4.3,
  // which walked every ancestor of every text node, made of this message: the
  // rewrite was allowed to change how fast the body is read, never what is
  // read. A different digest means every rule now sees a different body. That
  // can be right, but only on purpose, and said in the commit.
  it('reads it exactly as 0.4.3 did', () => {
    expect(createHash('sha256').update(JSON.stringify(extract)).digest('hex')).toBe(
      '6d712e1f75cd3a48ed22c6f32b0329f28cbff2365dabea3f66e7efda73d10056',
    );
  });

  // The same fact in words a reader can check: every link, each reply's own
  // words apart from the history it quotes, and the deepest reply still found.
  it('finds every link and keeps the newest reply apart from the history', () => {
    expect(extract.anchors).toHaveLength(56 * 17);
    expect(extract.links).toHaveLength(56 * 17);
    expect(extract.anchors.filter((anchor) => !anchor.quoted)).toHaveLength(17);
    expect(extract.anchors[0]).toEqual({
      href: 'https://login-56-0.phish0.ru/track?u=56&k=0',
      text: 'https://calendar.acme.com/account',
      quoted: false,
    });
    expect(extract.text).toContain('Message 56:');
    expect(extract.text).not.toContain('Message 55:');
    expect(extract.quotedText).toContain('Message 1:');
    expect(extract.hiddenText).toBe('');
  });
});

describe('collapseWhitespace', () => {
  it('folds every run of whitespace to one space and trims the ends', () => {
    expect(collapseWhitespace('  a \n\t b  ')).toBe('a b');
    expect(collapseWhitespace('')).toBe('');
  });
});
