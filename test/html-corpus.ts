/**
 * Mail-shaped HTML that exercises every rule of the parser, and a log of what
 * a parser makes of it. Shared by the tests of `BoundedParser`, which must
 * send the parser's own events for all of it, and of `normalizeHtmlStructure`,
 * whose output must read exactly as its input does.
 */
import type { Handler, Parser } from 'htmlparser2';

import { replyChain } from './reply-chain-fixture.js';

/**
 * Each is a parser rule a bounded or normalised reading could break: void
 * elements and their end tags, `</p>` and `</br>` with nothing open, the start
 * tags that close the element before them, self-closing tags in SVG and
 * MathML, end tags that close several elements or nothing, a tag cut off by
 * the end of the body, and a 56-reply thread.
 */
export const HTML_CORPUS: readonly string[] = [
  '',
  'bare text',
  '<p>unclosed <b>bold',
  '</div>stray close',
  '<p>a</p></p></p>b',
  'x</p>y',
  'a</br>b<br/>c</img>d',
  '<img src="a.png"><hr><input value=1>after',
  '<div><p>a<div>b</div>c</p></div>',
  '<ul><li>one<li>two<li>three</ul>',
  '<table><tr><td>a<td>b<tr><td>c</table>',
  '<select><option>a<option>b<optgroup><option>c</select>',
  '<dl><dt>t<dd>d<dt>u</dl>',
  '<svg><path d="M0"/><circle r="1"/><g><rect/></g></svg><p>after</p>',
  '<math><mi/><mo>+</mo></math><b>x</b>',
  '<svg><![CDATA[raw]]><desc><b>html</b></desc></svg>',
  '<a href="https://one.example">x<a href="https://two.example">y</a>z</a>',
  '<div><span>unclosed</div>after',
  '<DIV CLASS="Up">case</div>',
  '<a href="1" href="2" data-x=\'q\' empty>dupes</a>',
  '<p>caf&eacute; &amp; &#112;al &lt;b&gt;</p>',
  '<!-- comment --><!DOCTYPE html><?xml version="1.0"?>text',
  '<script>if (a < b) { x = "</div>"; }</script><style>p{}</style>',
  '<div><b><i>deep</b></i></div>',
  '<div class="gmail_quote"><blockquote>quoted</blockquote></div>',
  '<form action="https://x.example"><input></form><area href="https://y.example">',
  '<div><span>cut off at <b',
  replyChain(),
];

export type ParserEvent = readonly unknown[];

/** Every event a parser sends, in order, with everything it says. */
export function parserEvents(
  make: (handler: Partial<Handler>) => Parser,
  html: string,
): ParserEvent[] {
  const log: ParserEvent[] = [];
  const parser = make({
    onopentagname: (name) => log.push(['opentagname', name]),
    onattribute: (name, value, quote) => log.push(['attribute', name, value, quote]),
    onopentag: (name, attribs, isImplied) => log.push(['opentag', name, { ...attribs }, isImplied]),
    ontext: (text) => log.push(['text', text]),
    onclosetag: (name, isImplied) => log.push(['closetag', name, isImplied]),
    oncomment: (data) => log.push(['comment', data]),
    oncommentend: () => log.push(['commentend']),
    oncdatastart: () => log.push(['cdatastart']),
    oncdataend: () => log.push(['cdataend']),
    onprocessinginstruction: (name, data) => log.push(['instruction', name, data]),
    onend: () => log.push(['end']),
  });
  parser.write(html);
  parser.end();
  return log;
}
