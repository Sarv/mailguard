/**
 * Hostile HTML, rewritten so that an ordinary HTML parser reads it in time
 * proportional to its length.
 *
 * WHY. `htmlparser2` spends time on every tag in proportion to how many
 * elements are open (see `bounded-parser.ts`), so a body that nests deeply or
 * is full of end tags that close nothing costs it the square of its size. This
 * package reads bodies through {@link BoundedParser} and does not pay that.
 * But a mail client also hands the same body to other libraries that parse it
 * with a plain `htmlparser2` — an HTML-to-text converter, a sanitiser — and
 * each of those pays it in full. Normalising the body first gives them a
 * document they can read in linear time, without each having to be changed.
 *
 * WHAT IT CHANGES, and nothing else:
 *
 * - **An end tag that closes nothing is dropped.** The parser ignores it
 *   anyway, after searching its whole stack for it. Kept: `</p>` and `</br>`,
 *   which the parser answers with an element, and the end tags of SVG and
 *   MathML elements, which move its record of being inside them.
 * - **Past `maxDepth` open elements, nesting stops.** An element that would
 *   open deeper loses its start and end tags, and its content stays where it
 *   was, in order, inside the deepest element kept. Where a tag of a BLOCK
 *   element goes (a `div`, `p`, `td`, `li`, `blockquote`…: one a browser
 *   lays out on lines of its own), a `<br>` takes its place, once for a run
 *   of such places with nothing but whitespace between them, so the words on
 *   either side stay apart: `<div>Invoice</div><div>Total</div>` reads
 *   `Invoice`, `Total`, never `InvoiceTotal`. The same goes where such an
 *   element is closed by the end of an element around it rather than by its
 *   own end tag. Content the tokenizer reads as raw text is not markup: a
 *   `<script>` or `<style>`, which no reader shows, goes with its tags; the
 *   text of a `<title>`, `<textarea>` or `<xmp>` is escaped so that it is
 *   still text once its tags are gone.
 *
 * Every other byte is the source's own: attributes as written, entities
 * undecoded, comments, the doctype, void elements, raw text. The edits are
 * the tags {@link BoundedParser} itself leaves out, and the `<br>`, which is
 * void and nests nothing, so a plain `htmlparser2` reading the result holds
 * exactly the elements it held while reading the source, no more than
 * `maxDepth` of them, and finds every end tag it searches for. For a body
 * nested less than `maxDepth` deep, that parser sends the same events for the
 * result as for the source, so anything built on it, an HTML-to-text
 * converter included, produces the same output.
 */
import { BoundedParser, type OmittedTag } from './bounded-parser.js';

export interface NormalizeHtmlOptions {
  /**
   * How deep elements may nest: a whole number, at least 1. Default
   * `MAX_PARSER_DEPTH` (512), which no ordinary mail reaches.
   */
  maxDepth?: number;
}

/** Replace `source.slice(from, to)` with `text`. */
interface Edit {
  from: number;
  to: number;
  text: string;
}

/**
 * Elements a browser lays out as a block, a list item or a part of a table:
 * the words before and after one are on different lines, or in different
 * cells. When one is flattened, {@link BLOCK_SEPARATOR} takes the place of its
 * tags. Every other element (`span`, `a`, `b`, `font`, an unknown one) is
 * inline: its tags go with nothing in their place, as `Hel<b>lo</b>` is one
 * word.
 */
const BLOCK_ELEMENTS: ReadonlySet<string> = new Set([
  'address',
  'article',
  'aside',
  'blockquote',
  'body',
  'caption',
  'center',
  'dd',
  'details',
  'dialog',
  'dir',
  'div',
  'dl',
  'dt',
  'fieldset',
  'figcaption',
  'figure',
  'footer',
  'form',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'header',
  'hgroup',
  'html',
  'legend',
  'li',
  'listing',
  'main',
  'menu',
  'nav',
  'ol',
  'optgroup',
  'option',
  'p',
  'pre',
  'search',
  'section',
  'summary',
  'table',
  'tbody',
  'td',
  'textarea',
  'tfoot',
  'th',
  'thead',
  'tr',
  'ul',
  'xmp',
]);

/**
 * What takes the place of a flattened block element's tags: a line break. A
 * void element, so it nests nothing, and a reader that renders lines (an
 * HTML-to-text converter) keeps the line the block began or ended.
 */
const BLOCK_SEPARATOR = '<br>';

/** Raw text no reader shows: flattened, it goes with its element's tags. */
const HIDDEN_RAW_TEXT: ReadonlySet<string> = new Set(['script', 'style']);

/** HTML's whitespace: what may stand between two separators that are then one. */
function isHtmlWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0c || code === 0x0d;
}

/** Whether `text.slice(from, to)` is HTML whitespace only (or nothing). */
function isBlank(text: string, from: number, to: number): boolean {
  for (let at = from; at < to; at += 1) if (!isHtmlWhitespace(text.charCodeAt(at))) return false;
  return true;
}

/**
 * Text the tokenizer read raw, made safe to read as markup: `<` can no longer
 * start a tag, and `&` no longer starts an entity, except in a `<title>`,
 * whose entities the parser decodes already.
 */
function escapeRawText(text: string, decodesEntities: boolean): string {
  const escaped = decodesEntities ? text : text.replaceAll('&', '&amp;');
  return escaped.replaceAll('<', '&lt;');
}

/** How the raw text of a flattened element is rewritten. */
type RawText = 'drop' | 'escape' | 'escape-markup-only';

/** Records, in source order, the edits that leave out what the parser leaves out. */
class StructureReader extends BoundedParser {
  readonly edits: Edit[] = [];
  readonly #source: string;
  /** Where the raw text of an element past the bound begins, while it is read; -1 otherwise. */
  #rawFrom = -1;
  #raw: RawText = 'escape';
  /** Elements open past the bound, innermost last, as their tags and closes are reported. */
  readonly #beyond: string[] = [];
  /** Where the tag being read begins: where a close it implies takes place. */
  #tagStart = 0;
  /** The source is read to its end; what closes now has nothing after it. */
  #ended = false;
  /** Where the last edit ends. */
  #lastEditTo = 0;
  /** Since the last separator, the result has had whitespace only. */
  #afterSeparator = false;

  constructor(source: string, maxDepth: number | undefined) {
    // `relay.reader` is set before the parser reports anything.
    const relay = {} as { reader: StructureReader };
    super({ onclosetag: (name, isImplied) => relay.reader.#closed(name, isImplied) }, { maxDepth });
    relay.reader = this;
    this.#source = source;
  }

  override onopentagname(start: number, endIndex: number): void {
    this.#tagStart = start - 1;
    super.onopentagname(start, endIndex);
  }

  override onclosetag(start: number, endIndex: number): void {
    // As `BoundedParser` finds it: `</` comes before the name, with at most
    // whitespace between.
    this.#tagStart = this.#source.lastIndexOf('</', start - 2);
    super.onclosetag(start, endIndex);
  }

  override onend(): void {
    this.#ended = true;
    super.onend();
  }

  protected override omitted(tag: OmittedTag): void {
    // The only tag that can follow raw text is the end tag that ends it.
    this.#endRawText(tag.start);
    if (tag.kind === 'beyond-start') this.#beyond.push(tag.name);
    this.#edit(tag.start, tag.end + 1, '', tag.kind !== 'stray' && BLOCK_ELEMENTS.has(tag.name));
    if (tag.rawText) {
      this.#rawFrom = tag.end + 1;
      this.#raw = HIDDEN_RAW_TEXT.has(tag.name)
        ? 'drop'
        : tag.name === 'title'
          ? 'escape-markup-only'
          : 'escape';
    }
  }

  /** The source is read: raw text still open runs to its end. */
  finish(): Edit[] {
    this.#endRawText(this.#source.length);
    return this.edits;
  }

  /**
   * An element closes. Past the bound, the elements close innermost first and
   * before anything the parser holds, so one past the bound is always the
   * innermost still open; any other close is of an element the parser holds,
   * or a void one. A block past the bound that its own end tag did not close
   * still ends here, before the tag that closed it, so that tag's place
   * separates too (nothing follows the end of the source).
   */
  #closed(name: string, isImplied: boolean): void {
    if (this.#beyond.length === 0 || this.#beyond[this.#beyond.length - 1] !== name) return;
    this.#beyond.pop();
    if (!isImplied || this.#ended || !BLOCK_ELEMENTS.has(name)) return;
    const last = this.edits[this.edits.length - 1];
    if (last && last.from === this.#tagStart && last.to > last.from) {
      // The closing tag is itself left out: its place is the separator's.
      if (!this.#afterSeparator) last.text = BLOCK_SEPARATOR;
      this.#afterSeparator = true;
    } else {
      this.#edit(this.#tagStart, this.#tagStart, '', true);
    }
  }

  /**
   * Record an edit, in source order. One that separates becomes
   * {@link BLOCK_SEPARATOR}, unless only whitespace has come since the last
   * one did. Linear: each stretch between two edits is looked at once.
   */
  #edit(from: number, to: number, text: string, separates: boolean): void {
    if (!isBlank(this.#source, this.#lastEditTo, from) || !isBlank(text, 0, text.length))
      this.#afterSeparator = false;
    if (separates) {
      this.edits.push({ from, to, text: this.#afterSeparator ? '' : BLOCK_SEPARATOR });
      this.#afterSeparator = true;
    } else {
      this.edits.push({ from, to, text });
    }
    this.#lastEditTo = to;
  }

  #endRawText(to: number): void {
    if (this.#rawFrom === -1) return;
    const raw = this.#source.slice(this.#rawFrom, to);
    this.#edit(
      this.#rawFrom,
      to,
      this.#raw === 'drop' ? '' : escapeRawText(raw, this.#raw === 'escape-markup-only'),
      false,
    );
    this.#rawFrom = -1;
  }
}

/**
 * `html` with the end tags that close nothing dropped and its nesting
 * bounded at `maxDepth`, every other byte kept as written. See the module
 * comment for exactly what changes, and why a parser reading the result does
 * the same work for ordinary mail and linear work for hostile mail.
 *
 * Linear in the length of `html`. Throws a `RangeError` for a `maxDepth` that
 * is not a whole number of at least 1.
 */
export function normalizeHtmlStructure(html: string, options: NormalizeHtmlOptions = {}): string {
  const reader = new StructureReader(html, options.maxDepth);
  reader.end(html);
  const edits = reader.finish();
  if (edits.length === 0) return html;
  const parts: string[] = [];
  let at = 0;
  for (const edit of edits) {
    parts.push(html.slice(at, edit.from), edit.text);
    at = edit.to;
  }
  parts.push(html.slice(at));
  return parts.join('');
}
