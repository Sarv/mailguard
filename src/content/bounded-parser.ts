/**
 * `htmlparser2`'s `Parser`, with the parser's own stack of open elements kept
 * shallow, so that reading a body costs time in proportion to its length
 * however deeply it nests.
 *
 * WHY. The parser keeps the open elements in an array whose top is its FIRST
 * entry. Every start tag `unshift`s onto it, moving every entry already there,
 * and every end tag `indexOf`s it, all the way down when the tag closes
 * nothing. Both cost as much as the document is deep at that point, so a body
 * that opens elements and leaves them open costs the square of its length:
 * 3 MB of it held `extractHtml` for most of a minute, and `scan()` reads every
 * message that arrives. 11.x and 12.x do the same and are ESM-only, which the
 * CommonJS build of this package cannot take, so the fix is here.
 *
 * HOW, without forking the parser. It asks `isVoidElement` (its documented
 * extension point) whether an element can hold content: once as a start tag
 * is read, once more after reporting it, and once as an end tag is read.
 * Answering that question is enough:
 *
 * - **A start tag deeper than the bound** ({@link MAX_PARSER_DEPTH} unless
 *   told otherwise) is answered "void", so the parser does not push it. This
 *   class tells the handler it opened and keeps it open on a stack of its
 *   own, which it pushes and pops at the END. Its end tag closes it, and so
 *   does the end of any element below it, in the order and with the flags
 *   the parser would have used. Its end tag never reaches the parser, which
 *   never held it.
 * - **An end tag that closes nothing** is answered "void", so the parser
 *   ignores it without searching its stack. That is what the search would
 *   have concluded. A count of open elements per name answers it in one step.
 *
 * PINNED to `htmlparser2` 10.1.0 exactly (see `package.json`): this relies on
 * the order in which that release asks `isVoidElement` and reports a tag, and
 * a release that changed it would have to be checked against
 * `test/bounded-parser.test.ts` before it is taken.
 *
 * WHAT CHANGES. Up to the bound, nothing: the handler gets every event the
 * parser would have sent, in the same order. Past it, elements are tracked
 * by their end tags only. A start tag that closes the element before it (an
 * `<li>` after an `<li>`, a block after a `<p>`, a table cell after a cell)
 * looks only at the deepest element the parser itself holds, and a
 * self-closing tag is read as a start tag. No mail nests that deep: the
 * 56-reply thread in the tests reaches 115 levels, about two per reply.
 *
 * HTML only, with entities decoded: the one way this package parses.
 */
import { Parser, type Handler } from 'htmlparser2';

/**
 * How deep the parser's own stack may go, unless told otherwise. Up to here,
 * its cost per tag is that of moving or searching at most this many entries,
 * a small constant; past here, this class keeps the elements itself (see
 * above). Deep enough that a reply chain shaped like the one in the tests
 * needs over two hundred replies to reach it.
 */
export const MAX_PARSER_DEPTH = 512;

export interface BoundedParserOptions {
  /**
   * How many elements the parser itself may hold open: a whole number, at
   * least 1. Default {@link MAX_PARSER_DEPTH}.
   */
  maxDepth?: number;
}

/** A tag the structure leaves out, as {@link BoundedParser} tells a subclass of it. */
export interface OmittedTag {
  /**
   * `stray`: an end tag that closes nothing. `beyond-start` and `beyond-end`:
   * the tags of an element past the bound.
   */
  kind: 'stray' | 'beyond-start' | 'beyond-end';
  name: string;
  /** Where the tag begins in the source: its `<`. */
  start: number;
  /** Where it ends: its `>`, or the last character written, for a tag cut off. */
  end: number;
  /**
   * For `beyond-start`: the tokenizer reads what follows as raw text, up to
   * the matching end tag, not as markup (`<script>`, `<style>`, `<title>`,
   * `<textarea>` and `<xmp>`, unless written self-closing).
   */
  rawText: boolean;
}

/** The elements whose content the tokenizer reads as raw text. */
const RAW_TEXT: ReadonlySet<string> = new Set(['script', 'style', 'title', 'textarea', 'xmp']);

/**
 * End tags the parser keeps its own record of, whether or not they close
 * anything: each one moves its record of being inside SVG or MathML, which
 * decides whether a later `<x/>` closes itself. One that closes nothing is
 * therefore not a tag the structure can leave out.
 */
const CONTEXT_END_TAGS: ReadonlySet<string> = new Set([
  'svg',
  'math',
  'mi',
  'mo',
  'mn',
  'ms',
  'mtext',
  'annotation-xml',
  'foreignobject',
  'desc',
  'title',
]);

/** Add `by` to the count kept for `name`. */
function count(counts: Map<string, number>, name: string, by: number): void {
  counts.set(name, (counts.get(name) ?? 0) + by);
}

export class BoundedParser extends Parser {
  readonly #maxDepth: number;
  /** Everything written, so an end tag's name can be read before the parser acts on it. */
  #source = '';
  /** Where the name of the tag being read begins, as the tokenizer reported it. */
  #nameStart = 0;
  /** Elements on the parser's own stack. Never more than the bound. */
  #kept = 0;
  /** How many of each name are on the parser's own stack. */
  readonly #keptOpen = new Map<string, number>();
  /** Elements open past the bound, innermost last. */
  readonly #beyond: string[] = [];
  /** How many of each name are open past the bound. */
  readonly #beyondOpen = new Map<string, number>();
  /** The start tag being read: what the parser was told, and whether it went past the bound. */
  #startTag = { void: false, beyond: false };
  /** The start tag being read past the bound was written self-closing. */
  #selfClosing = false;
  /** An end tag is being read, so `isVoidElement` is asked about an end tag. */
  #readingEndTag = false;
  /** The handler was just told of a start tag, and the parser's next question is about it again. */
  #reported = false;
  /** The parser is about to close the element past the bound that it was told was void. */
  #holdClose = false;
  readonly #handler: Partial<Handler>;

  constructor(handler: Partial<Handler>, options: BoundedParserOptions = {}) {
    const maxDepth = options.maxDepth ?? MAX_PARSER_DEPTH;
    if (!Number.isInteger(maxDepth) || maxDepth < 1) {
      throw new RangeError('maxDepth must be a whole number, at least 1');
    }
    // The parser reports to these two first; nothing reaches them before
    // `super()` returns, so `relay.parser` is always set when they run.
    const relay = {} as { parser: BoundedParser };
    super(
      {
        ...handler,
        onopentag: (name, attribs, isImplied) => relay.parser.#opened(name, attribs, isImplied),
        onclosetag: (name, isImplied) => relay.parser.#closed(name, isImplied),
      },
      { decodeEntities: true },
    );
    relay.parser = this;
    this.#handler = handler;
    this.#maxDepth = maxDepth;
  }

  /**
   * Called with each tag the structure leaves out: an end tag that closes
   * nothing, and both tags of an element past the bound. Nothing by default;
   * a subclass that rewrites the source, like `normalizeHtmlStructure`, learns
   * here what to drop.
   */
  protected omitted(_tag: OmittedTag): void {
    // Nothing to do unless a subclass asks.
  }

  override write(chunk: string): void {
    this.#source += chunk;
    super.write(chunk);
  }

  override reset(): void {
    super.reset();
    this.#source = '';
    this.#nameStart = 0;
    this.#kept = 0;
    this.#keptOpen.clear();
    this.#beyond.length = 0;
    this.#beyondOpen.clear();
    this.#startTag = { void: false, beyond: false };
    this.#selfClosing = false;
    this.#readingEndTag = false;
    this.#reported = false;
    this.#holdClose = false;
  }

  protected override isVoidElement(name: string): boolean {
    if (this.#readingEndTag) return this.#ignoreEndTag(name);
    if (this.#reported) {
      // The parser asks again about the start tag it has just reported, to
      // decide whether to close it at once. The answer must not change.
      this.#reported = false;
      return this.#startTag.void;
    }
    const isVoid = super.isVoidElement(name);
    const beyond = !isVoid && this.#kept >= this.#maxDepth;
    this.#startTag = { void: isVoid || beyond, beyond };
    return this.#startTag.void;
  }

  override onopentagname(start: number, endIndex: number): void {
    this.#nameStart = start;
    super.onopentagname(start, endIndex);
  }

  /** A self-closing tag past the bound is read as a start tag. */
  override onselfclosingtag(endIndex: number): void {
    if (!this.#startTag.beyond) {
      super.onselfclosingtag(endIndex);
      return;
    }
    this.#selfClosing = true;
    this.onopentagend(endIndex);
    this.#selfClosing = false;
  }

  override onclosetag(start: number, endIndex: number): void {
    this.#nameStart = start;
    const name = this.#source.slice(start, endIndex).toLowerCase();
    if ((this.#beyondOpen.get(name) ?? 0) > 0) {
      // An element past the bound: closed here, because the parser never held
      // it, and must not move its SVG or MathML record for it either.
      this.endIndex = endIndex;
      this.#omit('beyond-end', name, false);
      this.#closeBeyond(name);
      this.startIndex = endIndex + 1;
      return;
    }
    this.#readingEndTag = true;
    super.onclosetag(start, endIndex);
    this.#readingEndTag = false;
  }

  /**
   * Whether the parser should skip its own handling of this end tag: true when
   * it would find nothing to close.
   */
  #ignoreEndTag(name: string): boolean {
    if (super.isVoidElement(name)) {
      // `</br>`: the parser reads it as `<br>`, as browsers do. Any other
      // void element's end tag closes nothing.
      if (name !== 'br') this.#omit('stray', name, false);
      return true;
    }
    if ((this.#keptOpen.get(name) ?? 0) > 0) return false;
    if (name === 'p') {
      // A `</p>` with no paragraph open is an empty paragraph, in browsers
      // and in the parser, which opens and closes one. Sent from here, so the
      // parser does not search its stack first.
      this.#handler.onopentagname?.('p');
      this.#handler.onopentag?.('p', {}, true);
      this.#handler.onclosetag?.('p', false);
    } else if (!CONTEXT_END_TAGS.has(name)) {
      this.#omit('stray', name, false);
    }
    return true;
  }

  #opened(name: string, attribs: Record<string, string>, isImplied: boolean): void {
    // `<br>` from a `</br>` is reported while an end tag is read, and is void.
    if (!this.#readingEndTag) {
      this.#reported = true;
      if (this.#startTag.beyond) {
        this.#beyond.push(name);
        count(this.#beyondOpen, name, 1);
        this.#holdClose = true;
        this.#omit('beyond-start', name, RAW_TEXT.has(name) && !this.#selfClosing);
      } else if (!this.#startTag.void) {
        this.#kept += 1;
        count(this.#keptOpen, name, 1);
      }
    }
    this.#handler.onopentag?.(name, attribs, isImplied);
  }

  #closed(name: string, isImplied: boolean): void {
    if (this.#holdClose) {
      // The parser closing the element it was told was void: it stays open.
      this.#holdClose = false;
      return;
    }
    if (!super.isVoidElement(name)) {
      // An element the parser holds is closing, so everything opened past
      // the bound, which is all above it, closes first.
      this.#closeBeyond();
      this.#kept -= 1;
      count(this.#keptOpen, name, -1);
    }
    this.#handler.onclosetag?.(name, isImplied);
  }

  /**
   * Close elements past the bound, innermost first: down to and including the
   * innermost `through`, or every one of them. Only the element an end tag
   * names is closed explicitly; the parser marks the rest as implied.
   */
  #closeBeyond(through?: string): void {
    while (this.#beyond.length > 0) {
      const name = this.#beyond.pop() as string;
      count(this.#beyondOpen, name, -1);
      this.#handler.onclosetag?.(name, name !== through);
      if (name === through) return;
    }
  }

  /**
   * Tell a subclass about the tag being read, with its bounds in the source.
   * Found from where the tokenizer said its name is, not from the parser's
   * `startIndex`, which an end tag with a space before its `>` leaves pointing
   * inside that tag. A start tag's `<` comes right before its name and its
   * `>` is the parser's `endIndex`. An end tag's `</` comes before its name
   * with at most whitespace between, and the tokenizer reads on from the name
   * to the first `>`.
   */
  #omit(kind: OmittedTag['kind'], name: string, rawText: boolean): void {
    if (kind === 'beyond-start') {
      this.omitted({ kind, name, start: this.#nameStart - 1, end: this.endIndex, rawText });
      return;
    }
    const close = this.#source.indexOf('>', this.endIndex);
    this.omitted({
      kind,
      name,
      start: this.#source.lastIndexOf('</', this.#nameStart - 2),
      end: close === -1 ? this.#source.length - 1 : close,
      rawText,
    });
  }
}
