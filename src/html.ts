/**
 * The HTML-structure entry point: `@sarv-in/mailguard/html`.
 *
 * Costs `htmlparser2` and nothing else. For a consumer that parses mail HTML
 * itself, or hands it to a library that does (an HTML-to-text converter, a
 * sanitiser), and must not let a hostile body make that parse quadratic:
 * {@link BoundedParser} is `htmlparser2`'s `Parser` with its stack bounded,
 * and {@link normalizeHtmlStructure} rewrites a body so that any plain
 * `htmlparser2` reads it in linear time.
 */
export {
  BoundedParser,
  MAX_PARSER_DEPTH,
  type BoundedParserOptions,
  type OmittedTag,
} from './content/bounded-parser.js';
export { normalizeHtmlStructure, type NormalizeHtmlOptions } from './content/html-structure.js';
