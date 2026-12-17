// `html-to-text` 10 ships no type declarations, and the tests call one
// function of it, as `mailparser` does: with a body and no options.
declare module 'html-to-text' {
  export function htmlToText(html: string, options?: Record<string, unknown>): string;
}
