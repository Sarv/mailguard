/**
 * A long Gmail reply chain, built rather than recorded: the shape of the
 * message that froze the first consumer's reader for 51 seconds.
 *
 * Every reply quotes the one before it in full, so the newest message carries
 * the whole thread nested one blockquote deeper per reply — 56 replies made it
 * 2.7 MB of HTML, 56 levels deep, with about 950 links and 550 images. Each
 * level here is what one of those replies holds: a paragraph, 17 links to
 * assorted domains (every sixth one's text names a domain its href does not
 * go to), 10 images, a 50-row table, and Gmail's attribution line and quote
 * container around the previous level.
 *
 * Built, because the real one is somebody's mail. Deterministic, because the
 * equivalence tests pin what the extractor makes of it.
 */
const DOMAINS: readonly string[] = [
  'example.com',
  'docs.example.org',
  'cdn.vendor.net',
  'shop.retail.co.uk',
  'news.daily.io',
  'calendar.acme.com',
  'drive.storage.app',
  'support.helpdesk.dev',
  'paypal.com',
  'bank.example.com',
  'travel.agency.travel',
  'music.stream.fm',
  'maps.geo.info',
  'tickets.events.biz',
  'jobs.board.work',
  'photos.share.pics',
  'forum.community.net',
];

const PARAGRAPH_STYLE = 'margin:0 0 12px 0;font-family:Arial,Helvetica,sans-serif;font-size:14px';
const PROSE =
  'Thanks for the update on the quarterly plan &amp; the budget. Let&#39;s review the numbers before Friday. ';
const QUOTE_STYLE =
  'margin:0px 0px 0px 0.8ex;border-left:1px solid rgb(204,204,204);padding-left:1ex';

export interface ReplyChainOptions {
  /** Replies in the thread; the newest quotes all the others. Default 56. */
  levels?: number;
  /** Rough size of the whole message in characters. Default 2.7 million. */
  bytes?: number;
  /** Give every sixth link text naming a domain its href does not go to. Default true. */
  mismatches?: boolean;
}

/** The newest message's HTML body. */
export function replyChain(options: ReplyChainOptions = {}): string {
  const levels = options.levels ?? 56;
  const perLevel = Math.floor((options.bytes ?? 2_700_000) / levels);
  const mismatches = options.mismatches ?? true;

  const level = (i: number, inner: string): string => {
    let body = `<div dir="ltr"><p style="${PARAGRAPH_STYLE}">Message ${i}: ${PROSE.repeat(6)}</p>`;
    for (let k = 0; k < 17; k++) {
      const domain = DOMAINS[(i + k) % DOMAINS.length] as string;
      const lying = mismatches && k % 6 === 0;
      const href = lying
        ? `https://login-${i}-${k}.phish${k}.ru/track?u=${i}&amp;k=${k}`
        : `https://${domain}/path/${i}/${k}?utm_source=mail&amp;utm_medium=email&amp;id=${i * 100 + k}`;
      const text = lying
        ? `https://${domain}/account`
        : `Open item ${k} on ${domain.split('.')[0]}`;
      body += `<a href="${href}" target="_blank" style="color:#1155cc;text-decoration:underline"><span style="font-size:13px">${text}</span></a> &nbsp;|&nbsp; `;
    }
    for (let k = 0; k < 10; k++) {
      body += `<img src="https://images.cdn${k}.example.net/assets/${i}/${k}.png?w=600&amp;h=400" width="120" height="80" alt="Image ${k}" style="display:inline-block;border:0;outline:none;max-width:100%">`;
    }
    let rows = '';
    for (let r = 0; r < 50; r++) {
      rows += `<tr><td style="padding:4px 8px;border:1px solid #dddddd;font-family:Arial,sans-serif;font-size:12px">Row ${r} item</td><td style="padding:4px 8px;border:1px solid #dddddd;text-align:right">${(r * 37.5).toFixed(2)}</td></tr>`;
    }
    body += `<table cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;width:100%"><tbody>${rows}</tbody></table>`;
    const pad = Math.max(0, perLevel - body.length - 600);
    body += `<p style="color:#222222">${'Regards, the team. '.repeat(Math.floor(pad / 19))}</p></div>`;
    if (inner) {
      const minute = String(i % 60).padStart(2, '0');
      const attribution = `On Mon, 3 Nov 2026 at 10:${minute}, Person ${i - 1} &lt;person${i - 1}@example.com&gt; wrote:`;
      body += `<br><div class="gmail_quote"><div dir="ltr" class="gmail_attr">${attribution}<br></div><blockquote class="gmail_quote" style="${QUOTE_STYLE}">${inner}</blockquote></div>`;
    }
    return body;
  };

  let html = '';
  for (let i = 1; i <= levels; i++) html = level(i, html);
  return html;
}
