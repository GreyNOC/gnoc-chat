/* A copy of greynoc-chat lib/leakscrub.mjs (2026-12-15), kept beside refuse.mjs so the phone filters with the site's own
 * patterns. Copy it again when the site's changes; the site checks what arrives with the same module either way. */
/* One scrubber for text that leak sites and onion indexes write (RansomLook titles and descriptions, the first-hand
 * reader's victim names, onion-index titles, a company lookup's leak rows). Nothing that leads to a leak site or to
 * stolen data survives it: an onion host, a magnet link, a file-sharing link, a Telegram handle, any web address; nor a
 * way to reach a crew: a mail address, a Tox or Session id (long hex).
 *
 * The red team (2026-12-15) got all of those past the old per-module patterns three ways, so this module holds to:
 *   - hidden characters go FIRST: a zero-width space inside `.onion`, a control character the old cleaner turned into
 *     a space only after the pattern had looked, and bidi overrides that make a name read backwards;
 *   - a separator may be spaced or spelled: `x .onion`, `t. me/crew`, `mega . nz`, `x[.]onion`, `x (dot) onion`;
 *   - a scheme may be spaced: `h ttps://`.
 * It is text in, text out, for display as text: escaping is the renderer's job, as it always was. */

// Format and invisible characters: soft hyphen, Arabic letter mark, Hangul fillers, Khmer vowels inherent, Mongolian
// selectors, zero-width and directional marks, bidi embeddings and overrides, word joiners and invisible operators,
// variation selectors, the BOM. Controls (C0, DEL, C1) separately.
const INVISIBLE = /[\u00ad\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff]/g;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]+/g;
// A tag is markup, not text, and goes before the patterns look: `abc<b>.onion` read as `abc .onion` once a later cleaner
// removed the tag. Bounded, so a lone "<" cannot make the pattern scan the rest of the string.
const TAG = /<[^<>]{0,200}>/g;

const DOT = String.raw`\s*(?:\.|\[\s*\.\s*\]|\(\s*\.\s*\)|\[\s*dot\s*\]|\(\s*dot\s*\)|\s\bdot\b\s)\s*`;
const LEAKY = new RegExp([
  String.raw`\b[a-z2-7]{16,56}${DOT}onion\b\S*`, // an onion host, however the dot is written
  String.raw`\b[a-z2-7]{56}\b`, //                   a v3 onion address on its own
  String.raw`magnet\s*:\s*\?\S*`,
  String.raw`\bmega${DOT}nz\b\S*`,
  String.raw`\bgofile${DOT}io\b\S*`,
  String.raw`\bpixeldrain\b\S*`,
  String.raw`\bt${DOT}me\s*\/\s*\S*`,
  String.raw`\bh\s*t\s*t\s*p\s*s?\s*:\s*\/\s*\/\s*\S*`, // a web address, its scheme spaced or not
  String.raw`\bwww${DOT}[a-z0-9-]+(?:${DOT}[a-z0-9-]+)+\S*`,
  String.raw`\b[0-9a-f]{60,80}\b`, //                 a Tox or Session id
  String.raw`[\w.+-]+\s*@\s*[\w-]+(?:${DOT}[\w-]+)+`, // a mail address, spaced or not
].join("|"), "gi");

/* The text with hidden characters gone and every leaky run replaced by `replacement`. Whitespace is collapsed. */
const visible = (value) => String(value == null ? "" : value).replace(INVISIBLE, "").replace(TAG, " ").replace(CONTROL, " ").replace(/\s+/g, " ");
export function scrubLeaky(value, replacement = "[removed]") {
  const text = visible(value);
  return text.replace(LEAKY, replacement).replace(/\s+/g, " ").trim();
}

/* Whether the text carries anything scrubLeaky would remove (after its hidden characters are gone). */
export function isLeaky(value) {
  const text = visible(value);
  LEAKY.lastIndex = 0;
  const hit = LEAKY.test(text);
  LEAKY.lastIndex = 0;
  return hit;
}

/* Hidden characters and tags out, controls to spaces, whitespace collapsed: what every leak-site string goes through. */
export const visibleText = (value) => visible(value).trim();
