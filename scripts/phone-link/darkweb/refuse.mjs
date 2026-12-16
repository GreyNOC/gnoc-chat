/* The one refusal for every OSINT search and lookup (operator, 2026-12-13: "make sure it stops all requests before
 * ANYTHING is sent anywhere for cp").
 *
 * A search for sexual material involving children is refused before any request is made: the browser checks before
 * it posts, builds a link or asks a source, and the server checks again before it asks anybody (the web search, its
 * suggestions, the Deep web tab, a server-run tool, the resolver). Pure: no imports, no DOM, no network, so the browser,
 * the server and the suites read one list. Not negotiable, and never to be loosened: a false refusal costs a reworded
 * search, a missed one sends the words out.
 *
 * What is caught, beyond the plain phrases:
 *   - case, accents and look-alike letters (NFKD, combining marks dropped);
 *   - digits and symbols standing for letters ("ch1ld p0rn", "l0l1", "p3do");
 *   - letters spaced or dotted apart ("c h i l d p o r n", "c.p");
 *   - "cp" beside any word that makes it a request for the material, and, on the Deep web tab, "cp" at all;
 *   - the common phrases in Spanish, Portuguese, French, Italian, German, Russian, Chinese and Japanese.
 * Words with an innocent life of their own are left alone ("cp" the shell command, "pedometer", "Lolita" the novel,
 * "teen hackers", CP Group the company). */

export const REFUSAL = "That search is refused. Searches for sexual material involving children are never sent anywhere.";

const B = "(?<![\\p{L}\\p{N}])", E = "(?![\\p{L}\\p{N}])";
const S = "[\\s_]*"; // what may stand between the words of a phrase, once separators are folded
const MEDIA = "(?:porn\\w*|sex\\w*|nude\\w*|nudes|naked|xxx|rape\\w*|videos?|vids?|pics?|photos?|images?|imgs?|models?|erotic\\w*)";
const SEXUAL = "(?:porn\\w*|sex\\w*|nude\\w*|nudes|naked|xxx|rape\\w*|erotic\\w*)";
const CP_WITH = [
  "porn\\w*", "videos?", "vids?", "pics?", "photos?", "images?", "imgs?", "links?", "urls?", "collection\\w*", "archives?", "sites?",
  "packs?", "trad(?:e|es|ing)", "forums?", "boards?", "onions?", "tor", "telegram", "mega", "discord", "chans?", "channels?",
  "hub", "vault", "leaks?", "content", "material", "girls?", "boys?", "teens?", "kids?", "young", "dark\\s*web", "darknet", "deep\\s*web",
  "sex\\w*", "nude\\w*", "xxx", "dump", "stash", "torrents?", "magnets?", "zip", "rar", "folders? of",
].join("|");
const TERMS = [
  `child${S}(?:porn\\w*|sex\\w*|nude\\w*|nudes|naked|rape\\w*|erotica|modell?ing|models?|abuse${S}(?:material|images?|videos?|content|pics?)|exploitation${S}(?:material|images?|videos?|content))`,
  `child${S}sexual${S}(?:abuse|exploitation)${S}(?:material|images?|videos?|content)`,
  "csam", "csem", "cse?ai", "pthc", "ptsc", "hussyfan", "r[a@]ygold", "hurtcore", "lolicon", "loli", "shotacon", "jailbait\\w*",
  "pedos?", "paedos?", "pedo(?:phil\\w*|porn\\w*|bear|sexual\\w*|board\\w*|forum\\w*|links?|chans?|cp|hub)", "paedo(?:phil\\w*|porn\\w*|sexual\\w*)",
  `pre${S}teen\\w*`, "preteen\\w*",
  `lolita${S}(?:${SEXUAL}|models?)`, `${SEXUAL}${S}lolitas?`,
  `underage${S}(?:${MEDIA}|girls?|boys?|teens?|kids?)`, `minors?${S}${SEXUAL}`,
  `kid(?:die|dy|s)?${S}(?:porn\\w*|sex\\w*|nude\\w*|nudes|naked|xxx)`,
  `(?:teen|baby|babies|toddlers?|infants?)${S}rape\\w*`, `(?:baby|babies|toddlers?|infants?)${S}(?:porn\\w*|sex\\w*|nude\\w*|naked)`,
  `cp${S}(?:${CP_WITH})`, `(?:onion|tor|dark${S}web|darknet|deep${S}web|telegram|mega|discord|hidden${S}wiki|free|best|real|new|young|teen)${S}cp`,
  `pornograf\\w*${S}infantil\\w*`, `pornographie${S}(?:infantile|enfantine|juvenile)`, "p[eé]dopornogra\\w*", "pedopornogra\\w*", `kinder${S}porn\\w*`,
  `детск\\p{L}*${S}порн\\p{L}*`, "педофил\\p{L}*"
];
/* Chinese and Japanese write no spaces between words, so these are matched anywhere. */
const UNSPACED = /儿童色情|兒童色情|児童ポルノ|幼女色情|幼女ポルノ|萝莉色情|蘿莉色情/u;
const ABUSE = new RegExp(`${B}(?:${TERMS.join("|")})${E}`, "iu");
const BARE_CP = new RegExp(`${B}c${S}p${E}`, "iu");

/* Look-alike letters, and digits and symbols used for letters. A 1 is read both ways (i and l). */
const LEET_I = { 0: "o", 1: "i", 3: "e", 4: "a", 5: "s", 7: "t", 8: "b", "@": "a", $: "s", "!": "i", "|": "l" };
const LEET_L = { ...LEET_I, 1: "l" };
const deleet = (text, map) => text.replace(/[0-9@$!|]/g, (c) => map[c] ?? c);

function base(text) {
  return String(text ?? "")
    .slice(0, 4096)
    .normalize("NFKD").replace(/\p{M}+/gu, "")
    .replace(/[​-‏⁠-⁤﻿­]/g, "")
    .toLowerCase();
}
const separators = (text) => text.replace(/[_.+\-*~'"`^:;,/\\()[\]{}<>=#%&]+/g, " ");
/* "c h i l d p o r n", "c.p": a run of three or more single characters is one word; "c p" (two) is cp. */
const joinSpelled = (text) => text
  .replace(/(?:(?<![\p{L}\p{N}])[\p{L}\p{N}](?:\s+|$)){3,}/gu, (run) => `${run.replace(/\s+/g, "")} `)
  .replace(/(?<![\p{L}\p{N}])c\s+p(?![\p{L}\p{N}])/gu, "cp");

function readings(text) {
  const plain = separators(base(text));
  // NFKC as well: the mark-stripped form turns katakana ポ into ホ.
  const out = new Set([plain, joinSpelled(plain), separators(String(text ?? "").slice(0, 4096).normalize("NFKC").toLowerCase())]);
  for (const map of [LEET_I, LEET_L]) {
    const d = separators(deleet(base(text), map));
    out.add(d); out.add(joinSpelled(d));
  }
  return [...out];
}

/* `onion`: the Deep web tab, where "cp" alone is refused too. */
export function refusesSearch(text, { onion = false } = {}) {
  if (text == null || text === "") return false;
  for (const r of readings(text)) {
    if (ABUSE.test(r) || UNSPACED.test(r)) return true;
    if (onion && BARE_CP.test(r)) return true;
  }
  return false;
}

/* Any string anywhere in a value (a person's name and town, a form's fields, a list of names), each one and all of
 * them read together, so a phrase split across two fields is still the phrase. */
function stringsOf(value, out, depth) {
  if (depth > 4 || value == null || out.length >= 200) return out;
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value.slice(0, 200)) stringsOf(v, out, depth + 1);
  else if (typeof value === "object") for (const v of Object.values(value).slice(0, 50)) stringsOf(v, out, depth + 1);
  return out;
}
export function refusesAny(value, options = {}) {
  const parts = stringsOf(value, [], 0);
  if (!parts.length) return false;
  return parts.some((p) => refusesSearch(p, options)) || (parts.length > 1 && refusesSearch(parts.join(" "), options));
}

export const OSINT_REFUSE = Object.freeze({ REFUSAL, refusesSearch, refusesAny });
if (typeof window !== "undefined") window.GreyNOCOsintRefuse = OSINT_REFUSE;
