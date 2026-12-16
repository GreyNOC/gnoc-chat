#!/usr/bin/env node
/* GreyNOC dark-web reader. Runs on the Fold4 in Termux only, never on the laptop or the site's server.
 *
 * Owner's rules (2026-12-15):
 *   1. Safety: our IP never reaches a leak site. Every request goes through Tor with names resolved inside Tor, and
 *      each site gets its own circuit. The onion addresses stay on the phone (sites.json) and are never written out.
 *   2. File listings: record names, counts and sizes a public page shows. Never open or download a file.
 *   3. Passive recon only: load the public landing page and read its text. No scripts, no forms, no logins. A page
 *      that wants a login, an invite, a captcha or payment is marked "gated" and skipped, never retried another way.
 * And always: a page that trips the child-abuse refusal (refuse.mjs, a copy of the site's public/osint-refuse.js) is
 * dropped whole, nothing kept but the word "refused".
 *
 * Usage (in ~/gnoc-darkweb):
 *   node scrape.mjs --refresh-sites [--top N]   ask RansomLook (through Tor) which groups posted lately, and where
 *   node scrape.mjs --group NAME                 read one group's landing page(s)
 *   node scrape.mjs --all [--export]             read every group in sites.json; --export also writes out/export.json
 * Output: out/<timestamp>.jsonl, one record per site read, the page's scrubbed text included; it never leaves the phone
 * and is deleted after RAW_KEEP_DAYS. out/export.json is what the laptop collects for the website: structured fields
 * only (group, status, victim domain, size, file count, kinds of data from a fixed list), never the groups' own words.
 *
 * Egress (owner, 2026-12-15: whole-phone lockdown "yes"): Orbot is the phone's always-on VPN with "Block connections
 * without VPN", and this reader speaks to Orbot's SOCKS port. Before every run it checks that a request through the
 * SOCKS port AND a plain request with no proxy both come out of Tor, and that no Tor client of Termux's own is running
 * (that would be Tor over Tor, and it is not the client the lockdown was set up for). The laptop's collector checks the
 * lockdown itself over adb before it starts a run. */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { refusesSearch } from "./refuse.mjs";
import { scrubLeaky, isLeaky } from "./leakscrub.mjs";

const HOME = path.dirname(new URL(import.meta.url).pathname);
const SOCKS = "127.0.0.1:9050";
const UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"; // Tor Browser's
const CLEARNET = new Set(["check.torproject.org", "www.ransomlook.io"]);
const ONION = /^(?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion$/;
const MAX_BYTES = 3 << 20;
const PAUSE_MS = 8_000;

/* The only network code in this file. curl with -q (no .curlrc), a clean environment (no proxy variables to override
 * it) and --socks5-hostname, so the name is resolved by Tor and the only socket curl opens is to the Tor client. */
export function torGet(url, circuit, { timeout = 90, maxBytes = MAX_BYTES } = {}) {
  const u = new URL(url);
  if (!["http:", "https:"].includes(u.protocol)) throw new Error(`refused scheme ${u.protocol}`);
  if (!ONION.test(u.hostname) && !CLEARNET.has(u.hostname)) throw new Error("refused host: not an onion or an allowed API");
  const args = ["-q", "-sS", "--compressed", "-m", String(timeout), "--max-filesize", String(maxBytes),
    "--proto", "=http,https", "--socks5-hostname", SOCKS, "--proxy-user", `${circuit}:gnoc`,
    "-A", UA, "-H", "Accept: text/html,application/json;q=0.9", "-H", "Accept-Language: en-US,en;q=0.5",
    "-o", "-", "-w", "\n__GNOC__ %{http_code} %{content_type}", "--", u.href];
  const r = spawnSync("curl", args, { env: { PATH: process.env.PATH, HOME: process.env.HOME }, maxBuffer: maxBytes + 65536 });
  if (r.error) throw r.error;
  // curl prints the -w line even when it aborts (63 = over the size cap, 28 = timeout): never read a half answer.
  if (r.status !== 0) throw new Error(`curl exit ${r.status}: ${(r.stderr.toString() || "").trim().slice(0, 160)}`);
  const out = r.stdout.toString("utf8");
  const at = out.lastIndexOf("\n__GNOC__ ");
  if (at < 0) throw new Error((r.stderr.toString() || "no answer").trim().slice(0, 160));
  const [, code, type = ""] = out.slice(at).trim().split(" ");
  return { status: Number(code), type, body: out.slice(0, at) };
}

/* Abort unless Orbot's SOCKS port answers and the exit is Tor, a request with NO proxy at all also comes out of Tor
 * (the lockdown is holding), and Termux is not running a Tor client of its own. */
function preflight() {
  if (spawnSync("pgrep", ["-x", "tor"]).status === 0) throw new Error("preflight: a Tor client of Termux's own is running; this reader uses Orbot only (pkill -x tor)");
  const viaSocks = JSON.parse(torGet("https://check.torproject.org/api/ip", "preflight").body);
  if (viaSocks.IsTor !== true) throw new Error("preflight: the SOCKS port's traffic is not leaving through Tor; stopping");
  const direct = spawnSync("curl", ["-q", "-sS", "-m", "60", "--proto", "=https", "https://check.torproject.org/api/ip"], { env: { PATH: process.env.PATH, HOME: process.env.HOME }, maxBuffer: 65536 });
  let plain = null;
  try { plain = JSON.parse(direct.stdout.toString()); } catch {}
  if (direct.status === 0 && plain && plain.IsTor !== true) throw new Error("preflight: a request with no proxy left OUTSIDE Tor, so the lockdown is off; stopping");
  if (!plain) throw new Error("preflight: could not confirm the lockdown (the plain request got no answer); stopping");
  return viaSocks.IP;
}

/* What must not survive: addresses that lead to a leak site or stolen data (leakscrub.mjs, the site's own patterns:
 * hidden characters out first, a dot written with spaces or spelled out still caught), and personal data in file names. */
const PERSONAL = [
  /\+?\d[\d ()-]{8,}\d/g,                // phone numbers
  /\b\d{3}-\d{2}-\d{4}\b/g,              // SSN-shaped
  /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,   // IBAN-shaped
  /\b(?:\d[ -]?){13,19}\b/g,             // card-number-shaped
];
export function scrub(s) {
  let t = scrubLeaky(s, "[link removed]");
  for (const re of PERSONAL) t = t.replace(re, "[removed]");
  return t.replace(/\s+/g, " ").trim();
}

const GATE = /captcha|i am not a robot|enter the (?:code|characters)|ddos[- ]?(?:protection|guard)|you are in (?:the )?queue|access denied|sign in|log ?in to|register|invite code|password/i;
const SIZE = /\b\d+(?:[.,]\d+)?\s?(?:[KMGT]i?B|bytes)\b/i;
const FILE = /[^\s/\\]{1,120}\.(?:zip|rar|7z|tar|gz|tgz|pdf|xlsx?|docx?|csv|sql|bak|txt|pst|json|mdb|accdb|dump|db)\b/i;

/* A numeric entity becomes its character, except a control or a direction mark, which becomes a space. */
const charOf = (n) => (n < 32 || (n >= 127 && n < 160) || (n >= 0x200b && n <= 0x200f) || (n >= 0x202a && n <= 0x202e) || (n >= 0x2066 && n <= 0x2069) || n > 0x10ffff)
  ? " " : String.fromCodePoint(n);

/* Text only, read with a tolerant scan: scripts, styles, forms' hidden parts and comments are thrown away unread. */
export function readPage(html) {
  const cleaned = String(html)
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<(script|style|noscript|svg|template|iframe)\b[\s\S]*?<\/\1\s*>/gi, " ");
  const title = (cleaned.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || "";
  const hasPassword = /<input[^>]+type\s*=\s*["']?password/i.test(cleaned);
  const text = cleaned
    .replace(/<(?:br|\/p|\/div|\/li|\/tr|\/h\d|\/a|\/td|\/span)\b[^>]*>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, x) => charOf(parseInt(x, 16))).replace(/&#(\d{1,7});/g, (_, d) => charOf(Number(d)));
  // Only a repeat of the line just before is dropped: a global de-duplication moves a victim whose name also shows up
  // earlier on the page (a ticker, a "latest" box) out of its own card, and its size and countdown go to its neighbour.
  const lines = text.split("\n").map((l) => l.replace(/\s+/g, " ").trim()).filter((l) => l.length >= 2 && l.length <= 400)
    .filter((l, i, all) => i === 0 || l !== all[i - 1]);
  return { title: title.replace(/\s+/g, " ").trim(), lines, hasPassword };
}

export function judge(status, page) {
  if (status === 401 || status === 402 || status === 403 || status === 429) return "gated";
  if (page.hasPassword) return "gated";
  const head = [page.title, ...page.lines.slice(0, 40)].join(" \n ");
  if (page.lines.length < 60 && GATE.test(head)) return "gated";
  if (status >= 400 || !page.lines.length) return "down";
  return "ok";
}

/* Most leak sites list a victim as its domain on one line, then a blurb that states the size, the file count and a
 * countdown to publication. Group those into one record per victim; anything that does not fit stays in lines. */
const DOMAIN = /^(?:www\.)?([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,})$/i;
const VSIZE = /(\d+(?:[.,]\d+)?)\s?([KMGT])i?B\b/i;
const VFILES = /([\d,]{1,9})\s+files\b/i;
const VCOUNT = /\b(\d+d\s*\d+h(?:\s*\d+m)?(?:\s*\d+s)?)\b/i;
/* The kinds of data a blurb names, as a fixed vocabulary: the website keeps these words, never the blurb. */
export const DATA_KINDS = Object.freeze([
  ["financial", /\b(?:financ\w*|accounting|bank\w*|tax\w*|invoices?|audit\w*|payroll|budget\w*)\b/i],
  ["employee", /\b(?:employees?|staff|hr|personnel|human resources)\b/i],
  ["medical", /\b(?:patients?|medical|clinical|health ?records?|hipaa|phi)\b/i],
  ["legal", /\b(?:legal|contracts?|ndas?|attorney|litigation|wills|trust (?:accounts?|documents?))\b/i],
  ["customer", /\b(?:clients?|customers?|members?)\b/i],
  ["identity", /\b(?:passports?|ssns?|social security|driver'?s licen[cs]es?|ids? (?:cards?|scans?))\b/i],
  ["engineering", /\b(?:engineering|drawings?|cad|source code|blueprints?|designs?)\b/i],
  ["strategy", /\b(?:strateg\w*|roadmaps?|business plans?|forecast\w*)\b/i],
]);
export const dataKinds = (text) => DATA_KINDS.filter(([, re]) => re.test(String(text || ""))).map(([k]) => k);

/* A line that names a file, not a host: "default.asp", "caution.css" (Endzone lists a web root). */
export const FILE_NAME = /\.(?:html?|css|js|asp|aspx|php|jsp|cgi|txt|pdf|docx?|xlsx?|csv|sql|bak|log|json|xml|jpe?g|png|gif|svg|ico|zip|rar|7z|gz|tar|tgz|exe|dll|msi|msg|pst|eml|mdb|db|ini|cfg|conf|sh|py|bat|ps1)$/i;
/* "30GB", "1,5 tb", "1.08 TB" -> "1.08 TB"; anything else -> undefined. */
export function normSize(t) {
  const m = String(t || "").match(VSIZE);
  return m ? `${m[1].replace(",", ".")} ${m[2].toUpperCase()}B` : undefined;
}
/* A company name as a site prints it: plain words, short, never redacted, never page furniture. */
const UI_WORDS = /^(?:loading\.*|home|about|news|features|join|contact(?: us)?|leaks(?: of shame)?|faq|announcements|redacted|revenue|employees|views|country|industry|company|live|recent breaches|active breaches|view more.*|download db|view sample|\.\.\.)$/i;
export function isName(t) {
  const s = String(t || "").trim();
  return s.length >= 2 && s.length <= 80 && /\p{L}/u.test(s) && /^[\p{L}\p{N}][\p{L}\p{N} &.,'’()+\/-]*$/u.test(s) && !UI_WORDS.test(s) && !SIZE.test(s)
    && !/[\p{L}\p{N}-]\.\p{L}{2}/u.test(s) // nothing shaped like a host: "abc.onion" and "default.asp" are not names
    && !isLeaky(s); // nor one with a space beside the dot: "x .onion", "Acme t. me/leaks", "mega. nz/folder" (2026-12-15)
}
const record = (victim, extra) => ({ victim, summary: "", data: [], ...extra });
const kindsOf = (texts) => dataKinds(texts.filter(Boolean).join(" \n "));
/* Each group lays its page out its own way. A layout reads one; a page it does not fit gives no victims, never wrong ones. */
export const LAYOUTS = {
  // name / country / "$price · 1.08 TB · 1 105 808 files"
  shard(lines) {
    const out = [];
    lines.forEach((l, i) => {
      const m = l.match(/·\s*(\d+(?:[.,]\d+)?\s?[KMGT]i?B)\s*·\s*([\d ,]{1,13}?)\s*files\b/i);
      if (m && i >= 2 && isName(lines[i - 2])) out.push(record(lines[i - 2], { size: normSize(m[1]), files: Number(m[2].replace(/[ ,]/g, "")) || undefined }));
    });
    return out;
  },
  // "30GB" / name / one-line blurb / "70k+ records"
  syntax(lines) {
    const out = [];
    lines.forEach((l, i) => {
      if (/^\d+(?:[.,]\d+)?\s?[KMGT]i?B$/i.test(l) && isName(lines[i + 1])) out.push(record(lines[i + 1], { size: normSize(l), data: kindsOf([lines[i + 2]]) }));
    });
    return out;
  },
  // a table row: name / "..." / country / views / size
  osiris2026(lines) {
    const out = [];
    lines.forEach((l, i) => {
      if (/^\d+(?:[.,]\d+)?\s?[KMGT]i?B$/i.test(l) && i >= 4 && lines[i - 3] === "..." && isName(lines[i - 4])) out.push(record(lines[i - 4], { size: normSize(l) }));
    });
    return out;
  },
  // name / "Loading..." / blurb lines / date / size
  emperador(lines) {
    const out = [];
    lines.forEach((l, i) => {
      if (!/^loading\.*$/i.test(l) || !isName(lines[i - 1])) return;
      const blurb = [];
      let j = i + 1;
      for (; j < lines.length && j < i + 20 && !/^[A-Z][a-z]{2} \d{1,2}, \d{4}\b/.test(lines[j]); j++) blurb.push(lines[j]);
      out.push(record(lines[i - 1], { size: normSize(/^\d+(?:[.,]\d+)?\s?[KMGT]i?B$/i.test(lines[j + 1] || "") ? lines[j + 1] : ""), data: kindsOf(blurb) }));
    });
    return out;
  },
  // name / "$11.4 million" / status / blurb / "download DB"
  endzone(lines) {
    const out = [];
    lines.forEach((l, i) => {
      if (!/^\$[\d.,]+\s*(?:thousand|million|billion|[KMB])$/i.test(l) || !isName(lines[i - 1])) return;
      const blurb = [];
      for (let j = i + 1; j < lines.length && j < i + 6 && !/^download db$/i.test(lines[j]); j++) blurb.push(lines[j]);
      out.push(record(lines[i - 1], { data: kindsOf(blurb) }));
    });
    return out;
  },
};

export function victimsOf(lines, group) {
  if (Object.hasOwn(LAYOUTS, group || "")) {
    const seen = new Set();
    return LAYOUTS[group](lines).filter((v) => !seen.has(v.victim.toLowerCase()) && seen.add(v.victim.toLowerCase())).slice(0, 200);
  }
  const out = [];
  let cur = null;
  for (const l of lines) {
    const d = l.match(DOMAIN);
    if (d && !FILE_NAME.test(d[1])) { cur = { victim: d[1].toLowerCase(), summary: "" }; out.push(cur); continue; }
    if (!cur) continue;
    if (!cur.summary && l.length > 40) { cur.summary = l.slice(0, 300); cur.data = dataKinds(l); }
    const sz = normSize(l); if (sz && !cur.size) cur.size = sz;
    const fc = l.match(VFILES); if (fc && !cur.files) cur.files = Number(fc[1].replace(/,/g, ""));
    const cd = l.match(VCOUNT); if (cd && !cur.countdown) cur.countdown = cd[1];
  }
  // A site may print the same page-wide timer in every card (Brain Cipher does, in its served HTML): a countdown shared
  // by several victims says nothing about any one of them, so only a countdown unique to one victim is kept.
  const seen = {};
  for (const v of out) if (v.countdown) seen[v.countdown] = (seen[v.countdown] || 0) + 1;
  for (const v of out) if (v.countdown && seen[v.countdown] > 1) delete v.countdown;
  return out.slice(0, 200);
}

export function refused(page) {
  return [page.title, ...page.lines].some((l) => refusesSearch(l, { onion: true }));
}

function readSite(group, loc, idx) {
  const base = { group, site: `${group}#${idx}`, fetchedAt: new Date().toISOString() };
  let r;
  try { r = torGet(`http://${loc.fqdn}/`, `site-${group}-${idx}`); }
  catch (e) { return { ...base, status: "down", error: scrub(e.message) }; }
  if (!/text\/html|application\/xhtml/i.test(r.type)) return { ...base, status: "skipped", http: r.status, why: `not a page (${r.type.split(";")[0] || "unknown"})` };
  const page = readPage(r.body);
  if (refused(page)) return { ...base, status: "refused", http: r.status };
  const verdict = judge(r.status, page);
  if (verdict !== "ok") return { ...base, status: verdict, http: r.status };
  const lines = page.lines.map(scrub).filter((l) => l && l !== "[link removed]");
  return {
    ...base, status: "ok", http: r.status, title: scrub(page.title),
    victims: victimsOf(lines, group),
    lines: lines.slice(0, 300),
    files: lines.filter((l) => FILE.test(l)).slice(0, 200),
    sizes: lines.filter((l) => SIZE.test(l) && l.length <= 160).slice(0, 200),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sitesFile = path.join(HOME, "sites.json");

function refreshSites(top) {
  const last = JSON.parse(torGet("https://www.ransomlook.io/api/last/2", "ransomlook").body);
  const posts = Array.isArray(last) ? last : Object.values(last).flat();
  const count = {};
  for (const p of posts) if (p.group_name) count[p.group_name] = (count[p.group_name] || 0) + 1;
  const groups = Object.entries(count).sort((a, b) => b[1] - a[1]).slice(0, top).map(([g]) => g);
  const sites = {};
  for (const g of groups) {
    let o = JSON.parse(torGet(`https://www.ransomlook.io/api/group/${encodeURIComponent(g)}`, "ransomlook", { maxBytes: 48 << 20, timeout: 180 }).body);
    if (Array.isArray(o)) o = o[0];
    const locs = (o.locations || []).filter((l) => l.available && !l.fs && !l.chat && !l.admin && ONION.test(String(l.fqdn || "")));
    sites[g] = { captcha: Boolean(o.captcha), recentPosts: count[g], locations: locs.map((l) => ({ fqdn: l.fqdn })) };
  }
  fs.writeFileSync(sitesFile, JSON.stringify(sites, null, 1), { mode: 0o600 });
  return Object.entries(sites).map(([g, s]) => `${g}: ${s.locations.length} up${s.captcha ? ", captcha (will skip)" : ""}`);
}

const RAW_KEEP_DAYS = 7;
function prune() {
  const dir = path.join(HOME, "out");
  for (const f of fs.readdirSync(dir)) {
    if (!f.endsWith(".jsonl")) continue;
    const full = path.join(dir, f);
    if (Date.now() - fs.statSync(full).mtimeMs > RAW_KEEP_DAYS * 86_400_000) fs.unlinkSync(full);
  }
}

const DOMAIN_ONLY = /^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,}$/;
const NOT_PUBLIC = /\.(?:onion|i2p|exit|local|localhost|internal|lan|home|corp)$/;
/* What leaves the phone: no text a group wrote, no address, no page. */
export function exportOf(records, readAt) {
  return {
    format: 1, readAt,
    sites: records.map((r) => ({
      group: String(r.group || "").toLowerCase().slice(0, 60), site: Number(String(r.site || "").split("#")[1]) || 0, status: r.status,
      victims: (r.victims || []).filter((v) => !isLeaky(v.victim) && ((DOMAIN_ONLY.test(v.victim || "") && !NOT_PUBLIC.test(v.victim) && !FILE_NAME.test(v.victim))
        || isName(v.victim))).map((v) => ({
        victim: v.victim, ...(normSize(v.size) ? { size: normSize(v.size) } : {}), ...(Number.isInteger(v.files) ? { files: v.files } : {}), data: v.data || [],
      })),
    })),
  };
}

async function main() {
  const argv = process.argv.slice(2);
  const opt = (k) => { const i = argv.indexOf(k); return i >= 0 ? argv[i + 1] : undefined; };
  const exitIp = preflight();
  console.log(`tor ok, exit ${exitIp}`);
  if (argv.includes("--refresh-sites")) { console.log(refreshSites(Number(opt("--top") || 15)).join("\n")); return; }
  const sites = JSON.parse(fs.readFileSync(sitesFile, "utf8"));
  const names = argv.includes("--all") ? Object.keys(sites) : [opt("--group")].filter(Boolean);
  if (!names.length) throw new Error("say --group NAME or --all");
  const outFile = path.join(HOME, "out", `${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`);
  const records = [];
  for (const g of names) {
    const s = sites[g];
    if (!s) { console.log(`${g}: not in sites.json`); continue; }
    if (s.captcha) { const rec = { group: g, site: `${g}#0`, status: "gated", why: "captcha" }; records.push(rec); fs.appendFileSync(outFile, JSON.stringify(rec) + "\n", { mode: 0o600 }); console.log(`${g}: gated (captcha), skipped`); continue; }
    for (const [i, loc] of s.locations.slice(0, 2).entries()) {
      const rec = readSite(g, loc, i);
      records.push(rec);
      fs.appendFileSync(outFile, JSON.stringify(rec) + "\n", { mode: 0o600 });
      console.log(`${rec.site}: ${rec.status}${rec.http ? ` ${rec.http}` : ""}${rec.lines ? `, ${rec.victims.length} victims, ${rec.lines.length} lines, ${rec.files.length} file names, ${rec.sizes.length} sizes` : ""}${rec.error ? ` (${rec.error})` : ""}`);
      await sleep(PAUSE_MS);
    }
  }
  console.log(`wrote ${path.basename(outFile)}`);
  if (argv.includes("--export")) {
    const tmp = path.join(HOME, "out", "export.json.tmp");
    fs.writeFileSync(tmp, JSON.stringify(exportOf(records, Date.now())), { mode: 0o600 });
    fs.renameSync(tmp, path.join(HOME, "out", "export.json"));
    console.log("wrote export.json");
  }
  prune();
}

if (process.argv[1] && path.resolve(process.argv[1]) === new URL(import.meta.url).pathname) {
  main().catch((e) => { console.error(`stopped: ${e.message}`); process.exit(1); });
}
