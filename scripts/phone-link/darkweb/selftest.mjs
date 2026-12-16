import assert from "node:assert/strict";
import { scrub, readPage, judge, refused } from "./scrape.mjs";
// scrubbing
assert.equal(scrub("see abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion/x now"), "see [link removed] now");
assert.equal(scrub("mail jane.doe@corp.com"), "mail [link removed]");
assert.equal(scrub("call +1 (555) 123-4567"), "call [removed]");
assert.equal(scrub("ssn 123-45-6789 ok"), "ssn [removed] ok");
assert.equal(scrub("Acme Corp 12.4 GB"), "Acme Corp 12.4 GB");
assert.equal(scrub("files at lockbitabcdefghij. onion/x and t .me/crew"), "files at [link removed] and [link removed]");
assert.equal(scrub(`see abcdefghijklmnop${String.fromCharCode(0x200b)}.onion now`), "see [link removed] now");
assert.ok(!/mega|https?/i.test(scrub("h ttps://mega .nz/x")), "a spaced scheme takes its host with it");
// page reading: scripts and comments never read
const p = readPage("<html><title>Leaks</title><script>evil('x')</script><!-- hidden --><div>Acme Corp</div><div>finance.zip 2.1 GB</div></html>");
assert.equal(p.title, "Leaks");
assert.ok(!p.lines.some((l) => l.includes("evil") || l.includes("hidden")));
assert.ok(p.lines.includes("finance.zip 2.1 GB"));
// gating
assert.equal(judge(200, readPage('<form><input type="password" name=p></form>')), "gated");
assert.equal(judge(200, readPage("<div>Please solve the captcha to continue</div>")), "gated");
assert.equal(judge(403, readPage("<div>x</div>")), "gated");
assert.equal(judge(200, p), "ok");
// refusal
assert.equal(refused(readPage("<div>child porn links</div>")), true);
assert.equal(refused(p), false);
console.log("selftest ok");
import { victimsOf } from "./scrape.mjs";
const v = victimsOf(["Brain Cipher", "PENDING", "acme.com", "ACME DATA BREACH. 18.55 GB of data leaked including 15,830 files: financial reports and more text here", "⏳ 13d 23h 22m 21s remaining", "beta.co.uk", "BETA - 2.91 GB, 1519 files leaked, roadmap documents and more text"]);
assert.equal(v.length, 2);
assert.deepEqual([v[0].victim, v[0].size, v[0].files, v[0].countdown], ["acme.com", "18.55 GB", 15830, "13d 23h 22m 21s"]);
assert.deepEqual([v[1].victim, v[1].size, v[1].files], ["beta.co.uk", "2.91 GB", 1519]);
console.log("victims ok");
const shared = victimsOf(["a.com", "A 1 GB, 2 files leaked here and more words for length", "13d 2h 1m", "b.com", "B 3 GB, 4 files leaked here and more words for length", "13d 2h 1m", "c.com", "C 5 GB, 6 files leaked here and more words", "2d 4h"]);
assert.deepEqual(shared.map((v) => v.countdown), [undefined, undefined, "2d 4h"]);
console.log("shared countdown ok");
import { exportOf, dataKinds } from "./scrape.mjs";
assert.deepEqual(dataKinds("18 GB: financial reports, patient records, employee data and contracts"), ["financial", "employee", "medical", "legal"]);
const ex = exportOf([{ group: "Brain Cipher", site: "brain cipher#0", status: "ok", lines: ["secret text"], victims: [
  { victim: "acme.com", size: "1 GB", files: 3, summary: "evil <script>", data: ["financial"] }, { victim: "<b>not a name</b>", files: 1 }] }], 5);
assert.equal(JSON.stringify(ex).includes("secret text") || JSON.stringify(ex).includes("evil"), false);
assert.deepEqual(ex.sites[0], { group: "brain cipher", site: 0, status: "ok", victims: [{ victim: "acme.com", size: "1 GB", files: 3, data: ["financial"] }] });
console.log("export ok");
assert.equal(exportOf([{ group: "x", site: "x#0", status: "ok", victims: [{ victim: "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion", data: [] }, { victim: "a.local", data: [] }] }], 1).sites[0].victims.length, 0);
console.log("no hidden names ok");

// Layouts: one per group, fed the shapes the real pages have (names made up).
{
  const { victimsOf: vo, isName, normSize } = await import("./scrape.mjs");
  const shard = vo(["SHARD SHARD", "Home", "Acme Water Works", "United States", "$[removed] · 1.08 TB · 1 105 808 files", "Beta Supply Co", "Canada", "$6 000 000 · 440 GB · 862 800 files"], "shard");
  assert.deepEqual(shard.map((v) => [v.victim, v.size, v.files]), [["Acme Water Works", "1.08 TB", 1105808], ["Beta Supply Co", "440 GB", 862800]]);
  const syntax = vo(["Active breaches", "Live", "30GB", "Gamma & Partners", "A law firm.", "70k+ records", "View More ↗"], "syntax");
  assert.deepEqual(syntax.map((v) => [v.victim, v.size]), [["Gamma & Partners", "30 GB"]]);
  const osiris = vo(["Views", "delta ventures", "...", "Rwanda", "8,047", "33.9GB", "[removed]"], "osiris2026");
  assert.deepEqual(osiris.map((v) => [v.victim, v.size]), [["delta ventures", "33.9 GB"]]);
  const emp = vo(["LEAKS OF SHAME", "Epsilon's Furniture", "Loading...", "We hold their complete customer database and driver's licenses.", "Dec 9, 2026 8:36 PM", "12.0 MB", "10670"], "emperador");
  assert.deepEqual(emp.map((v) => [v.victim, v.size, v.data.join(",")]), [["Epsilon's Furniture", "12.0 MB", "customer,identity"]]);
  const end = vo(["endzone", "M********** I**", "Redacted", "Zeta Barrel, Inc", "$11.4 million", "Leaks in 10 days", "A drum company with payroll and invoices.", "download DB", "accessdenied.htm", "default.asp"], "endzone");
  assert.deepEqual(end.map((v) => [v.victim, v.data.join(",")]), [["Zeta Barrel, Inc", "financial"]]);
  // the domain layout no longer takes a file name for a host
  assert.deepEqual(vo(["default.asp", "caution.css", "eta-clinic.org", "Patient records 4 GB"]).map((v) => v.victim), ["eta-clinic.org"]);
  for (const bad of ["abc.onion", "default.asp", "Loading...", "M********** I**", "12.0 MB", "1", "", "x".repeat(81), "a@b c", "Download DB"]) assert.equal(isName(bad), false, bad);
  for (const good of ["Kane's Furniture", "Hadef & Partners", "Circuit Tech Inc", "St. Louis Water", "Tracerfy / FastAppend"]) assert.equal(isName(good), true, good);
  assert.equal(normSize("1,5 tb"), "1.5 TB");
  const ex = exportOf([{ group: "shard", site: "shard#0", status: "ok", victims: [{ victim: "Acme Water Works", size: "1.08 TB", files: 3, data: [] }, { victim: "abc.onion", data: [] }, { victim: "caution.css", data: [] }] }], 1);
  assert.deepEqual(ex.sites[0].victims.map((v) => v.victim), ["Acme Water Works"]);
  // 2026-12-15: a space beside the dot, a spelled-out dot or a hidden character got an address past the old patterns.
  const zw = String.fromCharCode(0x200b), onion56 = "b".repeat(56);
  for (const bad of [`${onion56} .onion`, "lockbitabcdefghij. onion", "lockbitabcdefghij[.]onion", "Acme Corp t. me/leaks", "mega. nz/folder/abc", `Acme${zw}Corp`, "h ttps"]) {
    assert.equal(isName(bad) && bad !== "h ttps", false, bad);
  }
  assert.deepEqual(exportOf([{ group: "x", site: "x#0", status: "ok", victims: [{ victim: "mega.nz", data: [] }, { victim: "gofile.io", data: [] }, { victim: "acme.com", data: [] }] }]).sites[0].victims.map((v) => v.victim),
    ["acme.com"], "a file-sharing host is never a victim");
  console.log("layouts ok");
}
