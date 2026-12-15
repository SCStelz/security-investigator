// Regression check for PDF export (pdf.mjs): path mapping, browser discovery and the
// no-browser fallback, plus a real headless render of a local page when Edge/Chrome exists.
//
//   node .github/extensions/skills-canvas/check-pdf.mjs

import { createServer } from "node:http";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { findBrowser, pdfPathFor, renderPdf } from "./pdf.mjs";
import { htmlReportPage, renderMarkdown } from "./md.mjs";

let failures = 0;
const check = (name, ok, detail = "") => {
    if (!ok) failures++;
    console.log((ok ? "PASS " : "FAIL ") + name + (ok || !detail ? "" : "  -> " + detail));
};

check("pdf path sits beside the markdown report", pdfPathFor("reports/a/b/report.md") === "reports/a/b/report.pdf" && pdfPathFor("x.MARKDOWN") === "x.pdf");
check("MC_PDF_BROWSER pointing nowhere yields no browser", findBrowser({ MC_PDF_BROWSER: path.join(tmpdir(), "no-such-browser.exe") }, "win32") === null);
check("empty PATH on linux yields no browser", findBrowser({ PATH: "" }, "linux") === null);
const none = await renderPdf("http://127.0.0.1:1/", path.join(tmpdir(), "x.pdf"), { browser: null });
check("no browser reports the fallback reason", none.ok === false && none.reason === "no-browser");

const browser = findBrowser();
if (!browser) {
    console.log("SKIP live render (no Edge/Chrome/Chromium found)");
} else {
    const md = "# Title\n\n<details>\n<summary>Hidden section</summary>\n\nOpened for print.\n\n</details>\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n";
    const server = createServer((req, res) => {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(htmlReportPage("t", renderMarkdown(md, "x.md")));
    });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const work = await mkdtemp(path.join(tmpdir(), "mc-pdf-check-"));
    const out = path.join(work, "out.pdf");
    try {
        const r = await renderPdf(`http://127.0.0.1:${server.address().port}/?print=1`, out, { browser });
        check("live headless render succeeds", r.ok === true, JSON.stringify(r));
        const head = r.ok ? (await readFile(out)).subarray(0, 5).toString("latin1") : "";
        check("output is a PDF", head === "%PDF-", head);
    } finally {
        server.close();
        await rm(work, { recursive: true, force: true });
    }
}
console.log(failures ? failures + " FAILED" : "all passed");
process.exit(failures ? 1 : 0);
