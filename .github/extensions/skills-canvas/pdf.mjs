// PDF export for the Mission Control markdown preview, with zero dependencies.
//
// Node cannot turn HTML into a PDF, and a hand-rolled writer could not cope with the
// preview's tables, code blocks and server-rendered SVG diagrams. So this borrows the
// Chromium browser the analyst already has (Microsoft Edge ships with Windows; Chrome or
// Chromium are common elsewhere) and runs it headless against the extension's own loopback
// preview page, whose @media print stylesheet produces the light, fully-expanded layout.
// Nothing is installed or downloaded, and nothing leaves the machine.
//
// The browser is started with execFile and an argument array (never a shell), a throwaway
// profile directory and a hard timeout.

import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm, stat, copyFile, open } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const LINUX_NAMES = ["microsoft-edge", "microsoft-edge-stable", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];

function candidates(env, platform) {
    if (platform === "win32") {
        const roots = [env["ProgramFiles(x86)"], env.ProgramFiles, env.LOCALAPPDATA].filter(Boolean);
        const rel = ["Microsoft\\Edge\\Application\\msedge.exe", "Google\\Chrome\\Application\\chrome.exe"];
        return roots.flatMap((r) => rel.map((x) => path.join(r, x)));
    }
    if (platform === "darwin") {
        return [
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ];
    }
    const dirs = String(env.PATH || "").split(path.delimiter).filter(Boolean);
    return dirs.flatMap((d) => LINUX_NAMES.map((n) => path.join(d, n)));
}

/**
 * Locate a Chromium-based browser. MC_PDF_BROWSER pins one explicitly; when it is set but
 * missing, nothing is returned (so a bad path cleanly exercises the print-view fallback).
 */
export function findBrowser(env = process.env, platform = process.platform) {
    if (env.MC_PDF_BROWSER) return existsSync(env.MC_PDF_BROWSER) ? env.MC_PDF_BROWSER : null;
    return candidates(env, platform).find((p) => existsSync(p)) || null;
}

/** Same folder and name as the report, with a .pdf extension. */
export function pdfPathFor(mdRel) {
    return String(mdRel).replace(/\.(md|markdown)$/i, "") + ".pdf";
}

function run(file, args, timeoutMs) {
    return new Promise((resolve, reject) => {
        execFile(file, args, { timeout: timeoutMs, windowsHide: true, maxBuffer: 1024 * 1024 }, (err, _out, errOut) => {
            if (err) {
                err.stderr = String(errOut || "").slice(0, 500);
                reject(err);
            } else resolve();
        });
    });
}

async function looksLikePdf(file) {
    const fh = await open(file, "r");
    try {
        const buf = Buffer.alloc(5);
        await fh.read(buf, 0, 5, 0);
        return buf.toString("latin1") === "%PDF-";
    } finally {
        await fh.close();
    }
}

/**
 * Render `url` to `outFile` using headless Chromium. Resolves `{ ok: true, bytes }`, or
 * `{ ok: false, reason }` where reason is "no-browser", "timeout" or "failed".
 */
export async function renderPdf(url, outFile, { timeoutMs = 120000, browser = findBrowser() } = {}) {
    if (!browser) return { ok: false, reason: "no-browser" };
    const work = await mkdtemp(path.join(tmpdir(), "mc-pdf-"));
    const tmpPdf = path.join(work, "out.pdf");
    const args = [
        "--headless=new",
        "--disable-gpu",
        "--no-pdf-header-footer",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        `--user-data-dir=${path.join(work, "profile")}`,
        `--print-to-pdf=${tmpPdf}`,
    ];
    // Chromium refuses to start its sandbox as root (typical in containers).
    if (process.platform === "linux" && typeof process.getuid === "function" && process.getuid() === 0) args.push("--no-sandbox");
    args.push(url);
    try {
        await run(browser, args, timeoutMs);
        const st = await stat(tmpPdf).catch(() => null);
        if (!st || st.size === 0 || !(await looksLikePdf(tmpPdf))) return { ok: false, reason: "failed" };
        await copyFile(tmpPdf, outFile);
        return { ok: true, bytes: st.size };
    } catch (err) {
        return { ok: false, reason: err && (err.killed || err.signal) ? "timeout" : "failed", detail: err && err.stderr };
    } finally {
        await rm(work, { recursive: true, force: true }).catch(() => {});
    }
}
