// The canvas renderer: a single self-contained HTML document (inline CSS + JS).
// It fetches /api/data for skills/domains/tenant and POSTs /api/run when the
// analyst launches a skill. No build step, no external assets.
//
// `prefs` is the server-persisted UI settings map (see prefs.mjs). It is inlined
// into the document and seeded into localStorage before any init code runs,
// because this server's port — and thus the origin owning localStorage —
// changes on every extension load.

import { memoryPromptTemplate, recordPromptTemplate, compactPromptTemplate, DEFAULT_MEMORY_PROMPT, DEFAULT_RECORD_PROMPT, DEFAULT_COMPACT_PROMPT } from "./prefs.mjs";
import { PERCEPTION_ICON } from "./perception-icon.mjs";

export function renderPage(prefs = {}) {
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Mission Control — Security Investigator</title>
<style>
  :root {
    --bg: #101112; --panel: #191b1d; --panel2: #191b1d; --border: #2c2f33;
    --text: #e6e8ea; --muted: #9fa5ab; --accent: #e6e8ea; --accent2: #565b61;
    --chip: #232629; --ok: #3fb950; --warn: #d29922; --hi: #f85149;
    --sel: #262a2e; --soft: #7a8086; --sub: #9fa5ab; --hl: #d7dadd;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; }
  body {
    background: var(--bg); color: var(--text);
    font: 14px/1.45 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }
  a { color: var(--accent); }
  .app { display: grid; grid-template-rows: auto 1fr auto; height: 100vh; }

  header {
    display: flex; align-items: center; gap: 12px;
    padding: 12px 16px; border-bottom: 1px solid var(--border);
    background: var(--panel);
  }
  header h1 { font-size: 15px; margin: 0; font-weight: 650; letter-spacing: .2px; }
  header .sat { font-size: 18px; }
  .tenant {
    margin-left: auto; display: flex; align-items: center; gap: 8px;
    background: var(--chip); border: 1px solid var(--border);
    padding: 5px 10px; border-radius: 999px; font-size: 12px; color: var(--muted);
  }
  .tenant b { color: var(--text); }
  .tenant select { background: transparent; border: 0; color: var(--text); font: inherit; font-weight: 650;
    cursor: pointer; outline: none; max-width: 170px; padding: 0; }
  .tenant select option { background: var(--panel); color: var(--text); }
  .tenant select:disabled { cursor: default; }
  /* Tenant configs modal */
  .modal-box.tenantcfg { width: min(920px, 96vw); height: min(78vh, 100%); resize: none; min-width: 0; min-height: 0; }
  .tc-body { display: flex; flex: 1 1 auto; min-height: 0; }
  .tc-side { width: 240px; flex: none; border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; }
  .tc-list { flex: 1 1 auto; overflow: auto; padding: 8px; min-height: 0; }
  .tc-new { flex: none; padding: 10px; border-top: 1px solid var(--border); }
  .tc-new .row { display: flex; gap: 6px; }
  .tc-new input { flex: 1 1 auto; min-width: 0; padding: 6px 8px; font-size: 12.5px; color: var(--text); background: var(--panel);
    border: 1px solid var(--border); border-radius: 6px; outline: none; }
  .tc-new input:focus { border-color: var(--accent); }
  .tc-new .btn { padding: 5px 10px; font-size: 12px; }
  .tc-new .hint { margin-top: 5px; font-size: 11px; color: var(--muted); }
  .tc-sep { margin: 10px 4px 4px; font-size: 10.5px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); }
  .tc-item { padding: 8px 10px; border-radius: 8px; cursor: pointer; border: 1px solid transparent; }
  .tc-item:hover { background: var(--panel); }
  .tc-item.sel { background: var(--sel); border-color: var(--border); }
  .tc-item .tn { display: flex; align-items: center; gap: 6px; font-weight: 620; font-size: 13px; }
  .tc-item .ts { margin-top: 2px; color: var(--muted); font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .tc-badge { font-size: 10px; font-weight: 500; padding: 1px 6px; border-radius: 999px; border: 1px solid var(--border); color: var(--muted); }
  .tc-badge.ok { color: var(--ok); border-color: var(--ok); }
  .tc-badge.bad { color: var(--hi); border-color: var(--hi); }
  .tc-main { flex: 1 1 auto; display: flex; flex-direction: column; min-width: 0; padding: 12px 14px; gap: 8px; }
  .tc-status { font-size: 12px; color: var(--muted); min-height: 16px; }
  .tc-status.bad { color: var(--hi); }
  .tc-status.ok { color: var(--ok); }
  .tc-ta { flex: 1 1 auto; min-height: 0; width: 100%; resize: none; padding: 10px 11px; font-size: 12.5px; line-height: 1.5;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--text); background: var(--panel);
    border: 1px solid var(--border); border-radius: 6px; outline: none; white-space: pre; overflow: auto; tab-size: 2; color-scheme: dark; }
  .tc-ta:focus { border-color: var(--accent); }
  .tc-ta[readonly] { opacity: .7; }
  .refresh {
    background: var(--chip); border: 1px solid var(--border); color: var(--muted);
    border-radius: 8px; padding: 6px 9px; cursor: pointer; font-size: 13px;
  }
  .refresh:hover { color: var(--text); border-color: var(--accent2); }

  .body { display: grid; grid-template-columns: var(--rail-w, 200px) 1fr; overflow: hidden; position: relative; }
  .body.rail-collapsed { grid-template-columns: 34px 1fr; }
  .rail-resize { position: absolute; top: 0; bottom: 0; left: var(--rail-w, 200px); width: 7px; margin-left: -3px;
    cursor: col-resize; z-index: 8; }
  .rail-resize::after { content: ""; position: absolute; top: 0; bottom: 0; left: 3px; width: 1px; background: transparent; transition: background .12s; }
  .rail-resize:hover::after, .rail-resize.dragging::after { background: var(--accent2); }
  .body.rail-collapsed .rail-resize { display: none; }
  .rail-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .rail-head h2 { margin: 4px 0 8px; }
  .rail-toggle {
    background: var(--chip); border: 1px solid var(--border); color: var(--muted);
    border-radius: 6px; padding: 1px 7px; cursor: pointer; font-size: 13px; line-height: 1.4;
    flex: none;
  }
  .rail-toggle:hover { color: var(--text); border-color: var(--accent2); }
  .body.rail-collapsed .rail { padding: 12px 4px; overflow: hidden; }
  .body.rail-collapsed .rail > *:not(.rail-head) { display: none; }
  .body.rail-collapsed .rail-head { justify-content: center; }
  .body.rail-collapsed .rail-head h2 { display: none; }
  .rail { border-right: 1px solid var(--border); padding: 14px; overflow-y: auto; background: var(--panel2); }
  .rail h2 { font-size: 11px; text-transform: uppercase; letter-spacing: .8px; color: var(--muted); margin: 4px 0 8px; }
  .search { width: 100%; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel); color: var(--text); margin-bottom: 16px; }
  .search::placeholder { color: var(--soft); }

  .domain { display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 8px;
    cursor: pointer; user-select: none; font-size: 13px; }
  .domain:hover { background: var(--panel); }
  .domain.on { background: var(--sel); outline: 1px solid var(--accent2); }
  .domain .ic { width: 20px; text-align: center; }
  .domain .nm { flex: 1; text-transform: capitalize; }
  .domain .ct { color: var(--muted); font-size: 11px; }

  .recent { margin-top: 18px; }
  .recent .item { font-size: 12px; color: var(--muted); padding: 5px 0; cursor: pointer; border-bottom: 1px dashed var(--border); }
  .recent .item:hover { color: var(--text); }
  .recent .empty { font-size: 12px; color: var(--soft); font-style: italic; }

  .main { overflow-y: auto; padding: 16px; }
  .feature {
    background: var(--panel); border: 1px solid var(--accent2);
    border-radius: 14px; padding: 16px 18px; margin-bottom: 18px; display: flex; align-items: center; gap: 16px;
    /* Narrow panels: let the controls drop to a second line instead of
       overflowing past the rounded border. */
    flex-wrap: wrap;
  }
  .feature .big { font-size: 30px; flex: none; }
  /* min-width:0 is what actually permits shrinking — without it a flex item
     refuses to go below its intrinsic content width and pushes siblings out. */
  .feature .txt { flex: 1 1 180px; min-width: 0; }
  /* Selects shrink before anything wraps; the buttons never shrink so their
     labels stay readable. */
  .feature .lookback, .feature .output { flex: 0 1 auto; min-width: 0; }
  .feature .btn { flex: none; }
  .feature .txt h3 { margin: 0 0 3px; font-size: 15px; }
  .feature .txt p { margin: 0; color: var(--muted); font-size: 12.5px; }
  .btn {
    background: var(--accent); color: #04121f; border: none; border-radius: 9px;
    padding: 9px 15px; font-weight: 650; font-size: 13px; cursor: pointer; white-space: nowrap;
  }
  .btn:hover { background: #fff; }
  .btn.ghost { background: transparent; color: var(--muted); border: 1px solid var(--border); font-weight: 500; }
  .btn.ghost:hover { color: var(--text); border-color: var(--accent2); }

  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 12px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 13px 14px; display: flex; flex-direction: column; gap: 8px; min-width: 0; }
  .card .top { display: flex; align-items: flex-start; gap: 9px; }
  .card .ic { font-size: 18px; line-height: 1; margin-top: 1px; }
  .card .nm { font-weight: 620; font-size: 13.5px; word-break: break-word; flex: 1 1 110px; min-width: 110px; }
  .card > .entity { flex: 0 0 auto; }
  .fav-btn { margin-left: auto; background: none; border: none; cursor: pointer;
    font-size: 15px; line-height: 1; padding: 0 2px; filter: grayscale(1) opacity(.3);
    transition: filter .12s; align-self: flex-start; }
  .fav-btn:hover { filter: grayscale(.15) opacity(.9); }
  .fav-btn.on { filter: none; }
  .fav-btn.lst { font-size: 13px; margin: 0; padding: 0; }
  .domain.fav-row { margin-top: 8px; border-top: 1px solid var(--border); padding-top: 10px; }
  .domain.fav-row.on { background: #2a2713; outline: 1px solid #f5c518; }
  .card .desc { color: var(--text); font-size: 12px; min-height: 32px; }
  .card .chips { display: flex; flex-wrap: wrap; gap: 5px; }
  .chip { background: var(--chip); border: 1px solid var(--border); border-radius: 6px; padding: 2px 7px; font-size: 10.5px; color: var(--muted); text-transform: capitalize; }
  .chip.alt { text-transform: none; color: var(--hl); }
  .cavg { margin-left: auto; align-self: flex-start; background: var(--chip); border: 1px solid var(--border);
    border-radius: 6px; padding: 2px 6px; font-size: 10px; color: var(--muted); white-space: nowrap;
    font-variant-numeric: tabular-nums; cursor: default; }
  .cavg b { color: var(--text); font-weight: 620; }
  .cper { background: rgba(47,140,255,.12); border: 1px solid #2a5a99; color: #bfe0ff; border-radius: 6px;
    padding: 2px 7px; font-size: 10.5px; white-space: nowrap; font-variant-numeric: tabular-nums; cursor: default; }
  .cellcost { display: flex; flex-direction: column; align-items: flex-end; gap: 3px; }
  .cellcost .cavg, .cellcost .cper { margin-left: 0; }
  .cellcost.cardcost { margin-left: auto; align-self: flex-start; flex: 0 1 auto; max-width: 58%; }
  .cellcost.cardcost .cper, .cellcost.cardcost .cavg { white-space: normal; text-align: right; }
  .qpath { font-size: 10.5px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; text-align: right; opacity: .8; }
  .card .row { display: flex; gap: 7px; align-items: center; margin-top: 2px; flex-wrap: wrap; }
  .card .row.skrow { flex-wrap: wrap; gap: 4px; }
  .skrow .lookback, .skrow .output { flex: 0 0 auto; width: auto; min-width: 0; max-width: none; padding: 6px 3px; font-size: 11px; }
  .skrow .btn.open { padding: 8px 5px; flex: 0 0 auto; }
  .skrow .run { flex: 0 0 auto; padding: 7px 9px; margin-left: auto; white-space: nowrap; }
  .skrow .status:empty { display: none; }
  .card .status { margin-left: auto; font-size: 11px; color: var(--muted); }
  .btn.qsel.on { background: var(--hi); color: #fff; border-color: var(--hi); }
  .qbar { position: sticky; bottom: 8px; margin-top: 12px; display: flex; align-items: center; gap: 10px;
    background: var(--panel2); border: 1px solid var(--hi); border-radius: 10px; padding: 9px 12px;
    box-shadow: 0 6px 20px rgba(0,0,0,.35); z-index: 5; }
  .qbar .qbar-n { font-weight: 640; font-size: 12.5px; color: var(--text); white-space: nowrap; }
  .qbar .qbar-paths { flex: 1; font-size: 10.5px; color: var(--muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  /* ---- MITRE map view ---- */
  .mitre-bar { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
  .mitre-bar .mlbl { font-size: 11.5px; color: var(--muted); }
  .mitre-bar label.mchk { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text); cursor: pointer; }
  .mitre-wrap { display: flex; gap: 8px; overflow-x: auto; padding-bottom: 10px; align-items: flex-start; }
  .mitre-col { flex: 0 0 156px; min-width: 156px; background: var(--panel2); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px; display: flex; flex-direction: column; gap: 5px; }
  .mitre-col h4 { margin: 2px 2px 4px; font-size: 11px; line-height: 1.25; color: var(--text); font-weight: 640; }
  .mitre-col h4 .tc { display: block; font-size: 10px; color: var(--muted); font-weight: 500; margin-top: 1px; }
  .mtile { text-align: left; border: 1px solid var(--border); border-radius: 6px; padding: 5px 7px; font-size: 10.5px;
    line-height: 1.25; color: var(--text); background: var(--chip); cursor: pointer; display: flex; gap: 6px;
    align-items: flex-start; justify-content: space-between; }
  .mtile .tid { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 9.5px; color: var(--muted); }
  .mtile .cnt { flex: 0 0 auto; min-width: 16px; text-align: center; border-radius: 999px; padding: 0 5px;
    font-size: 9.5px; font-weight: 700; color: #04121f; background: var(--accent); }
  .mtile.cov1 { border-color: rgba(255,255,255,.22); }
  .mtile.cov2 { border-color: rgba(255,255,255,.4); background: rgba(255,255,255,.07); }
  .mtile.cov3 { border-color: var(--accent); background: rgba(255,255,255,.13); }
  .mtile:not(.dim):hover { border-color: var(--accent); }
  .mtile.sel { outline: 2px solid var(--accent); outline-offset: -1px; }
  .mtile.dim { opacity: .4; cursor: default; }
  .mtile.dim .cnt { display: none; }
  .mitre-detail { border: 1px solid var(--hi); border-radius: 10px; background: var(--panel2);
    padding: 10px 12px; margin-bottom: 12px; }
  .mitre-detail .mdh { display: flex; align-items: baseline; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
  .mitre-detail .mdh .mid { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--accent); font-weight: 700; }
  .mitre-detail .mdh .mnm { font-weight: 640; font-size: 13px; }
  .mitre-detail .mdh .mtac { font-size: 11px; color: var(--muted); }
  .mitre-detail .mdh .mx { margin-left: auto; background: none; border: none; color: var(--muted); cursor: pointer; font-size: 14px; }
  .mitre-detail .mdrow { display: flex; align-items: center; gap: 8px; padding: 5px 0; border-top: 1px solid var(--border); flex-wrap: wrap; }
  .mitre-detail .mdrow .mdt { flex: 1; min-width: 140px; font-size: 12px; }
  .mitre-detail .mdrow .mdp { font-size: 10px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .mitre-empty { color: var(--muted); font-size: 12.5px; padding: 20px 4px; }
  .entity { flex: 1; padding: 6px 8px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel2); color: var(--text); font-size: 12px; display: none; }
  .entity.show { display: block; }
  .entity.dim { opacity: .45; }
  .fleetck { display: flex; align-items: center; gap: 6px; font-size: 11.5px; color: var(--muted); cursor: pointer; margin-top: 4px; user-select: none; }
  .fleetck:hover { color: var(--text); }
  .fleetck input { accent-color: var(--accent, #388bfd); cursor: pointer; margin: 0; }
  .fleetck.on { color: var(--text); font-weight: 600; }
  .fleetck.lst { margin-top: 0; gap: 4px; font-size: 14px; padding: 2px 4px; border-radius: 6px; border: 1px solid transparent; white-space: nowrap; }
  .fleetck.lst.on { border-color: var(--accent2, #6fb2ff); }
  .lookback { padding: 6px 6px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel2); color: var(--text); font-size: 11.5px; cursor: pointer; max-width: 130px; }
  .lookback:hover { border-color: var(--accent, #388bfd); }
  .output { padding: 6px 6px; border-radius: 7px; border: 1px solid var(--border);
    background: var(--panel2); color: var(--text); font-size: 11.5px; cursor: pointer; max-width: 150px; }
  .output:hover { border-color: var(--accent, #388bfd); }

  footer { border-top: 1px solid var(--border); padding: 12px 16px; background: var(--panel2);
    display: flex; align-items: center; gap: 10px; }
  footer label { font-size: 11px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
  footer input { flex: 1; padding: 8px 11px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel); color: var(--text); }
  .toast { position: fixed; bottom: 70px; left: 50%; transform: translateX(-50%);
    background: var(--sel); border: 1px solid var(--accent2); color: var(--text);
    padding: 9px 16px; border-radius: 10px; font-size: 13px; opacity: 0; transition: opacity .2s; pointer-events: none; }
  .toast.show { opacity: 1; }
  .banner { background: #3a1d1d; border: 1px solid var(--hi); color: #ffd7d5; padding: 10px 14px; border-radius: 10px; margin-bottom: 14px; font-size: 13px; }

  /* Tabs */
  .tabs { position: sticky; top: -16px; z-index: 20; background: var(--bg);
    display: flex; align-items: center; gap: 4px; flex-wrap: wrap; padding: 16px 0 10px; margin: -16px 0 12px;
    border-bottom: 1px solid var(--border); }
  /* Memory actions (set / open / compact) live here rather than in .findhead so
     that row has room for the severity pills, search and archive controls before
     it is forced to wrap. Pushed right by margin-left:auto; allowed to shrink
     but never below the buttons' own width. */
  .tabtools { display: flex; align-items: center; gap: 4px; margin-left: auto; flex: 0 0 auto; }
  .tabtools .btn { flex: none; }
  .tab { padding: 8px 14px; cursor: pointer; font-size: 13px; color: var(--muted); border-bottom: 2px solid transparent; user-select: none; }
  .tab:hover { color: var(--text); }
  .tab.on { color: var(--text); border-bottom-color: var(--accent); font-weight: 620; }
  .tab .badge { display: inline-block; margin-left: 6px; background: var(--hi); color: #fff; border-radius: 999px;
    font-size: 10.5px; padding: 0 6px; line-height: 16px; min-width: 16px; text-align: center; }
  .tab .badge.zero { background: var(--chip); color: var(--muted); }
  #queryCount { background: var(--chip); color: var(--muted); }

  /* Findings */
  /* Wraps onto multiple lines in narrow panels. Without this the row stays on a
     single line and squeezes .roll until the severity pills stack one-per-line
     into a tall column; letting the row wrap keeps the pills on their own line. */
  .findhead { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
  /* min-width floors .roll at its natural single-line width (capped at the full
     row) so flex can never shrink it into a one-pill-wide column. */
  .findhead .roll { display: flex; gap: 6px; flex-wrap: wrap; flex: 0 1 auto; min-width: min(100%, max-content); }
  .findhead .findsearch { padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--bg); color: var(--text); font-size: 12.5px; font-family: inherit;
    flex: 1 1 200px; min-width: 140px; max-width: 260px; outline: none; }
  .findhead .findsearch:focus { border-color: var(--accent2); }
  .findhead .findsearch::placeholder { color: var(--soft); }
  .findhead .arcsel { max-width: 180px; }
  .findhead .arcsel.active { border-color: var(--accent2); box-shadow: 0 0 0 1px var(--accent2) inset; }
  .findhead .arctog { white-space: nowrap; }
  .findhead .arctog.on { background: var(--accent2); color: #fff; border-color: var(--accent2); }

  /* Live investigation strip (cross-session) */
  .livestrip { margin: 0 0 12px; }
  .livestrip .lshead { display: flex; align-items: center; gap: 8px; font-size: 10.5px; color: var(--muted);
    text-transform: uppercase; letter-spacing: .07em; margin-bottom: 6px; }
  .liverow { display: flex; align-items: center; gap: 10px; padding: 8px 12px; margin-bottom: 6px;
    border: 1px solid var(--accent2); border-radius: 9px; background: rgba(255,255,255,.04); font-size: 12.5px; }
  .liverow.stale { border-color: var(--border); background: var(--panel2); opacity: .62; }
  .livedot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent2); flex: none;
    animation: livepulse 1.4s ease-in-out infinite; }
  .liverow.stale .livedot { animation: none; background: var(--soft); }
  @keyframes livepulse { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: .3; transform: scale(.65); } }
  .liveskill { font-weight: 650; white-space: nowrap; }
  .liveent { color: var(--sub); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 190px; }
  .liveten { font-size: 10px; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--accent2); color: var(--hl);
    white-space: nowrap; }
  .livephase { color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    flex: 1 1 auto; min-width: 50px; cursor: help; }
  .livemeta { display: flex; gap: 6px; align-items: center; margin-left: auto; flex: none;
    color: var(--sub); font-size: 11.5px; }
  .livemeta .lm { background: var(--chip); border: 1px solid var(--border); border-radius: 999px;
    padding: 1px 7px; white-space: nowrap; }
  .livemeta .lm.elapsed { font-variant-numeric: tabular-nums; color: var(--text); }
  .livesess { font-size: 10px; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--border);
    color: var(--muted); background: var(--panel2); white-space: nowrap; max-width: 150px;
    overflow: hidden; text-overflow: ellipsis; }
  .livesess.self { color: var(--hl); border-color: var(--accent2); }
  /* Queued launches — deliberately quieter than a live row: dashed, no pulse. */
  .queuerow { display: flex; align-items: center; gap: 10px; padding: 7px 12px; margin-bottom: 6px;
    border: 1px dashed var(--border); border-radius: 9px; background: var(--panel2);
    font-size: 12.5px; opacity: .82; }
  .queuenum { width: 16px; height: 16px; border-radius: 50%; flex: none; font-size: 9.5px;
    display: flex; align-items: center; justify-content: center; background: var(--chip);
    border: 1px solid var(--border); color: var(--muted); font-variant-numeric: tabular-nums; }
  .qcancel { background: none; border: 1px solid var(--border); color: var(--muted); cursor: pointer;
    border-radius: 999px; width: 18px; height: 18px; line-height: 1; padding: 0; font-size: 10px;
    display: flex; align-items: center; justify-content: center; }
  .qcancel:hover { color: #ff9a9a; border-color: #ff9a9a; }
  .qcancel:disabled { opacity: .4; cursor: default; }
  .recentline { display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--muted);
    padding: 5px 12px; border: 1px dashed var(--border); border-radius: 8px; cursor: pointer; user-select: none; }
  .recentline:hover { color: var(--text); border-color: var(--accent2); }
  .recentitem { display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--sub);
    padding: 5px 12px; border-bottom: 1px solid var(--border); }
  .recentitem:last-child { border-bottom: 0; }
  .recentitem .rskill { color: var(--text); font-weight: 600; }
  .recentitem .rwarn { color: #ffb454; }
  .finding .fsrc { font-size: 10px; padding: 1px 7px; border-radius: 999px; border: 1px solid var(--border);
    color: var(--muted); background: var(--panel2); white-space: nowrap; }
  .finding .fsrc.live { color: var(--hl); border-color: var(--accent2); }
  .arc-banner { display: flex; align-items: center; gap: 10px; margin: 0 0 12px; padding: 9px 12px;
    border: 1px solid var(--accent2); border-radius: 9px; background: rgba(255,255,255,.05);
    font-size: 12.5px; color: var(--text); }
  .arc-banner .ab-t { font-weight: 650; }
  .arc-banner .ab-meta { color: var(--sub); }
  .arc-banner .ab-back { margin-left: auto; }
  /* Autopilot: one compact chip in the findings toolbar, plus a full-width
     banner that only appears when the loop is holding for a human. */
  .ap-chip { white-space: nowrap; font-variant-numeric: tabular-nums; }
  .ap-chip.on { border-color: var(--accent2); background: rgba(255,255,255,.08); color: var(--hl); }
  .ap-chip.held { border-color: #d05a5a; background: rgba(208,90,90,.16); color: #ffc9c9; }
  .ap-banner { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin: 0 0 12px;
    padding: 10px 12px; border: 1px solid #d05a5a; border-radius: 9px; background: rgba(208,90,90,.10);
    font-size: 12.5px; color: var(--text); }
  .ap-banner.gov { border-color: #b98900; background: rgba(200,150,0,.10); }
  .ap-banner .ap-t { font-weight: 650; }
  .ap-banner .ap-msg { color: var(--hl); }
.ap-banner .ap-sub { color: var(--muted); font-size: 12px; }
  .ap-banner .ap-acts { margin-left: auto; display: flex; gap: 6px; }
  .ap-trail { margin: 0 0 12px; padding: 8px 12px; border: 1px solid var(--border); border-radius: 9px;
    background: var(--panel2); font-size: 11.5px; color: var(--sub); }
  .ap-trail .tr { display: flex; gap: 8px; padding: 2px 0; }
  .ap-trail .tr b { color: var(--hl); font-weight: 600; }
  .ap-trail .tr .d { color: var(--soft); margin-left: auto; }
.ap-trail .th { border-bottom: 1px solid var(--border); margin-bottom: 5px; padding-bottom: 5px; }
.ap-trail .apx { cursor: pointer; padding: 0 5px; border-radius: 4px; }
.ap-trail .apx:hover { background: rgba(255,255,255,.09); color: #e6edf3; }
.ap-trail.fold { cursor: pointer; }
.ap-trail.fold:hover { border-color: var(--accent2); }
  .ap-set { display: grid; grid-template-columns: max-content 1fr; gap: 10px 12px; align-items: center; margin: 10px 0 4px; }
  .ap-set label { font-size: 12.5px; color: var(--hl); }
  .ap-set input[type=number], .ap-set select { width: 100%; padding: 6px 8px; border-radius: 7px;
    border: 1px solid var(--border); background: var(--panel); color: var(--text); font-size: 12.5px; }
  .ap-set .row2 { grid-column: 1 / -1; display: flex; align-items: center; gap: 8px; }
  .ap-reasons { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0 8px; }  .ap-reasons .btn.on { border-color: var(--accent2); background: rgba(255,255,255,.08); }
.ap-lead { color: var(--muted); font-size: 12.5px; margin: 6px 0 2px; }
  .finding.flash { animation: apFlash 1.8s ease-out; }
  @keyframes apFlash { 0%,60% { box-shadow: 0 0 0 2px var(--accent); } 100% { box-shadow: none; } }
  .sev-pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--border);
    cursor: pointer; user-select: none; transition: opacity .12s, box-shadow .12s, transform .06s; text-transform: capitalize; }
  .sev-pill:hover { transform: translateY(-1px); }
  .sev-pill.active { box-shadow: 0 0 0 2px var(--bg), 0 0 0 3px currentColor; }
  .sev-pill.dim { opacity: .4; }
  .sev-pill.dim:hover { opacity: .75; }
  .sev-all { font-size: 11px; padding: 2px 10px; border-radius: 999px; cursor: pointer; user-select: none;
    background: var(--chip); border: 1px solid var(--border); color: var(--muted); transition: opacity .12s; }
  .sev-all:hover { color: var(--text); border-color: var(--accent, #388bfd); }
  .sev-all.active { color: var(--text); border-color: var(--accent, #388bfd); box-shadow: 0 0 0 2px var(--bg), 0 0 0 3px var(--accent, #388bfd); }
  .sev-all.dim { opacity: .55; }
  .roll-sep { width: 1px; align-self: stretch; background: var(--border); margin: 0 4px; }
  .ten-pill { font-size: 11px; padding: 2px 9px; border-radius: 999px; border: 1px solid var(--accent2); color: var(--hl);
    background: var(--chip); cursor: pointer; user-select: none; transition: opacity .12s, box-shadow .12s, transform .06s; }
  .ten-pill:hover { transform: translateY(-1px); }
  .ten-pill.active { box-shadow: 0 0 0 2px var(--bg), 0 0 0 3px var(--accent2); }
  .ten-pill.dim { opacity: .4; }
  .ten-pill.dim:hover { opacity: .75; }
  .ten-pill.none { border-color: var(--border); color: var(--muted); }
  .sev-critical { background: #3a1420; border-color: #f85149; color: #ffb3bd; }
  .sev-high { background: #3a2416; border-color: #f0883e; color: #ffcaa0; }
  .sev-medium { background: #3a3416; border-color: #d29922; color: #f2d98a; }
  .sev-low { background: #16303a; border-color: #388bfd; color: #a5d0ff; }
  .sev-info { background: var(--chip); border-color: var(--accent2); color: var(--hl); }
  .sev-clean { background: #16321f; border-color: #3fb950; color: #9be6ac; }

  .finding { position: relative; background: var(--panel); border: 1px solid var(--border);
    border-left: 4px solid var(--border); border-radius: 12px; padding: 13px 15px; margin-bottom: 12px; }
  .finding.b-critical { border-left-color: #f85149; }
  .finding.b-high { border-left-color: #f0883e; }
  .finding.b-medium { border-left-color: #d29922; }
  .finding.b-low { border-left-color: #388bfd; }
  .finding.b-info { border-left-color: var(--accent2); }
  .finding.b-clean { border-left-color: #3fb950; }

  /* Slim timeline gutter to the left of each finding card */
  .finding-row { display: flex; gap: 10px; align-items: stretch; }
  .ftime { flex: none; width: 58px; position: relative; text-align: right;
    padding: 13px 12px 0 0; color: var(--muted); font-size: 11px; line-height: 1.3; }
  .ftime .ft-day { display: block; color: var(--text); font-weight: 600; }
  .ftime .ft-time { display: block; font-size: 10.5px; opacity: .85; }
  .ftime::before { content: ""; position: absolute; top: 6px; bottom: 0; right: 0; width: 2px; background: var(--border); }
  .ftime::after { content: ""; position: absolute; top: 16px; right: -4px; width: 8px; height: 8px;
    border-radius: 50%; background: var(--panel2); border: 2px solid var(--accent2); }
  .finding-row:last-child .ftime::before { bottom: auto; height: 14px; }
  .ftime.b-critical::after { border-color: #f85149; }
  .ftime.b-high::after { border-color: #f0883e; }
  .ftime.b-medium::after { border-color: #d29922; }
  .ftime.b-low::after { border-color: #388bfd; }
  .ftime.b-info::after { border-color: var(--accent2); }
  .ftime.b-clean::after { border-color: #3fb950; }
  .finding .fh { display: flex; align-items: baseline; gap: 9px; flex-wrap: wrap; padding-right: 40px; }
  .finding .ftitle { font-weight: 640; font-size: 14px; }
  .finding .fmeta { color: var(--muted); font-size: 11.5px; margin-left: auto; }
  .finding .frun { background: var(--sel); color: var(--hl); border: 1px solid var(--accent2); border-radius: 7px;
    padding: 1px 8px; font-size: 11px; cursor: pointer; line-height: 1.55; }
  .finding .frun:hover { background: #30353a; border-color: var(--accent); }
  .finding .fskill { font-size: 11px; color: var(--accent); background: var(--sel); border: 1px solid var(--accent2);
    border-radius: 6px; padding: 1px 7px; }
  .finding .fcredits { font-size: 11px; color: #ffd479;   background: #2a2713; border: 1px solid #6b5a1e;
    border-radius: 6px; padding: 1px 7px; white-space: nowrap; }
    .finding .fsum { color: var(--hl); font-size: 12.5px; margin: 8px 0; }
  .finding .fchips { display: flex; flex-wrap: wrap; gap: 6px; margin: 6px 0; }
  .metric { background: var(--chip); border: 1px solid var(--border); border-radius: 6px; padding: 2px 8px; font-size: 11px; }
  .metric b { color: var(--text); }
  .metric.m-critical b { color: #ff9aa6; } .metric.m-high b { color: #ffbf94; }
  .metric.m-medium b { color: #f2d98a; } .metric.m-clean b { color: #9be6ac; }
  .ent { background: var(--bg); border: 1px solid var(--accent2); border-radius: 6px; padding: 2px 8px; font-size: 11px; color: var(--hl); }
  .freports { margin-top: 8px; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .freports .lbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); margin-right: 2px; }
  .rep { display: inline-flex; align-items: center; gap: 5px; background: #17251c; border: 1px solid #2ea04366;
    color: #9be6ac; border-radius: 8px; padding: 3px 9px; font-size: 12px; text-decoration: none; cursor: pointer;
    font-family: inherit; }
  .rep:hover { background: #1d3325; border-color: var(--ok); }

  /* Report preview modal */
  .qlink { cursor: pointer; color: inherit; text-decoration: none; }
  .qlink:hover { color: var(--accent2); text-decoration: underline; }
  .modal { position: fixed; inset: 0; background: rgba(0, 0, 0, .72); display: none; z-index: 50;
    align-items: center; justify-content: center; padding: 24px; }
  .modal.on { display: flex; }
  /* The generic confirm dialog is opened from other modals (Settings, Tenant configs), so it must stack above them regardless of DOM order. */
  #confirmModal { z-index: 60; }
  .modal-box { background: var(--bg); border: 1px solid var(--border); border-radius: 14px; width: min(1000px, 96vw);
    height: min(88vh, 100%); display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 24px 70px rgba(0,0,0,.6);
    resize: both; min-width: 460px; min-height: 300px; max-width: 96vw; max-height: 96vh; }
  .modal-head { display: flex; align-items: center; gap: 10px; padding: 11px 15px; border-bottom: 1px solid var(--border);
    background: var(--panel); }
  .modal-head .mt { font-weight: 620; font-size: 13.5px; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .modal-head .mp { color: var(--muted); font-size: 11.5px; margin-left: 2px; }
  .modal-head .spacer { margin-left: auto; }
  .modal-head a.raw, .modal-head button.raw { color: var(--muted); font-size: 12px; text-decoration: none; border: 1px solid var(--border);
    border-radius: 7px; padding: 4px 9px; background: transparent; cursor: pointer; font-family: inherit; }
  .modal-head a.raw:hover, .modal-head button.raw:hover { color: var(--text); border-color: var(--accent2); }
  /* Full-screen preview: the box fills the whole canvas */
  .modal.full { padding: 0; }
  .modal.full .modal-box { width: 100vw; height: 100vh; max-width: 100vw; max-height: 100vh; border-radius: 0; resize: none; }
  .modal-head .x { cursor: pointer; color: var(--soft); font-size: 20px; line-height: 1; padding: 0 4px; }
  .modal-head .x:hover { color: var(--hi); }
  .modal iframe { border: 0; width: 100%; height: 100%; background: var(--bg); flex: 1; }
  /* Compose / tailor-before-send modal */
  .modal-box.compose { height: auto; max-height: 92vh; width: min(760px, 96vw);
    resize: both; overflow: auto; min-width: 420px; min-height: 541px; max-width: 96vw; }
  .compose-body { padding: 14px 16px 16px; display: flex; flex-direction: column; gap: 12px; overflow: auto; flex: 1 1 auto; min-height: 0; }
  .compose-hint { color: var(--muted); font-size: 12px; margin: 0; }
  .compose-ta { width: 100%; box-sizing: border-box; min-height: 338px; flex: 1 1 auto; resize: vertical; background: var(--bg);
    color: var(--text); border: 1px solid var(--border); border-radius: 10px; padding: 12px 13px;
    font: 13px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; outline: none; }
  .compose-ta:focus { border-color: var(--accent2); }
  .compose-actions { display: flex; justify-content: flex-end; gap: 8px; align-items: center; }
  .compose-actions .grow { margin-right: auto; color: var(--muted); font-size: 11px; }
  .frecs { margin-top: 10px; border-top: 1px dashed var(--border); padding-top: 9px; }
  .frecs .lbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); margin-bottom: 6px; }
  .rec { display: inline-flex; align-items: center; gap: 6px; margin: 0 6px 6px 0; }
  .rec button { background: var(--sel); color: var(--hl); border: 1px solid var(--accent2); border-radius: 8px;
    padding: 5px 10px; font-size: 12px; cursor: pointer; }
  .rec button:hover { background: #30353a; }
  .rec .why { color: var(--muted); font-size: 11px; cursor: help; max-width: 560px;
    display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .rec .tuned { color: #7ee787; font-size: 11px; margin-left: 4px; cursor: help; }
  .finding .dismiss { position: absolute; top: 10px; right: 12px; color: var(--soft); cursor: pointer; font-size: 15px; line-height: 1; }
  .finding .dismiss:hover { color: var(--hi); }
  .finding .farch { position: absolute; top: 10px; right: 32px; cursor: pointer; font-size: 12px; line-height: 1; opacity: .5; filter: grayscale(.3); }
  .finding .farch:hover { opacity: 1; filter: none; }
  .empty-find { color: var(--muted); text-align: center; padding: 40px 20px; }
  .empty-find .em { font-size: 34px; }
  .empty-find code { background: var(--chip); padding: 1px 6px; border-radius: 5px; color: var(--hl); }

  /* View toggle + list/grid tables */
  .viewbar { display: flex; align-items: center; gap: 9px; margin-bottom: 12px; }
  .viewbar .vlabel { font-size: 11px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
  .seg { display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  .seg button { background: var(--panel2); color: var(--muted); border: none; padding: 6px 12px; font-size: 12.5px; cursor: pointer; }
  .seg button + button { border-left: 1px solid var(--border); }
  .seg button.on { background: var(--accent); color: #04121f; font-weight: 640; }
  .seg button:not(.on):hover { color: var(--text); background: var(--panel); }

  /* ---- Perception tab: best finished session per input, by Operations Guide lane / playbook ---- */
  .phead { display: flex; align-items: center; gap: 9px; margin-bottom: 12px; flex-wrap: wrap; }
  .phead .pcache { font-size: 11.5px; color: var(--muted); flex: 1 1 260px; min-width: 200px; line-height: 1.5; }
  .phead .pcache b { color: var(--hl); font-weight: 600; }
  .phead .pcache.stale { color: #e3b341; }
  .phead .pguide { text-decoration: none; display: inline-flex; align-items: center; white-space: nowrap; }
  .phead .psearch { padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg);
    color: var(--text); font-size: 12.5px; font-family: inherit; flex: 0 1 220px; min-width: 120px; outline: none; }
  .phead .psearch:focus { border-color: var(--accent2); }
  .phead .psearch::placeholder { color: var(--soft); }
  .phead .btn.on { background: var(--accent2); color: #fff; border-color: var(--accent2); }
  .plane { margin-bottom: 18px; }
  .plane-h { display: flex; align-items: baseline; gap: 10px; cursor: pointer; user-select: none; padding: 4px 0;
    border-bottom: 1px solid var(--border); margin-bottom: 10px; }
  .plane-h .pl-t { font-size: 14px; font-weight: 650; }
  .plane-h .pl-b { color: var(--muted); font-size: 11.5px; }
  .plane-h .pl-n { margin-left: auto; color: var(--muted); font-size: 11.5px; }
  .pbook { margin: 0 0 14px 14px; }
  .pbook-h { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; cursor: pointer; user-select: none; margin-bottom: 8px; }
  .pbook-h .pb-t { font-weight: 620; font-size: 13px; }
  .pbook-h .pb-n { color: var(--muted); font-size: 11.5px; }
  .pbook-h .pb-acts { margin-left: auto; display: inline-flex; gap: 6px; align-items: center; }
  .pbook-h .pb-portal { font-size: 11px; color: var(--soft); cursor: help; }
  .pbook-h .pb-info { display: inline-flex; align-items: center; justify-content: center; width: 15px; height: 15px; border-radius: 50%; border: 1px solid var(--border); background: var(--chip); color: var(--muted); font: 700 10px/1 Georgia, "Times New Roman", serif; font-style: italic; cursor: help; }
  .pbook-h .pb-info:hover { color: var(--accent); border-color: var(--accent); }
  .pb-note { color: var(--muted); font-size: 11.5px; line-height: 1.45; margin: -2px 0 8px 2px; max-width: 860px; }
  .pb-note a { color: var(--accent); text-decoration: none; }
  .pb-note a:hover { text-decoration: underline; }
  .pagent { font-size: 10.5px; color: var(--muted); border: 1px solid var(--border); border-radius: 999px; padding: 0 7px; background: var(--chip); }
  .pagent.done { color: #9be6ac; border-color: #2ea04366; background: #17251c; }
  .pcard { position: relative; background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--accent2);
    border-radius: 12px; padding: 11px 14px; margin-bottom: 10px; }
  .pcard.q-complete { border-left-color: #3fb950; }
  .pcard.q-partial { border-left-color: #d29922; }
  .pcard.pv-tp { border-left-color: #f85149; }
  .pcard.pv-fp { border-left-color: #3fb950; }
  .pcard.pv-benign { border-left-color: #388bfd; }
  .pcard.pv-inc { border-left-color: #d29922; }
  .pcard.mine { box-shadow: inset 0 0 0 1px #388bfd44; }
  .pc-h { display: flex; align-items: baseline; gap: 9px; flex-wrap: wrap; }
  .pc-title { font-weight: 640; font-size: 13.5px; word-break: break-word; }
  .pc-sub { color: var(--muted); font-size: 11.5px; margin-top: 2px; word-break: break-word; }
  .pc-q { font-size: 10.5px; border-radius: 6px; padding: 1px 7px; border: 1px solid var(--border); cursor: help; }
  .pc-q.q-complete { color: #9be6ac; background: #16321f; border-color: #3fb950; }
  .pc-q.q-partial { color: #f2d98a; background: #2a2713; border-color: #6b5a1e; }
  .pc-v { font-size: 10.5px; border-radius: 6px; padding: 1px 7px; border: 1px solid var(--border); cursor: help; }
  .vpills { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 0 0 12px 14px; }
  .vpills .vlbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
  .vpills button.vpill { font-family: inherit; font-size: 12px; padding: 3px 11px; border-radius: 999px; cursor: pointer; opacity: .6; }
  .vpills button.vpill:hover { opacity: 1; }
  .vpills button.vpill.on { opacity: 1; box-shadow: 0 0 0 2px var(--bg), 0 0 0 3px currentColor; }
  .vpills button.vpill.zero { opacity: .35; }
  .vpills .vclear { background: none; border: 0; color: var(--muted); font-size: 11.5px; cursor: pointer; padding: 0 4px; }
  .vpills .vclear:hover { color: var(--text); text-decoration: underline; }
  .pc-vd { font-size: 11px; color: var(--muted); cursor: help; }
  .pc-v.v-tp { color: #ff9aa6; background: #3a1a1e; border-color: #f85149; }
  .pc-v.v-fp { color: #9be6ac; background: #16321f; border-color: #3fb950; }
  .pc-v.v-benign { color: #79c0ff; background: #14243a; border-color: #388bfd; }
  .pc-v.v-inc { color: #f2d98a; background: #2a2713; border-color: #6b5a1e; }
  .pc-meta { color: var(--muted); font-size: 11.5px; margin-left: auto; white-space: nowrap; }
  .pc-meta .me { color: #79c0ff; }
  .pc-meta a.psid { color: var(--hl); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; text-decoration: none; }
  .pc-meta a.psid:hover { text-decoration: underline; color: var(--text); }
  .pc-sum { color: var(--hl); font-size: 12px; margin: 7px 0 2px; display: -webkit-box; -webkit-line-clamp: 2;
    -webkit-box-orient: vertical; overflow: hidden; cursor: help; }
  .pc-row { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 7px; }
  .pc-row .lbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); margin-right: 2px; }
  .pc-runs { font-size: 11px; color: var(--soft); cursor: help; border-bottom: 1px dotted var(--border); }
  .pc-acts { margin-top: 9px; border-top: 1px dashed var(--border); padding-top: 8px; }
  .pc-acts .rec { margin-bottom: 4px; }
  .pc-acts .rec button.pull { border-color: #2ea04388; color: #9be6ac; }
  .pc-acts a.plink { color: var(--muted); font-size: 11.5px; text-decoration: none; margin-left: 4px; }
  .pc-acts a.plink:hover { color: var(--text); text-decoration: underline; }
  .pc-sel, .pb-selall { accent-color: var(--accent); cursor: pointer; margin: 0 2px 0 0; align-self: center; flex: none; }
  .pcard.sel { box-shadow: inset 0 0 0 1px var(--accent2); background: #1d2023; }
  .selbar { position: sticky; bottom: 0; z-index: 15; display: flex; align-items: center; gap: 12px; margin-top: 10px;
    padding: 9px 14px; background: var(--panel); border: 1px solid var(--accent2); border-radius: 10px;
    box-shadow: 0 -6px 18px rgba(0,0,0,.45); font-size: 12.5px; }
  .selbar .sb-d { color: var(--muted); font-size: 11.5px; }
  .selbar .sb-warn { color: #e3b341; font-size: 11.5px; cursor: help; }
  .selbar .grow { flex: 1; }
  .p-empty { color: var(--muted); font-size: 12px; padding: 8px 2px 10px; }
  .p-empty .lnk { margin-left: 6px; }
  /* The Microsoft Perception icon, used wherever the Perception skills / tab are shown. */
  .pico { display: inline-block; width: 1.15em; height: 1.15em; vertical-align: -.2em; flex: none;
    background: url("${PERCEPTION_ICON}") center / contain no-repeat; }
  .empty-find .em .pico { width: 40px; height: 40px; }
  .p-foot { color: var(--soft); font-size: 11px; margin: 14px 2px 4px; line-height: 1.5; }
  .p-foot a { color: var(--muted); }
  .plane.other .pcard { border-left-color: var(--border); opacity: .92; }

  /* ---- Reports tab: file browser + inline preview ---- */
  .rephead { display: flex; align-items: center; gap: 9px; margin-bottom: 10px; flex-wrap: wrap; }
  .rephead .repsearch { padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--bg); color: var(--text); font-size: 12.5px; font-family: inherit;
    flex: 1 1 200px; min-width: 140px; max-width: 280px; outline: none; }
  .rephead .repsearch:focus { border-color: var(--accent2); }
  .rephead .repsearch::placeholder { color: var(--soft); }
  .rephead .repcount { color: var(--muted); font-size: 11.5px; margin-left: auto; white-space: nowrap; }
  /* Height is set precisely by sizeRepSplit() once the view is visible; this
     calc is only a pre-JS fallback so the pane never renders collapsed. .main
     is the page scroller, so without a bounded height the iframe would have
     nothing to fill and the tree would scroll the whole page. */
  .repsplit { display: grid; grid-template-columns: var(--rep-w, 330px) 1fr; position: relative;
    height: calc(100vh - 216px); min-height: 320px;
    border: 1px solid var(--border); border-radius: 12px; overflow: hidden; background: var(--panel2); }
  .reptree { overflow: auto; border-right: 1px solid var(--border); padding: 6px 0 10px; background: var(--panel2); }
  .rep-resize { position: absolute; top: 0; bottom: 0; left: var(--rep-w, 330px); width: 7px; margin-left: -3px;
    cursor: col-resize; z-index: 4; }
  .rep-resize::after { content: ""; position: absolute; top: 0; bottom: 0; left: 3px; width: 1px;
    background: transparent; transition: background .12s; }
  .rep-resize:hover::after, .rep-resize.dragging::after { background: var(--accent2); }
  .repnode { display: flex; align-items: center; gap: 6px; padding: 4px 10px; font-size: 12.5px;
    cursor: pointer; white-space: nowrap; border: none; background: none; color: inherit;
    font-family: inherit; width: 100%; text-align: left; }
  .repdir { color: var(--text); font-weight: 560; }
  .repdir:hover, .repfile:hover { background: var(--panel); }
  .repdir .caret { color: var(--muted); font-size: 10px; width: 9px; flex: none; }
  .repdir .dcount { color: var(--muted); font-size: 10.5px; font-weight: 400; margin-left: 2px; }
  .repfile { color: var(--muted); }
  .repfile .fname { overflow: hidden; text-overflow: ellipsis; }
  .repfile.on { background: var(--sel); color: var(--text); box-shadow: inset 2px 0 0 var(--accent); }
  .repnode .ico { flex: none; font-size: 11px; width: 14px; }
  .rep-empty { color: var(--muted); font-size: 12.5px; padding: 18px 12px; text-align: center; }
  .reppane { display: flex; flex-direction: column; min-width: 0; background: var(--bg); }
  .reppane-head { display: flex; align-items: center; gap: 9px; padding: 8px 12px;
    border-bottom: 1px solid var(--border); background: var(--panel); flex: none; }
  .reppane-head .rt { font-weight: 620; font-size: 12.5px; overflow: hidden;
    text-overflow: ellipsis; white-space: nowrap; }
  .reppane-head .rp { color: var(--muted); font-size: 11px; overflow: hidden;
    text-overflow: ellipsis; white-space: nowrap; flex: 1 1 auto; }
  .reppane-head a.raw, .reppane-head button.rbtn { color: var(--muted); font-size: 11.5px; text-decoration: none;
    border: 1px solid var(--border); border-radius: 7px; padding: 3px 8px; background: none;
    font-family: inherit; cursor: pointer; flex: none; }
  .reppane-head a.raw:hover, .reppane-head button.rbtn:hover { color: var(--text); border-color: var(--accent2); }
  .reppane iframe { border: 0; width: 100%; flex: 1 1 auto; background: var(--bg); }
  .rep-blank { flex: 1 1 auto; display: flex; flex-direction: column; align-items: center;
    justify-content: center; gap: 6px; color: var(--muted); font-size: 12.5px; padding: 20px; text-align: center; }
  .rep-blank .em { font-size: 32px; }

  .cost-kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 11px 13px; }
  .kpi-l { font-size: 11px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); }
  .kpi-v { font-size: 22px; font-weight: 680; color: #ffd479; margin-top: 3px; }
  .kpi-u { font-size: 12px; color: var(--muted); font-weight: 500; }
  .kpi-s { font-size: 11.5px; color: var(--muted); margin-top: 2px; }
  .cost-scope { font-size: 11.5px; color: var(--muted); margin-left: auto; }
  .costcur { display: inline-flex; align-items: center; gap: 7px; }
  .costcur select { background: var(--panel2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 5px 8px; font-size: 12.5px; cursor: pointer; }
  .cost-rate { font-size: 11.5px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .cost-mode { background: var(--panel2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 3px 7px; font-size: 11.5px; cursor: pointer; margin-right: auto; }
  .cost-panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; margin-bottom: 14px; }
  .cost-panel-h { display: flex; align-items: baseline; justify-content: space-between; margin-bottom: 8px; gap: 10px; }
  .cost-panel-h span:first-child { font-weight: 640; font-size: 13px; }
  .cost-sub { font-size: 11.5px; color: var(--muted); }
  .costsvg { width: 100%; height: auto; display: block; }
  .costsvg .cg { stroke: var(--border); stroke-width: 1; }
  .costsvg .cyl, .costsvg .cxl { fill: var(--muted); font-size: 10px; }
  .costsvg .cbv { fill: var(--text); font-size: 9.5px; }
  .costsvg .cbar { fill: url(#cbg); }
  .costsvg .cbar:hover { opacity: .85; }
  .costsvg .cbarp { fill: url(#cbgP); opacity: .9; stroke: #7aa2ff; stroke-width: 1; stroke-dasharray: 3 2; }
  .costsvg .cbarp:hover { opacity: 1; }
  .costsvg .cbvp { fill: #9db9ff; font-size: 9.5px; }
  .csrow { display: flex; align-items: center; gap: 10px; margin: 5px 0; }
  .csk { width: 210px; flex: 0 0 210px; font-size: 12px; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .csbarwrap { flex: 1; background: var(--panel2); border-radius: 5px; height: 14px; overflow: hidden; }
  .csbar { display: block; height: 100%; background: linear-gradient(90deg, #b8860b, #ffd479); border-radius: 5px; }
  .csv { width: 66px; text-align: right; font-size: 12px; color: #ffd479; font-variant-numeric: tabular-nums; }
  .cost-empty { color: var(--muted); font-size: 12.5px; padding: 10px 2px; }
  @media (max-width: 620px) { .cost-kpis { grid-template-columns: repeat(2, 1fr); } .csk { width: 130px; flex-basis: 130px; } }

  table.lst { width: 100%; border-collapse: collapse; table-layout: fixed; }
  table.lst th, table.lst td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border);
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; }
  table.lst thead th { position: sticky; top: 0; background: var(--panel2); color: var(--muted);
    font-weight: 640; font-size: 10.5px; text-transform: uppercase; letter-spacing: .5px; user-select: none; z-index: 3; }
  table.lst th { position: relative; }
  table.lst th.sortable { cursor: pointer; }
  table.lst th.sortable:hover { color: var(--text); }
  table.lst th .sort-ind { opacity: .45; margin-left: 5px; font-size: 9px; }
  table.lst th.sorted { color: var(--text); }
  table.lst th.sorted .sort-ind { opacity: 1; color: var(--accent); }
  table.lst tbody tr:hover { background: var(--panel); }
  table.lst td.nm { font-weight: 620; color: var(--text); }
  table.lst td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: var(--muted); }
  table.lst .cellchips { display: flex; gap: 4px; flex-wrap: nowrap; overflow: hidden; }
  table.lst .rsz { position: absolute; top: 0; right: 0; width: 7px; height: 100%; cursor: col-resize; }
  table.lst .rsz:hover { background: var(--accent2); opacity: .55; }
  table.lst td.ic-cell { overflow: visible; text-overflow: clip; text-align: center; padding-left: 6px; padding-right: 4px; line-height: 1; }
  .lst-actions { display: flex; gap: 6px; align-items: center; }
  .lst-actions .btn { padding: 4px 8px; font-size: 11.5px; }
  .lst-sel { padding: 4px 5px; border-radius: 6px; border: 1px solid var(--border);
    background: var(--panel2); color: var(--text); font-size: 11px; cursor: pointer;
    width: auto; max-width: none; }
  .lst-sel:hover { border-color: var(--accent, #388bfd); }

  /* Collapsible skill group (Perception). Card view: a group card plus a full-width drawer that
     animates open via grid-template-rows 0fr -> 1fr. List view: member rows animate the same way
     through a wrapper inside each cell. Closed content is inert, so nothing invisible takes focus. */
  .gcard { cursor: pointer; border-color: #2a5a99; background: linear-gradient(180deg, rgba(47,140,255,.10), transparent 70%), var(--panel); transition: border-color .15s, box-shadow .15s; }
  .gcard:hover { border-color: #3b9bff; }
  .gcard:focus-visible, tr.grp-row:focus-visible { outline: 2px solid var(--accent2); outline-offset: 2px; }
  .gcard.open { border-color: #3b9bff; box-shadow: 0 0 0 1px rgba(47,140,255,.35); }
  .gcard.forced { cursor: default; }
  .gcount { background: rgba(47,140,255,.18); border: 1px solid #2a5a99; color: #bfe0ff; border-radius: 999px; padding: 0 7px; font-size: 10.5px; line-height: 17px; font-variant-numeric: tabular-nums; align-self: flex-start; }
  .gchev { display: inline-block; font-size: 11px; color: var(--muted); transition: transform .22s ease; align-self: flex-start; margin-top: 3px; }
  .open > .top .gchev, tr.grp-row.open .gchev { transform: rotate(90deg); }
  .gcard .gnames { display: flex; flex-wrap: wrap; gap: 5px; }
  .gcard .gnames .chip { text-transform: none; }
  .gdrawer { grid-column: 1 / -1; display: grid; grid-template-rows: 0fr; margin-top: -12px; visibility: hidden;
    transition: grid-template-rows .24s ease, margin-top .24s ease, visibility 0s linear .24s; }
  .gdrawer.open { grid-template-rows: 1fr; margin-top: 0; visibility: visible; transition-delay: 0s; }
  .gdin { overflow: hidden; min-height: 0; }
  .gdrawer .gsub { border-left: 2px solid #2a5a99; margin-left: 5px; padding: 2px 0 2px 12px; }
  .gdrawer .gsub > .card { opacity: 0; transform: translateY(-6px); transition: opacity .18s ease, transform .18s ease; }
  .gdrawer.open .gsub > .card { opacity: 1; transform: none; transition-delay: calc(var(--i, 0) * 28ms); }
  tr.grp-row { cursor: pointer; background: linear-gradient(90deg, rgba(47,140,255,.10), transparent 60%); }
  tr.grp-row.forced { cursor: default; }
  tr.grp-row td.nm { color: #bfe0ff; }
  tr.grp-row .gcount { margin-left: 6px; }
  tr.grp-child td { padding-top: 0; padding-bottom: 0; border-bottom-width: 0; border-left: 0;
    transition: padding .22s ease, border-bottom-width .22s ease; }
  tr.grp-child.open td { padding-top: 8px; padding-bottom: 8px; border-bottom-width: 1px; }
  tr.grp-child td:first-child { box-shadow: inset 2px 0 0 #2a5a99; }
  tr.grp-child .cw { display: grid; grid-template-columns: minmax(0, 1fr); grid-template-rows: 0fr; opacity: 0; transition: grid-template-rows .22s ease, opacity .18s ease; }
  tr.grp-child.open .cw { grid-template-rows: 1fr; opacity: 1; transition-delay: 0s, calc(var(--i, 0) * 28ms); }
  tr.grp-child .cx { overflow: hidden; min-height: 0; text-overflow: ellipsis; white-space: nowrap; }
  tr.grp-child td.nm .cx { padding-left: 6px; }
  @media (prefers-reduced-motion: reduce) {
    .gdrawer, .gdrawer .gsub > .card, .gchev, tr.grp-child td, tr.grp-child .cw { transition: none !important; }
  }

  /* Memory checkbox + confirm dialog */
  .memck { display: inline-flex; align-items: center; gap: 6px; margin-right: auto; color: var(--muted);
    font-size: 12px; cursor: pointer; user-select: none; }
  .memck input { accent-color: var(--accent); cursor: pointer; }
  .memck.disabled { opacity: .4; cursor: not-allowed; }
  .memck.disabled input { cursor: not-allowed; }
  .btn.danger { background: #3a1620; color: #ffb3c1; border: 1px solid #7d2436; }
  .btn.danger:hover { background: #4d1a29; color: #ffd6de; border-color: #a5324a; }
  .modal-box.confirm { height: auto; max-height: 88vh; width: min(460px, 94vw); resize: none; min-width: 0; min-height: 0; }
  .confirm-body { padding: 16px 18px 18px; }
  .confirm-body p { margin: 0 0 16px; color: var(--text); font-size: 13px; line-height: 1.5; }
  .confirm-actions { display: flex; gap: 8px; align-items: center; }
  .confirm-actions .grow { margin-right: auto; }
  .confirm-body code { background: var(--panel2, rgba(127,127,127,.15)); padding: 1px 5px; border-radius: 4px; font-size: 12px; }
  .memfile-input { width: 100%; box-sizing: border-box; margin: 0 0 14px; padding: 9px 11px; font-size: 13px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--text); background: var(--panel, #10151c);
    border: 1px solid var(--border, #2a3441); border-radius: 6px; outline: none; }
  .memfile-input:focus { border-color: var(--accent); }
  /* Settings dialog: memory (file + preamble), the other prompts, autopilot */
  .modal-box.confirm.settings { width: min(680px, 96vw); }
  .sgroup { margin: 0 0 8px; font-size: 11px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase;
    color: var(--muted); }
  .sgroup.split { margin-top: 18px; padding-top: 16px; border-top: 1px solid var(--border, #2a3441); }
  .stabs { display: flex; gap: 4px; padding: 0 18px; border-bottom: 1px solid var(--border, #2a3441); }
  .stab { appearance: none; background: none; border: 0; border-bottom: 2px solid transparent; color: var(--muted);
    font-size: 12.5px; padding: 9px 10px; cursor: pointer; font-family: inherit; white-space: nowrap; }
  .stab:hover { color: var(--text); }
  .stab.on { color: var(--text); border-bottom-color: var(--accent); }
  .spane { display: none; }
  .spane.on { display: block; }
  .prompt-ta { width: 100%; box-sizing: border-box; margin: 0 0 10px; padding: 10px 11px; font-size: 12.5px;
    line-height: 1.5; min-height: 176px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    color: var(--text); background: var(--panel, #10151c); border: 1px solid var(--border, #2a3441);
    border-radius: 6px; outline: none; }
  .prompt-ta:focus { border-color: var(--accent); }
  .ph-note { margin: 0 0 12px; font-size: 11.5px; color: var(--muted); line-height: 1.5; }
  .ph-note b { color: var(--text); font-weight: 600; }
  .lnk { background: none; border: 0; color: var(--accent); font-size: 12px; cursor: pointer; padding: 0;
    font-family: inherit; }
  .lnk:hover { text-decoration: underline; }
  .lnk:disabled { color: var(--muted); cursor: default; text-decoration: none; }
  .date-row { display: flex; gap: 12px; margin: 0 0 14px; }
  .date-field { display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: var(--muted); }
  .date-input { padding: 7px 9px; font-size: 13px; color: var(--text); background: var(--panel, #10151c);
    border: 1px solid var(--border, #2a3441); border-radius: 6px; outline: none; color-scheme: dark; }
  .date-input:focus { border-color: var(--accent); }
  .confirm-actions .grow#memFileMeta { font-size: 12px; color: var(--muted); }
  .btn:disabled { opacity: .4; cursor: not-allowed; }
  .btn:disabled:hover { background: var(--accent); }
  .btn.danger:disabled:hover { background: #3a1620; color: #ffb3c1; border-color: #7d2436; }
  /* Prune findings dialog */
  .prune-lbl { margin: 0 0 7px; font-size: 12.5px; color: var(--muted); }
  .prune-lbl .prune-hint { font-size: 11px; opacity: .7; }
  .prune-age { display: block; width: auto; margin: 0 0 14px; }
  .prune-sevs { display: flex; gap: 6px; flex-wrap: wrap; margin: 0 0 12px; }
  .prune-preview { margin: 0 0 10px; font-size: 12.5px; color: var(--text); font-weight: 550; }
  .prune-help { margin: 0 0 14px; font-size: 11.5px; line-height: 1.5; color: var(--muted);
    border-left: 2px solid var(--border); padding-left: 9px; }
  .prune-help b { color: var(--text); font-weight: 650; }
</style>
</head>
<body>
<div class="app">
  <header>
    <span class="sat">🛰️</span>
    <h1>Security Investigator — Mission Control</h1>
    <span class="tenant">tenant <select id="tenantSel" title="Switch tenant — copies config.json.&lt;name&gt; over config.json"><option>…</option></select></span>
    <button class="refresh" id="tenantCfg" title="Tenant configs — view and edit config.json.&lt;name&gt; files">🗂️</button>
    <button class="refresh" id="refresh" title="Reload manifest">⟳</button>
  </header>

  <div class="body">
    <aside class="rail">
      <div class="rail-head">
        <h2>Search</h2>
        <button class="rail-toggle" id="railToggle" title="Collapse search panel">⟨</button>
      </div>
      <input class="search" id="search" placeholder="Filter skills &amp; queries…" />
      <h2>Filter by domain</h2>
      <div id="domains"></div>
      <div class="recent">
        <h2>Recently launched</h2>
        <div id="recent"><div class="empty">Nothing launched yet.</div></div>
      </div>
    </aside>
    <div class="rail-resize" id="railResize" title="Drag to resize"></div>

    <main class="main">
      <div id="errbanner"></div>
      <div class="tabs">
        <div class="tab on" id="tab-skills" data-view="skills">🚀 Skills</div>
        <div class="tab" id="tab-queries" data-view="queries">🔎 Queries <span class="badge" id="queryCount">0</span></div>
        <div class="tab" id="tab-findings" data-view="findings">📌 Findings <span class="badge zero" id="findCount">0</span></div>
        <div class="tab" id="tab-costing" data-view="costing">💰 Costing</div>
        <div class="tab" id="tab-reports" data-view="reports">📄 Reports <span class="badge zero" id="reportCount">0</span></div>
        <div class="tab" id="tab-perception" data-view="perception"><span class="pico"></span> Perception <span class="badge zero" id="perceptionCount">0</span></div>
        <div class="tabtools" id="memTools">
          <button class="btn ghost" id="memSet" title="Set the tenant context-memory filename">⚙️</button>
          <button class="btn ghost" id="memOpen" title="Open the tenant context-memory file in markdown preview">📖</button>
          <button class="btn ghost" id="findCompact" title="Compact findings into your tenant context-memory file (propose-only review)">🧠 Compact</button>
        </div>
      </div>

      <div id="skillsView">
        <div class="feature" id="feature" style="display:none">
          <span class="big">🔴</span>
          <div class="txt">
            <h3 style="display:flex;align-items:center;gap:8px">Threat Pulse<span id="tpCost"></span></h3>
            <p>5-minute broad scan across 7 domains → prioritized dashboard. Recommended starting point.</p>
          </div>
          <select class="lookback" id="tpLookback" title="Lookback window"></select>
          <select class="output" id="tpOutput" title="Output format"></select>
          <button class="btn ghost" data-open="threat-pulse" title="Open SKILL.md">📄</button>
          <button class="btn" data-skill="threat-pulse">▶ Run</button>
        </div>
        <div class="viewbar">
          <span class="vlabel">View</span>
          <div class="seg" id="skillsViewToggle">
            <button data-mode="cards" class="on">⊞ Cards</button>
            <button data-mode="list">▤ List</button>
          </div>
        </div>
        <div class="grid" id="grid"></div>
        <div id="skillsTable" style="display:none"></div>
      </div>

      <div id="findingsView" style="display:none">
        <div class="livestrip" id="liveStrip" style="display:none"></div>
        <div class="findhead">
          <div class="roll" id="findRoll"></div>
          <button class="btn ghost ap-chip" id="apChip" title="Autopilot — chase recommended follow-ups automatically">🛰️ Autopilot</button>
          <input class="findsearch" id="findSearch" placeholder="Search findings…" />
          <button class="btn ghost arctog" id="findArch" title="Also search archived snapshots">🗄️ Archives</button>
          <select class="lookback arcsel" id="scopeSel" style="display:none" title="Which tenant's findings to show"></select>
          <select class="lookback arcsel" id="archiveSel" title="Browse an archived findings snapshot"></select>
          <button class="btn ghost" id="findClear" title="Archive or delete findings by age and severity">Manage ▾</button>
        </div>
        <div class="ap-banner" id="apBanner" style="display:none"></div>
        <div class="ap-trail" id="apTrail" style="display:none"></div>
        <div id="findings"></div>
      </div>

      <div id="queriesView" style="display:none">
        <div class="viewbar">
          <span class="vlabel">View</span>
          <div class="seg" id="queriesViewToggle">
            <button data-mode="cards" class="on">⊞ Cards</button>
            <button data-mode="list">▤ List</button>
            <button data-mode="mitre">🗺️ MITRE</button>
          </div>
          <span class="vlabel" style="margin-left:14px">Sort</span>
          <select class="lst-sel" id="querySortSel" title="Sort queries">
            <option value="created:-1">📅 Newest first</option>
            <option value="created:1">📅 Oldest first</option>
            <option value="title:1">A → Z</option>
            <option value="domains:1">Domain</option>
            <option value="custom" disabled hidden>Custom (column)</option>
          </select>
        </div>
        <div class="grid" id="queryGrid"></div>
        <div id="queriesTable" style="display:none"></div>
        <div id="queriesMitre" style="display:none"></div>
        <div class="qbar" id="qbar" style="display:none"></div>
      </div>

      <div id="costingView" style="display:none">
        <div class="viewbar">
          <span class="vlabel">Period</span>
          <div class="seg" id="costPeriodToggle">
            <button data-p="day" class="on">Daily</button>
            <button data-p="week">Weekly</button>
            <button data-p="month">Monthly</button>
          </div>
          <label class="costcur"><span class="vlabel">Currency</span>
            <select id="costUnitSel">
              <option value="aic">AIC</option>
              <option value="usd">USD ($)</option>
              <option value="eur">EUR (€)</option>
              <option value="gbp">GBP (£)</option>
              <option value="jpy">JPY (¥)</option>
              <option value="cad">CAD (CA$)</option>
              <option value="aud">AUD (A$)</option>
            </select>
          </label>
          <label class="costcur"><span class="vlabel">Model</span>
            <select id="costModelSel"><option value="__all">All models</option></select>
          </label>
          <span class="cost-rate" id="costRate"></span>
          <span class="cost-scope" id="costScope"></span>
        </div>
        <div id="costKpis" class="cost-kpis"></div>
        <div class="cost-panel">
          <div class="cost-panel-h"><span id="costTrendTitle">Daily AI credit usage</span><span class="cost-sub" id="costTrendSub"></span></div>
          <div id="costTrend"></div>
        </div>
        <div class="cost-panel">
          <div class="cost-panel-h"><span>By skill</span>
            <select id="costSkillMode" class="cost-mode" title="Show total spend or average per run">
              <option value="total">Total</option>
              <option value="avg">Avg/run</option>
            </select>
            <span class="cost-sub" id="costSkillSub">total AIC in view window</span></div>
          <div id="costBySkill"></div>
        </div>
      </div>

      <div id="perceptionView" style="display:none">
        <div class="phead">
          <span class="pcache" id="pCache">Loading Perception cache…</span>
          <a class="btn ghost pguide" id="pGuide" href="https://aka.ms/perceptionOpsGuide" target="_blank" rel="noopener" title="From first alert to verified outcome: how to operationalize Microsoft Perception (opens the Operations Guide)">📖 Operations guide ↗</a>
          <input class="psearch" id="pSearch" placeholder="Search sessions…" />
          <button class="btn ghost" id="pMine" title="Only sessions you started (your initiator id is guessed from sessions your skills indexed on this machine)">👤 Mine</button>
          <button class="btn ghost" id="pPartial" title="Also show sessions that finished but are missing reports or carry coverage warnings">◐ Partial</button>
          <button class="btn ghost" id="pReports" title="Only sessions with a saved report (full session data pulled into reports/perception)">📄 Reports</button>
          <button class="btn ghost pending" id="pPending" style="display:none" title=""></button>
          <button class="btn" id="pSync" title="Fetch new Perception sessions and validate the newest 25 (read-only, no Perception charge)">⟳ Sync</button>
        </div>
        <div id="pBody"></div>
        <div class="selbar" id="pSelBar" style="display:none"></div>
      </div>

      <div id="reportsView" style="display:none">
        <div class="rephead">
          <div class="seg" id="repViewToggle">
            <button data-mode="tree" class="on">🗂 Tree</button>
            <button data-mode="recent">🕒 Recent</button>
          </div>
          <input class="repsearch" id="repSearch" placeholder="Filter reports…" />
          <select class="lookback" id="repTypeSel" title="Filter by file type">
            <option value="all">All types</option>
            <option value="md">📝 Markdown</option>
            <option value="svg">📊 SVG</option>
            <option value="html">🌐 HTML</option>
            <option value="kql">🔎 KQL</option>
          </select>
          <button class="btn ghost" id="repRefresh" title="Re-scan the reports folder">⟳</button>
          <span class="repcount" id="repCount"></span>
        </div>
        <div class="repsplit" id="repSplit">
          <div class="reptree" id="repTree"></div>
          <div class="rep-resize" id="repResize" title="Drag to resize"></div>
          <div class="reppane">
            <div class="reppane-head">
              <span class="rt" id="repTitle">No report selected</span>
              <span class="rp" id="repPath"></span>
              <button class="rbtn" id="repPdf" title="Export this report to PDF" style="display:none">⇩ PDF</button>
              <button class="rbtn" id="repExpand" title="Open full screen" style="display:none">⤢ Full screen</button>
            </div>
            <div class="rep-blank" id="repBlank">
              <span class="em">📄</span>
              <span>Pick a report on the left to preview it here.</span>
            </div>
            <iframe id="repFrame" title="Report preview" style="display:none"></iframe>
          </div>
        </div>
      </div>
    </main>
  </div>

  <footer>
    <label>Quick-launch</label>
    <input id="quick" placeholder="Entity (UPN / IP / hash / device / incident #) or a free-form question…" />
    <select class="lookback" id="quickLookback" title="Lookback window"></select>
    <select class="output" id="quickOutput" title="Output format"></select>
    <button class="btn" id="quickgo">Go →</button>
  </footer>
</div>
<div class="toast" id="toast"></div>

<div class="modal" id="reportModal">
  <div class="modal-box">
    <div class="modal-head">
      <span class="mt" id="reportTitle">Report</span>
      <span class="mp" id="reportPath"></span>
      <span class="spacer"></span>
      <button class="raw" id="reportPdf" title="Export this report to PDF" style="display:none">⇩ PDF</button>
      <button class="raw" id="reportFull" title="Toggle full screen">⤢ Full screen</button>
      <span class="x" id="reportClose" title="Close">×</span>
    </div>
    <iframe id="reportFrame" title="Report preview"></iframe>
  </div>
</div>

<div class="modal" id="composeModal">
  <div class="modal-box compose">
    <div class="modal-head">
      <span class="mt">Review &amp; tailor prompt</span>
      <span class="mp" id="composeSkill"></span>
      <span class="spacer"></span>
      <span class="x" id="composeClose" title="Close">×</span>
    </div>
    <div class="compose-body">
      <p class="compose-hint">This is a starting point — edit it however you like, then send it to chat. Nothing is submitted until you click <b>Send</b>.</p>
      <textarea class="compose-ta" id="composeText" spellcheck="false"></textarea>
      <div class="compose-actions">
        <select class="output" id="composeOutput" title="Output format — 💬 Inline (quick chat summary) or 📄 Markdown (full saved report). Changing this refreshes the prompt."></select>
        <label class="memck" id="memWrap" title="Prepend a directive to review this tenant's context-memory file before investigating">
          <input type="checkbox" id="memChk" /> <span>🧠 Use memory</span>
        </label>
        <span class="grow" id="composeMeta"></span>
        <button class="btn ghost" id="composeCancel">Cancel</button>
        <button class="btn ghost" id="composeCopy">⧉ Copy</button>
        <button class="btn" id="composeSend">▶ Send to chat</button>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="tenantModal">
  <div class="modal-box tenantcfg">
    <div class="modal-head">
      <span class="mt">Tenant configs</span>
      <span class="mp" id="tcFile"></span>
      <span class="spacer"></span>
      <span class="x" id="tcClose" title="Close">×</span>
    </div>
    <div class="tc-body">
      <div class="tc-side">
        <div class="tc-list" id="tcList"></div>
        <div class="tc-new" id="tcNew" style="display:none">
          <div class="row">
            <input type="text" id="tcNewName" placeholder="new tenant name" spellcheck="false" autocomplete="off" />
            <button class="btn" id="tcNewBtn">+ Add</button>
          </div>
          <div class="hint">Creates config.json.&lt;name&gt; from config.json.template</div>
        </div>
      </div>
      <div class="tc-main">
        <div class="tc-status" id="tcStatus"></div>
        <textarea id="tcEditor" class="tc-ta" spellcheck="false" autocomplete="off" wrap="off"></textarea>
        <div class="confirm-actions">
          <span class="grow ph-note" style="margin:0">Local, gitignored files — they can hold API tokens.</span>
          <button class="btn ghost" id="tcRevert">Revert</button>
          <button class="btn ghost" id="tcSaveSwitch">Save &amp; switch</button>
          <button class="btn" id="tcSave">Save</button>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="confirmModal">
  <div class="modal-box confirm">
    <div class="modal-head">
      <span class="mt" id="confirmTitle">Confirm</span>
      <span class="spacer"></span>
      <span class="x" id="confirmClose" title="Close">×</span>
    </div>
    <div class="confirm-body">
      <p id="confirmMsg"></p>
      <div class="confirm-actions">
        <span class="grow"></span>
        <button class="btn ghost" id="confirmCancel">Cancel</button>
        <button class="btn ghost" id="confirmAlt" style="display:none"></button>
        <button class="btn danger" id="confirmOk">Confirm</button>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="apStopModal">
  <div class="modal-box confirm">
    <div class="modal-head">
      <span class="mt">Stop autopilot</span>
      <span class="spacer"></span>
      <span class="x" id="apStopClose" title="Close">×</span>
    </div>
    <div class="confirm-body">
      <p>Why are you stopping here? Recorded against the finding autopilot paused at, so the
      call is auditable and <code>context-memory-review</code> can learn from it. Optional.</p>
      <div class="ap-reasons" id="apReasons">
        <button class="btn ghost" data-r="Not a threat">Not a threat</button>
        <button class="btn ghost" data-r="Already handled elsewhere">Handled elsewhere</button>
        <button class="btn ghost" data-r="Needs manual investigation">Needs manual work</button>
      </div>
      <input type="text" id="apReasonInput" class="memfile-input" spellcheck="false" autocomplete="off" placeholder="or type a reason…" />
      <div class="confirm-actions">
        <span class="grow"></span>
        <button class="btn ghost" id="apStopCancel">Cancel</button>
        <button class="btn danger" id="apStopOk">Stop autopilot</button>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="apStartModal">
  <div class="modal-box confirm">
    <div class="modal-head">
      <span class="mt">Arm autopilot</span>
      <span class="spacer"></span>
      <span class="x" id="apStartClose" title="Close">×</span>
    </div>
    <div class="confirm-body">
      <p id="apStartMsg"></p>
      <p class="ap-lead" id="apStartLead"></p>
      <div class="confirm-actions">
        <span class="grow"></span>
        <button class="btn ghost" id="apStartWait">Wait for the next finding</button>
        <button class="btn" id="apStartNow">Start from the board</button>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="memFileModal">
  <div class="modal-box confirm settings">
    <div class="modal-head">
      <span class="mt">Settings</span>
      <span class="spacer"></span>
      <span class="x" id="memFileClose" title="Close">×</span>
    </div>
    <div class="stabs">
      <button class="stab on" data-st="mem">🧠 Memory</button>
      <button class="stab" data-st="post">⬇ Record</button>
      <button class="stab" data-st="compact">🗜 Compact prompt</button>
      <button class="stab" data-st="auto">🛰️ Autopilot</button>
    </div>
    <div class="confirm-body">
      <div class="spane on" id="spane-mem">
        <p class="sgroup">Context file</p>
        <p>Names your tenant context-memory file under <code>.copilot/memories/repo/</code> — the notes an
        investigation should check before it judges anything. Saved to <code>config.json</code>, so it survives a
        tenant switch and needs no manual editing.</p>
        <input type="text" id="memFileInput" class="memfile-input" spellcheck="false" autocomplete="off" placeholder="tenant-context.md" />
        <p class="sgroup split">Prefix prompt</p>
        <p>How the agent is told to use that file. Added <b>in front of</b> every launch, but only while the 🧠
        <b>Use memory</b> toggle in the launch box is ticked. Its job is to make the agent read your tenant context
        <em>before</em> forming a verdict, so known-good IPs, automation fingerprints and documented false positives
        don't come back as findings.</p>
        <textarea id="preTa" class="prompt-ta" spellcheck="false"></textarea>
        <p class="ph-note"><code>{file}</code> is replaced with the filename above.
        Leave this empty to send launches with no memory preamble at all.</p>
      </div>
      <div class="spane" id="spane-post">
        <p class="sgroup">Where findings are stored</p>
        <label class="memck" style="margin:0 0 8px" title="Keep a separate findings ledger per tenant (config.json tenant_id)">
          <input type="checkbox" id="tenantSepChk" /> Separate findings by tenant
        </label>
        <p class="ph-note" style="margin:0 0 10px">Off: one shared ledger. On: each tenant gets its own findings and archives, and the
        Findings tab follows whichever tenant is active — including when <code>config.json</code> is changed outside the canvas.
        A run files its findings under the tenant it <em>started</em> in, even if you switch before it finishes. Use the scope
        picker on the Findings tab to see <b>All tenants</b>. Cost history stays shared.</p>
        <div id="legacyBox" class="ph-note" style="display:none; margin:0 0 4px; padding:10px 12px; border:1px solid var(--border); border-radius:8px">
          <span id="legacyMsg"></span>
          <div style="margin-top:8px"><button class="btn ghost" id="legacyAssign">Assign to active tenant</button></div>
        </div>
        <p class="sgroup split">Record prompt</p>
        <p>Added <b>after</b> every launch, below a <code>---</code> separator. This is what brings results back into
        the Findings tab instead of leaving them in chat — with no directive, an investigation still runs but
        Mission Control records nothing for it.</p>
        <textarea id="postTa" class="prompt-ta" spellcheck="false"></textarea>
        <p class="ph-note">Keep the <code>record_finding</code> call. Ask only for what the model must judge —
        skill, report paths and cost are filled in automatically, and an unknown severity is coerced to
        <code>info</code>. Leave this empty to stop recording findings.</p>
      </div>
      <div class="spane" id="spane-compact">
        <p>The whole prompt sent by <b>🧠 Compact</b> on the Findings tab. It asks the agent to fold accumulated
        findings into your tenant memory file as a <em>propose-only</em> review — nothing is written or committed
        for you. This one is a complete prompt, not a wrapper, so it is sent on its own.</p>
        <textarea id="compactTa" class="prompt-ta" spellcheck="false"></textarea>
        <p class="ph-note">Placeholders: <code>{file}</code> memory filename ·
        <code>{scope}</code> the date-window sentence (empty for <em>all time</em>) ·
        <code>{inRange}</code> findings in the window · <code>{total}</code> findings overall ·
        <code>{window}</code> the window label. Blank lines left by an empty <code>{scope}</code> are collapsed.
        Leave this empty to disable the Compact button.</p>
      </div>
      <div class="spane" id="spane-auto">
        <p>Autopilot clicks the top follow-up on each recorded finding for you, one hop at a time, until a
        governor trips. The judgement already happened when the agent wrote that recommendation — this just
        stops you having to press the button. It <b>always pauses on a <code>critical</code> finding</b> and waits
        for your approval, and it never runs a fleet.</p>
        <div class="ap-set">
          <label for="apRuns">Max runs</label>
          <input type="number" id="apRuns" min="1" max="25" />
          <label for="apAic">Max AIC</label>
          <input type="number" id="apAic" min="50" max="20000" step="50" />
          <label for="apDepth">Max chain depth</label>
          <input type="number" id="apDepth" min="1" max="6" />
          <label for="apSev">Chase findings ≥</label>
          <select id="apSev">
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
            <option value="info">info</option>
          </select>
          <label for="apOut">Report output</label>
          <select id="apOut"></select>
        </div>
        <p class="ph-note">Whichever limit trips first wins. At the ~150 AIC a run typically costs, the run cap is
        the dial you'll actually feel and the budget is a backstop (1 AIC ≈ $0.01). Hard ceilings of 25 runs /
        20,000 AIC / depth 6 apply regardless. Resuming after a <em>budget</em> or <em>runs</em> pause starts a
        fresh allowance. <em>Report output</em> applies to runs autopilot launches itself. Inline is the default
        because Markdown costs materially more per run — the same budget buys noticeably fewer investigations.
        Switch to Markdown when you want a saved report linked from each finding and are willing to trade hops
        for it.</p>
      </div>
      <div class="confirm-actions">
        <span class="grow" id="memFileMeta"></span>
        <button class="lnk" id="promptReset">Reset prompt</button>
        <button class="btn ghost" id="memFileCancel">Cancel</button>
        <button class="btn" id="memFileSave">Save</button>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="pruneModal">
  <div class="modal-box confirm">
    <div class="modal-head">
      <span class="mt">Archive or delete findings</span>
      <span class="spacer"></span>
      <span class="x" id="pruneClose" title="Close">×</span>
    </div>
    <div class="confirm-body">
      <p class="prune-lbl">Select findings older than</p>
      <select class="lookback prune-age" id="pruneAge" title="Age threshold">
        <option value="0">Any age (all)</option>
        <option value="1">1 day</option>
        <option value="3">3 days</option>
        <option value="7">7 days</option>
        <option value="30">30 days</option>
        <option value="90">90 days</option>
      </select>
      <p class="prune-lbl">…that match severity <span class="prune-hint">(click to toggle)</span></p>
      <div class="prune-sevs" id="pruneSevs"></div>
      <p class="prune-preview" id="prunePreview"></p>
      <p class="prune-help"><b>🗄️ Archive</b> saves them to a timestamped file you can browse later, then removes them from the live view. <b>🗑️ Delete</b> removes them permanently.</p>
      <div class="confirm-actions">
        <span class="grow"></span>
        <button class="btn ghost" id="pruneCancel">Cancel</button>
        <button class="btn danger" id="pruneOk" title="Permanently delete the matching findings — cannot be undone">🗑️ Delete</button>
        <button class="btn" id="pruneArchive" title="Save matching findings to a timestamped archive file, then remove them from the live view">🗄️ Archive</button>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="compactModal">
  <div class="modal-box confirm">
    <div class="modal-head">
      <span class="mt">🧠 Compact findings to memory</span>
      <span class="spacer"></span>
      <span class="x" id="compactClose" title="Close">×</span>
    </div>
    <div class="confirm-body">
      <p class="prune-lbl">Date range to review</p>
      <select class="lookback prune-age" id="compactRange" title="Scope the compaction to findings recorded in this window">
        <option value="all">All time</option>
        <option value="1">Last 1 day</option>
        <option value="7">Last 7 days</option>
        <option value="30">Last 30 days</option>
        <option value="custom">Custom range…</option>
      </select>
      <div class="date-row" id="compactCustom" style="display:none">
        <label class="date-field">From <input type="date" id="compactFrom" class="date-input" /></label>
        <label class="date-field">To <input type="date" id="compactTo" class="date-input" /></label>
      </div>
      <p class="prune-preview" id="compactPreview"></p>
      <p class="prune-help">Runs the <b>context-memory-review</b> skill as a propose-only review. The chosen window is embedded in the prompt so the review focuses on findings (and reports) from that period. Nothing is written or committed automatically.</p>
      <div class="confirm-actions">
        <span class="grow"></span>
        <button class="btn ghost" id="compactCancel">Cancel</button>
        <button class="btn" id="compactOk" title="Compose a tailored context-memory-review prompt for the selected window">🧠 Compact</button>
      </div>
    </div>
  </div>
</div>

<script>
// ---- Durable preferences ----
// This server binds to port 0, so the canvas origin (and therefore its
// localStorage) changes on every extension load. Settings are persisted
// server-side and inlined here; we seed localStorage from them before any
// module-level init reads it, then mirror later writes back to disk. Every
// existing localStorage call site keeps working unchanged.
(function () {
  var seed = ${JSON.stringify(prefs || {})};
  var ls;
  try { ls = window.localStorage; } catch (e) { return; }
  if (!ls) return;
  var nativeSet = ls.setItem.bind(ls);
  var nativeRemove = ls.removeItem.bind(ls);
  try {
    for (var k in seed) {
      if (Object.prototype.hasOwnProperty.call(seed, k)) nativeSet(k, seed[k]);
    }
  } catch (e) {}

  // Coalesce bursts (dragging the rail width fires continuously).
  var pending = null, timer = null;
  function flush() {
    timer = null;
    var patch = pending; pending = null;
    if (!patch) return;
    fetch("/api/prefs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ patch: patch })
    }).catch(function () {});
  }
  function queue(key, value) {
    if (typeof key !== "string" || key.indexOf("mc.") !== 0) return;
    if (!pending) pending = {};
    pending[key] = value;
    if (timer) clearTimeout(timer);
    timer = setTimeout(flush, 400);
  }
  ls.setItem = function (key, value) {
    nativeSet(key, value);
    queue(String(key), String(value));
  };
  ls.removeItem = function (key) {
    nativeRemove(key);
    queue(String(key), null);
  };
  // Don't lose a pref that was changed moments before the panel closed.
  window.addEventListener("pagehide", function () {
    if (!pending) return;
    try {
      var blob = new Blob([JSON.stringify({ patch: pending })], { type: "application/json" });
      navigator.sendBeacon("/api/prefs", blob);
      pending = null;
    } catch (e) {}
  });
})();
const ICONS = ${JSON.stringify(domainIconsForClient())};
// The three editable prompts (Settings). memory/record/compact are what is in
// force now; the Default copies back the Reset button. Defaults live in
// prefs.mjs so the editor, this compose preview and the server-side send agree.
const PROMPTS = ${JSON.stringify({
        memory: memoryPromptTemplate(prefs),
        record: recordPromptTemplate(prefs),
        compact: compactPromptTemplate(prefs),
        memoryDefault: DEFAULT_MEMORY_PROMPT,
        recordDefault: DEFAULT_RECORD_PROMPT,
        compactDefault: DEFAULT_COMPACT_PROMPT,
    })};
let DATA = { skills: [], domains: [], queries: [], tenant: {} };
let activeDomains = new Set();
let searchTerm = "";

// ---- Favorites (localStorage-backed) ----
// Skills keyed by name, queries by repo-relative path. favOnly is the sidebar
// filter toggle. Toggling re-renders the sidebar (fav counts) plus the affected
// grid so a de-favorited item drops out immediately when the filter is active.
let favSkills = new Set();
let favQueries = new Set();
let favOnly = false;
try { favSkills = new Set(JSON.parse(localStorage.getItem("mc.fav.skills") || "[]")); } catch (e) {}
try { favQueries = new Set(JSON.parse(localStorage.getItem("mc.fav.queries") || "[]")); } catch (e) {}
function saveFavs() {
  try {
    localStorage.setItem("mc.fav.skills", JSON.stringify([...favSkills]));
    localStorage.setItem("mc.fav.queries", JSON.stringify([...favQueries]));
  } catch (e) {}
}
function toggleFavSkill(name) {
  if (favSkills.has(name)) favSkills.delete(name); else favSkills.add(name);
  saveFavs(); renderDomains(); renderGrid();
}
function toggleFavQuery(path) {
  if (favQueries.has(path)) favQueries.delete(path); else favQueries.add(path);
  saveFavs(); renderDomains(); renderQueries();
}

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.classList.add("show");
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("show"), 2600);
}

function skillIcon(s) { return ICONS[s.domains[0]] || "🧰"; }
// Cards and list rows show the Defender portal's own description for a skill that wraps a playbook, so
// the two read the same; the skill's launch prompt stays available as the tooltip.
function skillDesc(s) {
  if (s.portal && s.portal.desc) return s.portal.desc;
  return (s.prompt || "Utility skill — click to launch.").replace(/\\{entity\\}/g, "<target>");
}
function skillPromptTip(s) {
  return s.portal && s.prompt ? "Skill prompt: " + s.prompt.replace(/\\{entity\\}/g, "<target>") : "";
}

// Lookback <option> markup from the single source of truth (DATA.lookbackOptions).
function lookbackOptionsHTML() {
  const opts = (DATA && DATA.lookbackOptions) || [{ value: "", label: "Default" }];
  return opts.map(o => '<option value="' + o.value + '">' + o.label + '</option>').join("");
}
function fillLookback(el) { if (el) el.innerHTML = lookbackOptionsHTML(); }

// Output-mode <option> markup from the single source of truth (DATA.outputModes).
// DATA.defaultOutput decides which one is preselected; the list order is left
// alone so the dropdown still reads cheap-to-rich.
function outputOptionsHTML() {
  const opts = (DATA && DATA.outputModes) || [{ value: "inline", label: "💬 Inline" }];
  const def = (DATA && DATA.defaultOutput) || "inline";
  return opts.map(o => '<option value="' + o.value + '"' + (o.value === def ? " selected" : "") + ">" + o.label + "</option>").join("");
}
function fillOutput(el) { if (el) el.innerHTML = outputOptionsHTML(); }

async function load() {
  const res = await fetch("/api/data");
  DATA = await res.json();
  renderTenantSel();
  const err = document.getElementById("errbanner");
  err.innerHTML = DATA.error ? '<div class="banner">⚠️ ' + DATA.error + '</div>' : "";
  document.getElementById("feature").style.display = DATA.skills.some(s => s.name === "threat-pulse") ? "flex" : "none";
  fillLookback(document.getElementById("tpLookback"));
  fillLookback(document.getElementById("quickLookback"));
  fillOutput(document.getElementById("tpOutput"));
  fillOutput(document.getElementById("quickOutput"));
  fillOutput(document.getElementById("composeOutput"));
  renderDomains();
  renderRecent(DATA.recent || []);
  renderGrid();
  document.getElementById("queryCount").textContent = (DATA.queries || []).length;
  renderQueries();
  // loadFindings() races this fetch and usually syncs the memory buttons while
  // DATA.tenant is still empty; its unchanged-payload guard then never re-syncs.
  syncCompactBtn();
}

function renderDomains() {
  const host = document.getElementById("domains");
  host.innerHTML = "";
  for (const d of DATA.domains) {
    const el = document.createElement("div");
    el.className = "domain" + (activeDomains.has(d.id) ? " on" : "");
    el.innerHTML = '<span class="ic">' + d.icon + '</span><span class="nm">' + d.id + '</span>';
    el.onclick = () => { activeDomains.has(d.id) ? activeDomains.delete(d.id) : activeDomains.add(d.id); renderDomains(); renderGrid(); renderQueries(); };
    host.appendChild(el);
  }
  // Favorites filter row — sits under the domain list, toggles favOnly.
  const fav = document.createElement("div");
  fav.className = "domain fav-row" + (favOnly ? " on" : "");
  fav.innerHTML = '<span class="ic">⭐</span><span class="nm">Favorites</span>';
  fav.title = "Show only favorited skills & queries";
  fav.onclick = () => { favOnly = !favOnly; renderDomains(); renderGrid(); renderQueries(); };
  host.appendChild(fav);
}

function renderRecent(recent) {
  const host = document.getElementById("recent");
  if (!recent.length) { host.innerHTML = '<div class="empty">Nothing launched yet.</div>'; return; }
  host.innerHTML = "";
  for (const r of recent) {
    const el = document.createElement("div");
    el.className = "item";
    el.textContent = "• " + r.name + "  (" + r.ago + ")";
    el.title = "Re-launch " + r.name;
    el.onclick = () => run(r.name, r.entity || "");
    host.appendChild(el);
  }
}

function visibleSkills() {
  return DATA.skills.filter(s => {
    if (favOnly && !favSkills.has(s.name)) return false;
    if (activeDomains.size && !s.domains.some(d => activeDomains.has(d))) return false;
    if (searchTerm && !(s.name + " " + (s.prompt || "")).toLowerCase().includes(searchTerm)) return false;
    return true;
  });
}

// Perception bills separately (USD per agent outcome) from the Copilot AI credits
// shown by .cavg, so it gets its own badge; data comes from manifest.mjs.
function perceptionRange(p) {
  // Perception prices are USD; convert through the same AIC/currency path as the Copilot badges.
  const f = usd => {
    if (!(usd > 0)) { const cur = costCur(); return cur ? cur.symbol + "0" : "0"; }
    return fmtCostFine(usd / USD_PER_AIC);
  };
  return p.high > p.low ? f(p.low) + "\u2013" + f(p.high) : f(p.low);
}
function perceptionBadge(s, compact) {
  const p = s && s.perceptionCost;
  if (!p) return '';
  const range = perceptionRange(p);
  // Compact (list view): the range only, so it fits the cost column; the note moves into the tooltip.
  const text = (p.approx ? "~" : "") + range + (costUnit === "aic" ? " AIC" : "") + (compact ? "" : " \u00b7 " + p.note);
  return '<span class="cper" title="' + esc((compact ? p.note[0].toUpperCase() + p.note.slice(1) + ". " : "") + p.tip) + '"><span class="pico"></span> ' + esc(text) + '</span>';
}

// ── Collapsible skill groups ────────────────────────────────────────────────
// Skills carry an optional "group" from the server. A group renders as ONE card / ONE row that
// expands to its members. Open state is saved per group and shared by the card and list views;
// toggling flips classes on the existing DOM (so the CSS transitions run) instead of re-rendering,
// and a full re-render builds the final state directly (no animation replay on a poll).
const SKILL_GROUPS = {
  perception: {
    icon: '<span class="pico"></span>', title: "Perception skills",
    blurb: "Microsoft Perception playbooks through the Perception MCP. Reusing a finished session is free; a new run is billed by Perception and always asks first.",
    strip: "perception-",
  },
};
let groupOpen = {};
try { groupOpen = JSON.parse(localStorage.getItem("mc.groups") || "{}") || {}; } catch (e) { groupOpen = {}; }
function saveGroupOpen() { try { localStorage.setItem("mc.groups", JSON.stringify(groupOpen)); } catch (e) {} }
function skillGroupId(s) { return s && s.group && SKILL_GROUPS[s.group] ? s.group : null; }
// While a search, domain filter or Favorites narrows the list, a group with matches is shown open
// (without touching the saved state) so the matching members are visible, not hidden behind a header.
function groupFiltering() { return !!(searchTerm || activeDomains.size || favOnly); }
function groupIsOpen(id) { return groupFiltering() || !!groupOpen[id]; }
function groupTotal(id) { return DATA.skills.filter(s => s.group === id).length; }
function groupCountText(id, n) { const t = groupTotal(id); return n < t ? n + " of " + t : String(n); }
function groupCostBadge(members, short) {
  const ps = members.filter(s => s.perceptionCost);
  if (!ps.length) return "";
  const tip = ps.map(s => s.name.replace(/^perception-/, "") + ": " + (s.perceptionCost.high > 0 ? perceptionRange(s.perceptionCost) : "no Perception charge") + " \u00b7 " + s.perceptionCost.note).join("\\n");
  return '<span class="cper" title="' + esc("Reusing a session is free; a new run is billed by Perception (separate from the Copilot AI credits) and needs an explicit yes.\\n" + tip) + '"><span class="pico"></span> ' + (short ? "reuse free" : "reuse free \u00b7 new runs opt-in") + '</span>';
}
function toggleGroup(id) {
  if (groupFiltering()) return;
  const open = !groupOpen[id];
  groupOpen[id] = open; saveGroupOpen();
  document.querySelectorAll('[data-group="' + id + '"]').forEach(el => {
    el.classList.toggle("open", open);
    if (el.hasAttribute("aria-expanded")) el.setAttribute("aria-expanded", open ? "true" : "false");
    if (el.classList.contains("gdrawer") || el.classList.contains("grp-child")) el.inert = !open;
    const lab = el.querySelector(".gtoggle");
    if (lab) lab.textContent = open ? "Collapse" : "Expand";
  });
}
function wireGroupHeader(el, id) {
  el.addEventListener("click", () => toggleGroup(id));
  el.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleGroup(id); } });
}

function buildSkillCard(s, avgMap) {
    const card = document.createElement("div");
    card.className = "card";
    const chips = s.domains.map(d => '<span class="chip">' + (ICONS[d] || "") + ' ' + d + '</span>').join("");
    const ca = avgMap.get(s.name);
    const avgHtml = ca
      ? '<span class="cavg" title="' + esc("Avg " + fmtCost(ca.avg) + " " + costUnitLabel() + " / run \u00b7 " + ca.n + " run" + (ca.n === 1 ? "" : "s") + " recorded") + '">\u26A1 <b>' + fmtCostFine(ca.avg) + '</b> ' + esc(costUnitLabel()) + '/run</span>'
      : '';
    const fleetHtml = s.fleet
      ? '<label class="fleetck"><input type="checkbox" class="fleetbox" /> 🌐 Fleet-wide (' + s.fleet.label + ')</label>'
      : '';
    card.innerHTML =
      '<div class="top"><span class="ic">' + skillIcon(s) + '</span><span class="nm"' + (s.portal ? ' title="' + esc("Defender portal playbook: " + s.portal.playbook + " \u2014 " + s.portal.desc) + '"' : '') + '>' + s.name + '</span>' + ((avgHtml || perceptionBadge(s)) ? '<span class="cellcost cardcost">' + avgHtml + perceptionBadge(s) + '</span>' : '') +
      '<button class="fav-btn' + (favSkills.has(s.name) ? " on" : "") + '" title="Toggle favorite">⭐</button></div>' +
      '<div class="desc"' + (skillPromptTip(s) ? ' title="' + esc(skillPromptTip(s)) + '"' : '') + '>' + skillDesc(s) + '</div>' +
      '<div class="chips">' + chips + '</div>' +
      fleetHtml +
      '<input class="entity" placeholder="' + esc(s.entityHint || (s.hasEntity ? "entity (UPN / IP / device / #)…" : "optional target…")) + '" />' +
      '<div class="row skrow"><select class="lookback" title="Lookback window">' + lookbackOptionsHTML() + '</select>' +
      '<select class="output" title="Output format">' + outputOptionsHTML() + '</select>' +
      (s.path ? '<button class="btn ghost open" title="Open SKILL.md">📄</button>' : '') +
      '<button class="btn run">▶ Run</button>' +
      '<span class="status"></span></div>';
    const entity = card.querySelector(".entity");
    const lookback = card.querySelector(".lookback");
    const output = card.querySelector(".output");
    const runBtn = card.querySelector(".run");
    const openBtn = card.querySelector(".open");
    if (openBtn) openBtn.onclick = () => openReport(s.path, s.name);
    card.querySelector(".fav-btn").onclick = (e) => { e.stopPropagation(); toggleFavSkill(s.name); };
    const fleetBox = card.querySelector(".fleetbox");
    if (s.hasEntity) entity.classList.add("show");
    if (fleetBox) {
      // Fleet-wide overrides the per-entity target: disable + clear the entity
      // input so it's clear the sweep covers everything, and drop the "entity
      // required" gate on Run.
      fleetBox.onchange = () => {
        const on = fleetBox.checked;
        fleetBox.closest(".fleetck").classList.toggle("on", on);
        entity.disabled = on;
        entity.classList.toggle("dim", on);
        if (on) entity.value = "";
        entity.placeholder = on ? "Fleet-wide — " + s.fleet.label : (s.entityHint || "entity (UPN / IP / device / #)…");
      };
    }
    runBtn.onclick = () => {
      const fleet = !!(fleetBox && fleetBox.checked);
      if (s.hasEntity && !fleet && !entity.value.trim()) { entity.classList.add("show"); entity.focus(); toast("Enter an entity, or check Fleet-wide"); return; }
      run(s.name, entity.value.trim(), "", lookback.value, fleet, output.value);
    };
    return card;
}

function renderSkillCards() {
  const grid = document.getElementById("grid");
  grid.innerHTML = "";
  const skills = visibleSkills().filter(s => s.name !== "threat-pulse");
  const avgMap = skillCostAvg();
  for (const s of skills) if (!skillGroupId(s)) grid.appendChild(buildSkillCard(s, avgMap));
  // Groups come last: a full-width drawer in the middle of an auto-fill grid would leave blank cells.
  for (const gid of Object.keys(SKILL_GROUPS)) {
    const members = skills.filter(s => skillGroupId(s) === gid);
    if (!members.length) continue;
    const g = SKILL_GROUPS[gid];
    const open = groupIsOpen(gid), forced = groupFiltering();
    const head = document.createElement("div");
    head.className = "card gcard" + (open ? " open" : "") + (forced ? " forced" : "");
    head.dataset.group = gid;
    head.setAttribute("role", "button");
    head.tabIndex = 0;
    head.setAttribute("aria-expanded", open ? "true" : "false");
    head.setAttribute("aria-controls", "gd-" + gid);
    head.title = forced ? "Expanded while a search or filter is active" : "Show or hide the " + g.title.toLowerCase();
    const names = members.map(s => '<span class="chip">' + esc(s.name.replace(g.strip || "", "")) + '</span>').join("");
    const cost = groupCostBadge(members);
    head.innerHTML =
      '<div class="top"><span class="ic">' + g.icon + '</span><span class="nm">' + esc(g.title) + '</span>' +
      '<span class="gcount">' + esc(groupCountText(gid, members.length)) + '</span><span class="gchev">\u25B8</span></div>' +
      '<div class="desc">' + esc(g.blurb) + '</div>' +
      '<div class="gnames">' + names + '</div>' + (cost ? '<div>' + cost + '</div>' : '');
    wireGroupHeader(head, gid);
    const drawer = document.createElement("div");
    drawer.className = "gdrawer" + (open ? " open" : "");
    drawer.id = "gd-" + gid;
    drawer.dataset.group = gid;
    drawer.inert = !open;
    const inner = document.createElement("div");
    inner.className = "gdin";
    const sub = document.createElement("div");
    sub.className = "grid gsub";
    members.forEach((s, i) => { const c = buildSkillCard(s, avgMap); c.style.setProperty("--i", Math.min(i, 8)); sub.appendChild(c); });
    inner.appendChild(sub);
    drawer.appendChild(inner);
    grid.appendChild(head);
    grid.appendChild(drawer);
  }
  if (!skills.length) grid.innerHTML = '<div style="color:var(--muted)">No skills match the current filter.</div>';
}

// Clicking Run no longer submits immediately — it composes the prompt and opens
// an editable preview so the analyst can tailor it first. The SDK has no way to
// write the host chat composer without submitting a turn, so the "tailor before
// send" step lives here in the canvas; Send is what actually injects the turn.
let PENDING = null;
async function run(name, entity, prompt, lookback, fleet, output, fromQuick) {
  try {
    const res = await fetch("/api/compose", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skill: name || "", entity: entity || "", prompt: prompt || "", lookback: lookback || "", fleet: fleet === true, output: output || "" }),
    });
    const j = await res.json();
    if (j.ok) openCompose(j.skill, j.entity || "", j.prompt, false, fromQuick === true);
    else toast("⚠️ " + (j.error || "could not compose prompt"));
  } catch (e) { toast("⚠️ " + e.message); }
}

let SUPPRESS_MEM = false; // when true, the memory directive/toggle is hidden for this compose
function openCompose(skill, entity, promptText, noMem, fromQuick) {
  // fromQuick rides along on PENDING so sendCompose can empty the quick-launch
  // box after a successful send — and only then. Clearing on the Go click would
  // lose the analyst's text if compose failed or they cancelled the preview.
  PENDING = { skill, entity, fromQuick: fromQuick === true };
  SUPPRESS_MEM = !!noMem;
  document.getElementById("composeSkill").textContent = skill + (entity ? " · " + entity : "");
  const ta = document.getElementById("composeText");
  ta.value = promptText || "";
  document.getElementById("composeMeta").textContent = "";
  var outSel = document.getElementById("composeOutput");
  if (outSel) {
    // A prompt launched with an explicit output directive (e.g. a card run) wins;
    // otherwise fall back to the analyst's last-used preference.
    var det = detectOutput(ta.value);
    outSel.value = det !== "inline" ? det : outputPref();
  }
  syncMemUI();
  applyMem();
  applyOutput();
  document.getElementById("composeModal").classList.add("on");
  setTimeout(() => { ta.focus(); ta.setSelectionRange(ta.value.length, ta.value.length); }, 30);
}
function closeCompose() {
  document.getElementById("composeModal").classList.remove("on");
  PENDING = null;
}
async function sendCompose() {
  if (!PENDING) return;
  const text = document.getElementById("composeText").value.trim();
  if (!text) { toast("Prompt is empty"); return; }
  const { skill, entity } = PENDING;
  const cameFromQuick = PENDING.fromQuick === true;
  const onSent = PENDING.onSent; // e.g. clears the Perception tab selection once a bulk pull is on its way
  toast("Sending " + skill + "…");
  try {
    // Send the (possibly edited) text verbatim; lookback is already embedded.
    const res = await fetch("/api/run", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skill, entity: entity || "", prompt: text, lookback: "" }),
    });
    const j = await res.json();
    if (j.ok) {
      // A queued launch has NOT been sent yet — Mission Control is holding the
      // prompt and will dispatch it when the running investigation closes. Say
      // so plainly, otherwise "sent to chat" would be a lie and the analyst
      // would go looking for it in the transcript.
      if (j.queued) toast("⏳ " + skill + " queued (#" + (j.position || 1) + ") — starts when the current run ends");
      else toast("▶ " + skill + " sent to chat");
      renderRecent(j.recent || []);
      // Only wipe the quick-launch box once the prompt is actually on its way.
      if (cameFromQuick) {
        const q = document.getElementById("quick");
        if (q) q.value = "";
      }
      if (typeof onSent === "function") { try { onSent(); } catch (e) {} }
      closeCompose();
      // Every launch path (skill card, query card, quick-launch, findings
      // follow-up) funnels through here, so jumping to Findings once the
      // prompt is away puts the analyst on the live status strip that is
      // about to pick the run up, without them having to switch tabs.
      switchView("findings");
      const main = document.querySelector(".main");
      if (main) main.scrollTop = 0;
    }
    else toast("⚠️ " + (j.error || "launch failed"));
  } catch (e) { toast("⚠️ " + e.message); }
}
document.getElementById("composeSend").onclick = sendCompose;
document.getElementById("composeCancel").onclick = closeCompose;
document.getElementById("composeClose").onclick = closeCompose;
document.getElementById("composeCopy").onclick = async () => {
  const text = document.getElementById("composeText").value;
  try { await navigator.clipboard.writeText(text); document.getElementById("composeMeta").textContent = "Copied to clipboard"; }
  catch { toast("⚠️ Copy failed"); }
};
// Close a modal on backdrop click only when the mousedown ALSO started on the
// backdrop — prevents a resize drag that starts inside the box and releases on
// the overlay from being treated as an outside click.
function bindBackdropClose(modalId, closeFn) {
  var el = document.getElementById(modalId);
  if (!el) return;
  var downOnSelf = false;
  el.addEventListener("mousedown", function (e) { downOnSelf = (e.target === el); });
  el.addEventListener("click", function (e) { var ok = (e.target === el && downOnSelf); downOnSelf = false; if (ok) closeFn(); });
}
bindBackdropClose("composeModal", closeCompose);
document.getElementById("composeText").addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") { e.preventDefault(); sendCompose(); }
});

// --- Memory directive (Use memory checkbox) ---
function memFile() { return (DATA.tenant && DATA.tenant.memoryFile) ? DATA.tenant.memoryFile : ""; }
function memConfigured() { return !!(DATA.tenant && DATA.tenant.memoryFileConfigured); }
function memEnabled() { try { return localStorage.getItem("mc.useMemory") !== "0"; } catch (e) { return true; } }
// The preamble in force, with {file} resolved. Empty when the analyst cleared
// the template in Settings, which disables the memory prefix entirely.
function memBlock(file) {
  var t = (PROMPTS.memory || "").trim();
  if (!t) return "";
  return t.split("{file}").join(file);
}
// Remembers the block we last prepended so a template edited in Settings while
// the compose box is open can still be removed cleanly.
var LAST_MEM_BLOCK = "";
// Strip any previously applied preamble: the block in force, the last one we
// applied, the marker form, and the original built-in wording (which may still
// be sitting in a compose box from before the template became editable).
function stripMemBlock(v) {
  [memBlock(memFile()), LAST_MEM_BLOCK].forEach(function (b) {
    if (b && v.indexOf(b) === 0) v = v.slice(b.length);
  });
  return v
    .replace(/<!-- use-memory -->[\\s\\S]*?<!-- \\/use-memory -->\\n*/g, "")
    .replace(/^🧠 Before investigating[\\s\\S]*?documented pattern\\.\\n*/, "")
    .replace(/^\\s+/, "");
}
function applyMem() {
  var ta = document.getElementById("composeText");
  if (!ta) return;
  var stripped = stripMemBlock(ta.value);
  var chk = document.getElementById("memChk");
  var block = memBlock(memFile());
  if (chk && chk.checked && block && !SUPPRESS_MEM) {
    LAST_MEM_BLOCK = block;
    ta.value = block + "\\n\\n" + stripped;
  } else ta.value = stripped;
}
function syncMemUI() {
  var wrap = document.getElementById("memWrap");
  var chk = document.getElementById("memChk");
  if (!wrap || !chk) return;
  if (SUPPRESS_MEM) { wrap.style.display = "none"; chk.checked = false; return; }
  wrap.style.display = "";
  // Needs both a filename and a non-empty preamble template — clearing the
  // template in Settings is an explicit "don't use memory" and should read as
  // unavailable here rather than silently doing nothing on launch.
  var hasTpl = !!(PROMPTS.memory || "").trim();
  var has = !!memFile() && hasTpl;
  wrap.classList.toggle("disabled", !has);
  chk.disabled = !has;
  chk.checked = has && memEnabled();
  wrap.title = has
    ? ("Prepend a directive to review " + memFile() + " before investigating" + (memConfigured() ? "" : " (default name — click ⚙ to set)"))
    : (hasTpl ? "Set a memory file (⚙ → Memory) to enable" : "Prefix prompt is empty (⚙ → Memory) — memory preamble disabled");
}
document.getElementById("memChk").addEventListener("change", function () {
  try { localStorage.setItem("mc.useMemory", this.checked ? "1" : "0"); } catch (e) {}
  applyMem();
  document.getElementById("composeText").focus();
});

// --- Output mode (Inline / Markdown) inside the compose modal ---
// The output directive is a phrase appended to the end of the prompt with an
// em-dash separator (mirrors composePrompt/composeFor server-side). Toggling the
// dropdown strips any existing output phrase and re-appends the chosen one, so the
// analyst can flip a recommended follow-up between a quick inline answer and a full
// saved Markdown report without losing their edits.
function outPhraseForVal(val) {
  var modes = (DATA && DATA.outputModes) || [];
  var m = modes.find(function (o) { return o.value === val; });
  return (m && m.phrase) ? m.phrase : "";
}
// Last-used output mode, persisted so the compose modal reopens on the analyst's
// preferred format (Inline by default). A launch that bakes in its own directive
// still overrides this for that compose (see openCompose).
function outputPref() {
  try { return localStorage.getItem("mc.outputMode") || "inline"; } catch (e) { return "inline"; }
}
function detectOutput(text) {
  var modes = (DATA && DATA.outputModes) || [];
  for (var i = 0; i < modes.length; i++) {
    if (modes[i].phrase && text.indexOf(" \\u2014 " + modes[i].phrase) !== -1) return modes[i].value;
  }
  return "inline";
}
function applyOutput() {
  var ta = document.getElementById("composeText");
  var sel = document.getElementById("composeOutput");
  if (!ta || !sel) return;
  var text = ta.value;
  var modes = (DATA && DATA.outputModes) || [];
  modes.forEach(function (o) {
    if (!o.phrase) return;
    var needle = " \\u2014 " + o.phrase;
    var idx = text.indexOf(needle);
    while (idx !== -1) { text = text.slice(0, idx) + text.slice(idx + needle.length); idx = text.indexOf(needle); }
  });
  text = text.replace(/\\s+$/, "");
  var phrase = outPhraseForVal(sel.value);
  if (phrase) text = text + " \\u2014 " + phrase;
  ta.value = text;
}
document.getElementById("composeOutput").addEventListener("change", function () {
  try { localStorage.setItem("mc.outputMode", this.value); } catch (e) {}
  applyOutput();
  document.getElementById("composeText").focus();
});

// --- Confirm dialog (generic) ---
let CONFIRM_CB = null, CONFIRM_ALT_CB = null;
function openConfirm(opts) {
  document.getElementById("confirmTitle").textContent = opts.title || "Confirm";
  document.getElementById("confirmMsg").textContent = opts.message || "";
  var ok = document.getElementById("confirmOk");
  ok.textContent = opts.okLabel || "Confirm";
  ok.className = "btn " + (opts.okClass || "danger");
  CONFIRM_CB = opts.onOk || null;
  var alt = document.getElementById("confirmAlt");
  if (opts.altLabel) {
    alt.textContent = opts.altLabel;
    alt.style.display = "";
    CONFIRM_ALT_CB = opts.onAlt || null;
  } else { alt.style.display = "none"; CONFIRM_ALT_CB = null; }
  document.getElementById("confirmModal").classList.add("on");
}
function closeConfirm() { document.getElementById("confirmModal").classList.remove("on"); CONFIRM_CB = null; CONFIRM_ALT_CB = null; }
document.getElementById("confirmCancel").onclick = closeConfirm;
document.getElementById("confirmClose").onclick = closeConfirm;
document.getElementById("confirmOk").onclick = function () { var cb = CONFIRM_CB; closeConfirm(); if (cb) cb(); };
document.getElementById("confirmAlt").onclick = function () { var cb = CONFIRM_ALT_CB; closeConfirm(); if (cb) cb(); };
bindBackdropClose("confirmModal", closeConfirm);

// --- Autopilot stop-reason capture ---
var AP_STOP_CB = null;
function askReason(cb) {
  AP_STOP_CB = cb;
  document.getElementById("apReasonInput").value = "";
  document.querySelectorAll("#apReasons .btn").forEach(function (b) { b.classList.remove("on"); });
  document.getElementById("apStopModal").classList.add("on");
}
function closeApStop() { document.getElementById("apStopModal").classList.remove("on"); AP_STOP_CB = null; }
document.querySelectorAll("#apReasons .btn").forEach(function (b) {
  b.onclick = function () {
    var was = b.classList.contains("on");
    document.querySelectorAll("#apReasons .btn").forEach(function (o) { o.classList.remove("on"); });
    if (!was) { b.classList.add("on"); document.getElementById("apReasonInput").value = b.dataset.r; }
    else { document.getElementById("apReasonInput").value = ""; }
  };
});
document.getElementById("apReasonInput").oninput = function () {
  document.querySelectorAll("#apReasons .btn").forEach(function (o) { o.classList.remove("on"); });
};
document.getElementById("apStopCancel").onclick = closeApStop;
document.getElementById("apStopClose").onclick = closeApStop;
document.getElementById("apStopOk").onclick = function () {
  var cb = AP_STOP_CB, reason = document.getElementById("apReasonInput").value.trim();
  closeApStop();
  if (cb) cb(reason);
};
bindBackdropClose("apStopModal", closeApStop);

document.getElementById("apStartClose").onclick = closeApStart;
document.getElementById("apStartWait").onclick = function () { closeApStart(); apArm(false); };
document.getElementById("apStartNow").onclick = function () { closeApStart(); apArm(true); };
bindBackdropClose("apStartModal", closeApStart);

document.getElementById("apChip").onclick = function () {
  var s = AP.state || {};
  if (s.status === "off") { apArmFlow(); return; }
  if (s.status === "paused") { apStopFlow(); return; }
  openConfirm({
    title: "Stop autopilot",
    message: "Autopilot stops chasing follow-ups. Anything it already queued is dropped; runs you queued by hand are left alone.",
    okLabel: "Stop autopilot",
    onOk: function () {
      apPost("stop").then(function (j) {
        if (j && j.ok) toast(j.dropped ? "🛰️ Autopilot off · " + j.dropped + " queued dropped" : "🛰️ Autopilot off");
      });
    },
  });
};

// --- Compact findings to memory (with date-range scoping) ---
var compactRangeVal = "all";

function ymd(ms) {
  var d = new Date(ms), p = function (n) { return String(n).padStart(2, "0"); };
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
}

// Resolve the selected window to { fromMs, toMs, valid, label, promptScope }.
function compactWindow() {
  var sel = document.getElementById("compactRange");
  var mode = sel ? sel.value : "all";
  if (mode === "all") {
    return { fromMs: 0, toMs: Infinity, valid: true, label: "all time", promptScope: "" };
  }
  if (mode === "custom") {
    var fv = (document.getElementById("compactFrom") || {}).value || "";
    var tv = (document.getElementById("compactTo") || {}).value || "";
    if (!fv && !tv) return { valid: false, label: "custom (pick dates)" };
    var fromMs = fv ? new Date(fv + "T00:00:00").getTime() : 0;
    var toMs = tv ? new Date(tv + "T23:59:59.999").getTime() : Infinity;
    if (fromMs > toMs) return { valid: false, label: "custom (from is after to)" };
    return {
      fromMs: fromMs, toMs: toMs, valid: true,
      label: "custom: " + (fv || "start") + " to " + (tv || "now"),
      promptScope: "Scope this review to investigation evidence recorded between " +
        (fv || "the earliest available date") + " and " + (tv || "now") + " (inclusive)."
    };
  }
  var days = Number(mode) || 0;
  var toMs = Date.now();
  var fromMs = toMs - days * 86400000;
  return {
    fromMs: fromMs, toMs: toMs, valid: true,
    label: "last " + days + " day" + (days === 1 ? "" : "s"),
    promptScope: "Scope this review to investigation evidence from the last " + days +
      " day" + (days === 1 ? "" : "s") + " (on or after " + ymd(fromMs) + ")."
  };
}

function compactMatchCount(win) {
  var arr = FINDINGS.findings || [];
  if (!win || !win.valid) return 0;
  if (win.fromMs === 0 && win.toMs === Infinity) return arr.length;
  var c = 0;
  for (var i = 0; i < arr.length; i++) {
    var ts = Number(arr[i].ts) || 0;
    if (ts >= win.fromMs && ts <= win.toMs) c++;
  }
  return c;
}

function updateCompactPreview() {
  var sel = document.getElementById("compactRange");
  var custom = document.getElementById("compactCustom");
  if (custom) custom.style.display = (sel && sel.value === "custom") ? "flex" : "none";
  var win = compactWindow();
  var m = (FINDINGS.findings || []).length;
  var prev = document.getElementById("compactPreview");
  var ok = document.getElementById("compactOk");
  if (!win.valid) {
    if (prev) prev.textContent = "Pick a valid date range to continue.";
    if (ok) { ok.disabled = true; ok.textContent = "🧠 Compact"; }
    return;
  }
  var n = compactMatchCount(win);
  if (prev) prev.textContent = n + " of " + m + " finding" + (m === 1 ? "" : "s") + " in range (" + win.label + ").";
  if (ok) { ok.disabled = n === 0; ok.textContent = n ? ("🧠 Compact " + n) : "🧠 Compact"; }
}

function openCompact() {
  var file = memFile();
  if (!file) { toast("Set a memory file (⚙) to enable"); return; }
  var n = (FINDINGS.findings || []).length;
  if (n === 0) { toast("No findings to compact"); return; }
  var sel = document.getElementById("compactRange");
  if (sel) sel.value = compactRangeVal || "all";
  updateCompactPreview();
  document.getElementById("compactModal").classList.add("on");
}
function closeCompact() { document.getElementById("compactModal").classList.remove("on"); }

// Where the findings ledger lives right now (the compact prompt points the agent at it).
function findingsFilePath() {
  var s = scopeInfo();
  if (!s.enabled) return ".mission-control/findings.json";
  var id = String(s.tenantId || "");
  var ok = id.length > 0 && id.length <= 64 && id.split("").every(function (c) { return /[A-Za-z0-9_-]/.test(c); });
  return ".mission-control/tenants/" + (ok ? id : "_unconfigured") + "/findings.json";
}
function doCompact() {
  var file = memFile();
  if (!file) { toast("Set a memory file (⚙) to enable"); return; }
  var win = compactWindow();
  if (!win.valid) { toast("Pick a valid date range"); return; }
  var total = (FINDINGS.findings || []).length;
  var inRange = compactMatchCount(win);
  if (inRange === 0) { toast("No findings in range"); return; }
  compactRangeVal = document.getElementById("compactRange").value;
  var scope = "";
  if (win.promptScope && win.promptScope.length) {
    scope = win.promptScope + " " + inRange + " of " + total +
      " recorded finding(s) fall within this window — focus the review on those.";
  }
  var p = (PROMPTS.compact || "")
    .split("{file}").join(file)
    .split("{scope}").join(scope)
    .split("{inRange}").join(String(inRange))
    .split("{total}").join(String(total))
    .split("{window}").join(win.label || "")
    .split(".mission-control/findings.json").join(findingsFilePath())
    // An empty {scope} would otherwise leave a hole where its paragraph was. would otherwise leave a hole where its paragraph was.
    .replace(/[ \\t]+$/gm, "")
    .replace(/\\n{3,}/g, "\\n\\n")
    .trim();
  if (!p) { toast("Compact prompt is empty (⚙ → Compact prompt)"); return; }
  closeCompact();
  openCompose("context-memory-review", "", p, true);
}
function syncCompactBtn() {
  var b = document.getElementById("findCompact");
  if (!b) return;
  var has = !!memFile();
  var n = (FINDINGS.findings || []).length;
  var tpl = !!(PROMPTS.compact || "").trim();
  b.disabled = !has || n === 0 || !tpl;
  b.title = !has ? "Set a memory file (⚙) to enable"
    : (n === 0 ? "No findings to compact"
    : (!tpl ? "Compact prompt is empty (⚙ → Compact prompt)"
    : "Compact findings + reports into " + memFile() + (memConfigured() ? "" : " (default name — click ⚙ to customize)")));
  var o = document.getElementById("memOpen");
  if (o) {
    o.disabled = !has;
    o.title = has ? "Open " + memFile() + " in markdown preview" : "Set a memory file (⚙) to enable";
  }
}
document.getElementById("findCompact").onclick = openCompact;
document.getElementById("compactRange").onchange = updateCompactPreview;
document.getElementById("compactFrom").onchange = updateCompactPreview;
document.getElementById("compactTo").onchange = updateCompactPreview;
document.getElementById("compactClose").onclick = closeCompact;
document.getElementById("compactCancel").onclick = closeCompact;
document.getElementById("compactOk").onclick = function () { if (!this.disabled) doCompact(); };
bindBackdropClose("compactModal", closeCompact);

// --- Open the tenant context-memory file in the markdown preview modal ---
function openMemPreview() {
  var file = memFile();
  if (!file) { toast("Set a memory file (⚙) first"); return; }
  var q = "/api/memfile";
  document.getElementById("reportTitle").textContent = file;
  document.getElementById("reportPath").textContent = "~/.copilot/memories/repo/" + file;
  document.getElementById("reportFrame").src = "/api/memfile?t=" + Date.now();
  document.getElementById("reportPdf").style.display = "none"; // the memory file is outside the repo, so no PDF export
  document.getElementById("reportModal").classList.add("on");
}
document.getElementById("memOpen").onclick = openMemPreview;

// --- Memory file setter (⚙) — writes config.json server-side, no manual JSON ---
// --- Settings (⚙): memory (file + preamble), record/compact prompts, autopilot ---
// The filename persists to config.json; the prompts persist to .mission-control/prefs.json.
// Save commits whichever actually changed, so switching tabs to read a
// description never rewrites anything.
var SETTINGS_TAB = "mem";
// The tabs carrying an editable prompt, and which PROMPTS keys each one edits.
// Everything else about such a tab (textarea wiring, dirty tracking, Reset)
// falls out of this map. The memory tab pairs its prompt with the filename
// input — they're one setting in two halves, so they share a pane.
var PROMPT_TABS = {
  mem: { ta: "preTa", cur: "memory", def: "memoryDefault", key: "mc.prompt.memory", label: "prefix prompt" },
  post: { ta: "postTa", cur: "record", def: "recordDefault", key: "mc.prompt.record", label: "record prompt" },
  compact: { ta: "compactTa", cur: "compact", def: "compactDefault", key: "mc.prompt.compact", label: "compact prompt" },
};
function setSettingsTab(t) {
  SETTINGS_TAB = t;
  document.querySelectorAll("#memFileModal .stab").forEach(function (b) { b.classList.toggle("on", b.dataset.st === t); });
  ["mem", "post", "compact", "auto"].forEach(function (k) {
    document.getElementById("spane-" + k).classList.toggle("on", k === t);
  });
  var reset = document.getElementById("promptReset");
  reset.style.display = PROMPT_TABS[t] ? "" : "none";
  syncResetBtn();
}
// Greyed out when the box already matches the built-in wording. The label names
// its target — on the memory tab the pane holds a filename too, and "Reset to
// default" next to it reads like it might clear that.
function syncResetBtn() {
  var cfg = PROMPT_TABS[SETTINGS_TAB];
  if (!cfg) return;
  var reset = document.getElementById("promptReset");
  reset.textContent = "Reset " + cfg.label;
  reset.disabled = document.getElementById(cfg.ta).value === PROMPTS[cfg.def];
}
function openMemFile() {
  var inp = document.getElementById("memFileInput");
  inp.value = memFile() || "";
  Object.keys(PROMPT_TABS).forEach(function (k) {
    var cfg = PROMPT_TABS[k];
    document.getElementById(cfg.ta).value = PROMPTS[cfg.cur] || "";
  });
  document.getElementById("memFileMeta").textContent = memConfigured() ? "Memory file set in config.json" : "Memory file using a default name";
  fillAutopilotSettings();
  document.getElementById("tenantSepChk").checked = !!scopeInfo().enabled;
  syncLegacyBox();
  setSettingsTab("mem");
  document.getElementById("memFileModal").classList.add("on");
  setTimeout(function () { inp.focus(); inp.select(); }, 30);
}
// Autopilot limits come from the server (clamped there), not localStorage — the
// canvas binds to port 0, so its origin changes on every load.
function fillAutopilotSettings() {
  var l = AP.limits || {};
  document.getElementById("apRuns").value = l.maxRuns || 8;
  document.getElementById("apAic").value = l.maxAic || 2000;
  document.getElementById("apDepth").value = l.maxDepth || 3;
  document.getElementById("apSev").value = l.minSeverity || "medium";
  const outSel = document.getElementById("apOut");
  if (outSel) { fillOutput(outSel); outSel.value = l.output || (DATA && DATA.defaultOutput) || "inline"; }
}
function readAutopilotSettings() {
  return {
    maxRuns: document.getElementById("apRuns").value,
    maxAic: document.getElementById("apAic").value,
    maxDepth: document.getElementById("apDepth").value,
    minSeverity: document.getElementById("apSev").value,
    output: (document.getElementById("apOut") || {}).value || "",
  };
}
function autopilotDirty() {
  var l = AP.limits || {}, n = readAutopilotSettings();
  return Number(n.maxRuns) !== l.maxRuns || Number(n.maxAic) !== l.maxAic ||
    Number(n.maxDepth) !== l.maxDepth || n.minSeverity !== l.minSeverity ||
    n.output !== (l.output || "");
}
function closeMemFile() { document.getElementById("memFileModal").classList.remove("on"); }

// Legacy = findings recorded before "Separate by tenant" was switched on.
function syncLegacyBox() {
  var s = scopeInfo(), lg = s.legacy || {};
  var n = (lg.live || 0) + (lg.archives || 0);
  var box = document.getElementById("legacyBox");
  box.style.display = s.enabled && n ? "" : "none";
  if (!s.enabled || !n) return;
  document.getElementById("legacyMsg").textContent =
    "📦 " + (lg.live || 0) + " live finding" + (lg.live === 1 ? "" : "s") + " and " + (lg.archives || 0) + " archive snapshot" +
    (lg.archives === 1 ? "" : "s") + " from before tenant separation sit in the Legacy view.";
  document.getElementById("legacyAssign").textContent = "Assign to " + (s.name || "active tenant");
}
document.getElementById("legacyAssign").onclick = function () {
  var s = scopeInfo();
  openConfirm({
    title: "Assign legacy findings?",
    message: "Move all legacy findings and archives into " + (s.name || "the active tenant") + ". Anything already stamped with a tenant goes to that tenant instead. " +
      "A backup copy is kept in .mission-control/legacy-backup-*.",
    okLabel: "Assign", okClass: "go",
    onOk: async function () {
      try {
        var j = await postJSON("/api/findings/assign-legacy", {});
        if (!j.ok) { toast("⚠️ " + (j.error || "assign failed")); return; }
        archiveView = null; ALLFINDINGS = null;
        await loadFindings(true);
        syncLegacyBox();
        toast("Assigned " + (j.live || 0) + " findings and " + (j.archives || 0) + " archives");
      } catch (e) { toast("⚠️ " + e.message); }
    },
  });
};
async function saveMemFile() {
  var name = document.getElementById("memFileInput").value.trim();
  var meta = document.getElementById("memFileMeta");
  if (!name) { setSettingsTab("mem"); meta.textContent = "Enter a filename"; return; }
  // Only the prompts the analyst actually touched go in the patch.
  var patch = {}, changed = [], dirty = false;
  Object.keys(PROMPT_TABS).forEach(function (k) {
    var cfg = PROMPT_TABS[k], v = document.getElementById(cfg.ta).value;
    if (v === PROMPTS[cfg.cur]) return;
    patch[cfg.key] = v;
    changed.push(k);
    dirty = true;
  });
  var done = [];
  try {
    // Findings storage mode. Server-side pref, so an agent-driven record_finding
    // (which never touches this page) routes the same way.
    var sepNow = !!scopeInfo().enabled, sepWant = document.getElementById("tenantSepChk").checked;
    if (sepWant !== sepNow) {
      var sres = await fetch("/api/prefs", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ patch: { "mc.tenantFindings": sepWant ? "1" : "0" } }),
      });
      var sj = await sres.json();
      if (!sj.ok) { setSettingsTab("post"); meta.textContent = "⚠️ " + (sj.error || "save failed"); return; }
      archiveView = null; ALLFINDINGS = null; setLiveControlsDisabled(false);
      await loadFindings(true);
      var lg = scopeInfo().legacy;
      done.push("findings " + (sepWant ? "separated by tenant" : "in one shared ledger") +
        (sepWant && lg && (lg.live || lg.archives) ? " (existing findings are under Legacy)" : ""));
    }
    if (dirty) {
      var pres = await fetch("/api/prefs", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ patch: patch }),
      });
      var pj = await pres.json();
      if (!pj.ok) { meta.textContent = "⚠️ prompts: " + (pj.error || "save failed"); return; }
      changed.forEach(function (k) {
        var cfg = PROMPT_TABS[k];
        PROMPTS[cfg.cur] = patch[cfg.key];
        done.push(cfg.label);
      });
    }
    if (name !== memFile()) {
      var res = await fetch("/api/memory-file", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ file: name }),
      });
      var j = await res.json();
      if (!j.ok) { setSettingsTab("mem"); meta.textContent = "⚠️ " + (j.error || "save failed"); return; }
      DATA.tenant = DATA.tenant || {};
      DATA.tenant.memoryFile = j.memoryFile;
      DATA.tenant.memoryFileConfigured = true;
      done.push("memory file");
    }
    if (autopilotDirty()) {
      var ares = await fetch("/api/autopilot", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "settings", limits: readAutopilotSettings() }),
      });
      var aj = await ares.json();
      if (!aj.ok) { setSettingsTab("auto"); meta.textContent = "⚠️ autopilot: " + (aj.error || "save failed"); return; }
      AP.limits = aj.limits;
      done.push("autopilot limits");
    }
    closeMemFile();
    syncMemUI();
    syncCompactBtn();
    applyMem(); // an open compose box picks up the new preamble immediately
    toast(done.length ? "Saved: " + done.join(", ") : "No changes");
  } catch (e) { meta.textContent = "⚠️ " + e.message; }
}
document.getElementById("memSet").onclick = openMemFile;
document.getElementById("memFileSave").onclick = saveMemFile;
document.getElementById("memFileCancel").onclick = closeMemFile;
document.getElementById("memFileClose").onclick = closeMemFile;
bindBackdropClose("memFileModal", closeMemFile);
document.getElementById("memFileInput").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); saveMemFile(); } });
document.querySelectorAll("#memFileModal .stab").forEach(function (b) {
  b.onclick = function () { setSettingsTab(b.dataset.st); };
});
document.getElementById("promptReset").onclick = function () {
  var cfg = PROMPT_TABS[SETTINGS_TAB];
  if (!cfg) return;
  document.getElementById(cfg.ta).value = PROMPTS[cfg.def];
  syncResetBtn();
};
Object.keys(PROMPT_TABS).forEach(function (k) {
  document.getElementById(PROMPT_TABS[k].ta).addEventListener("input", syncResetBtn);
});

document.getElementById("search").addEventListener("input", (e) => { searchTerm = e.target.value.toLowerCase(); renderGrid(); renderQueries(); });
document.getElementById("refresh").onclick = () => { toast("Reloading manifest…"); load(); };

// --- Tenant switcher + tenant config editor ---
// The dropdown swaps config.json.<name> over config.json (server-side); the
// modal views/edits the config.json.<name> files themselves.
function tenantList() { return (DATA.tenants && DATA.tenants.tenants) || []; }
function shortId(s) { return s ? String(s).slice(0, 8) + "…" : "no id"; }

function renderTenantSel() {
  var sel = document.getElementById("tenantSel");
  var list = tenantList();
  var h = "";
  if (!list.some(function (t) { return t.active; })) {
    h += '<option value="" selected disabled>' + esc((DATA.tenant && DATA.tenant.name) || "unknown") + "</option>";
  }
  list.forEach(function (t) {
    h += '<option value="' + esc(t.name) + '"' + (t.active ? " selected" : "") + (t.valid && !t.placeholder ? "" : " disabled") + ">" +
      esc(t.name) + (!t.valid ? " (invalid)" : t.placeholder ? " (needs setup)" : "") + "</option>";
  });
  sel.innerHTML = h;
  sel.disabled = !list.length;
}

function tenantBusy() {
  var ap = (AP.state && AP.state.status) || "off";
  return (ACTIVITY.active || []).length + (ACTIVITY.queued || []).length > 0 || ap === "armed" || ap === "running";
}

async function postJSON(url, body) {
  var res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  return res.json();
}

async function doTenantSwitch(name) {
  try {
    var j = await postJSON("/api/tenants/switch", { name: name });
    if (!j.ok) { toast("⚠️ " + (j.error || "switch failed")); return false; }
    await load();
    loadFindings(true); // follow the new tenant's ledger now, not on the next poll
    toast("Switched to " + name + (j.syncedBack ? " (kept edits in " + j.syncedBack + ")" : ""));
    return true;
  } catch (e) { toast("⚠️ " + e.message); return false; }
}

function requestTenantSwitch(name, after) {
  var go = async function () { var ok = await doTenantSwitch(name); if (after) after(ok); };
  if (!tenantBusy()) { go(); return; }
  openConfirm({
    title: "Switch to " + name + "?",
    message: "Investigations are running or queued. They keep going, but anything launched from now on — and any tool reading config.json — uses " + name + ".",
    okLabel: "Switch", okClass: "go", onOk: go,
  });
}

document.getElementById("tenantSel").onchange = function () {
  var name = this.value;
  renderTenantSel(); // snap back until the switch is confirmed and applied
  if (name && name !== (DATA.tenants || {}).active) requestTenantSwitch(name);
};

var TC = { sel: null, orig: "", readOnly: false };
function tcEditor() { return document.getElementById("tcEditor"); }
function tcDirty() { return !TC.readOnly && TC.sel !== null && tcEditor().value !== TC.orig; }

function tcParse() {
  try { var o = JSON.parse(tcEditor().value); return (o && typeof o === "object" && !Array.isArray(o)) ? { ok: true, obj: o } : { ok: false, error: "must be a JSON object" }; }
  catch (e) { return { ok: false, error: e.message }; }
}

function tcSyncUI() {
  var st = document.getElementById("tcStatus");
  var p = tcParse();
  var cur = tenantList().filter(function (t) { return t.name === TC.sel; })[0];
  if (TC.sel === null) { st.className = "tc-status"; st.textContent = "Select a config on the left."; }
  else if (TC.readOnly) { st.className = "tc-status"; st.textContent = "🔵 Live config.json — read-only. Edit the matching tenant file to change it."; }
  else if (!p.ok) { st.className = "tc-status bad"; st.textContent = "⚠️ Invalid JSON: " + p.error; }
  else { st.className = "tc-status ok"; st.textContent = "✅ Valid JSON" + (tcDirty() ? " — unsaved changes" : ""); }
  var canSave = !TC.readOnly && TC.sel !== null && p.ok && tcDirty();
  document.getElementById("tcSave").disabled = !canSave;
  document.getElementById("tcRevert").disabled = !tcDirty();
  document.getElementById("tcSaveSwitch").disabled = TC.readOnly || TC.sel === null || !p.ok || !!(cur && cur.active) || (p.ok && /^YOUR_/.test(String(p.obj.tenant_id || "")));
  document.getElementById("tcFile").textContent = TC.sel === "active" ? "config.json" : (TC.sel ? "config.json." + TC.sel : "");
  tcEditor().readOnly = TC.readOnly;
}

function renderTcList() {
  var h = "";
  // Active tenant first; the rest keep the server's alphabetical order.
  var ordered = tenantList().slice().sort(function (a, b) { return (b.active ? 1 : 0) - (a.active ? 1 : 0); });
  ordered.forEach(function (t) {
    h += '<div class="tc-item' + (TC.sel === t.name ? " sel" : "") + '" data-n="' + esc(t.name) + '">' +
      '<div class="tn">' + esc(t.name) + (t.active ? ' <span class="tc-badge ok">Active</span>' : "") +
      (t.valid ? (t.placeholder ? ' <span class="tc-badge">Needs setup</span>' : "") : ' <span class="tc-badge bad">Invalid JSON</span>') + "</div>" +
      '<div class="ts">tenant ' + esc(shortId(t.tenantId)) + " · ws " + esc(shortId(t.workspaceId)) + "</div></div>";
  });
  if (!tenantList().length) h += '<div class="tc-sep">No tenant configs yet</div><div class="ts" style="padding:0 6px">' +
    (tcHasTemplate() ? "Name one below to create it from config.json.template." : "Copy config.json.template to config.json.&lt;name&gt; to get started.") + "</div>";
  h += '<div class="tc-sep">Live copy</div>' +
    '<div class="tc-item' + (TC.sel === "active" ? " sel" : "") + '" data-n="active"><div class="tn">config.json</div>' +
    '<div class="ts">read-only</div></div>';
  var host = document.getElementById("tcList");
  host.innerHTML = h;
  host.querySelectorAll(".tc-item").forEach(function (el) { el.onclick = function () { tcSelect(el.dataset.n); }; });
  document.getElementById("tcNew").style.display = tcHasTemplate() ? "" : "none";
}
function tcHasTemplate() { return !!(DATA.tenants && DATA.tenants.templateExists); }

async function tcCreate() {
  var inp = document.getElementById("tcNewName");
  var name = inp.value.trim();
  if (!/^[A-Za-z0-9_-]+$/.test(name) || name === "template") { toast("⚠️ Use letters, numbers, dash or underscore"); return; }
  tcConfirmDiscard(async function () {
    var j;
    try { j = await postJSON("/api/tenants/create", { name: name }); } catch (e) { j = { ok: false, error: e.message }; }
    if (!j.ok) { toast("⚠️ " + (j.error || "create failed")); return; }
    inp.value = "";
    await tcRefreshList();
    await tcLoadFile(name);
    toast("Created config.json." + name + " — fill in your IDs, then Save & switch");
  });
}
document.getElementById("tcNewBtn").onclick = tcCreate;
document.getElementById("tcNewName").addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); tcCreate(); } });

async function tcRefreshList() {
  try {
    var r = await (await fetch("/api/tenants")).json();
    if (r.ok) { DATA.tenants = r; renderTenantSel(); }
  } catch (e) { /* keep the cached list */ }
  renderTcList();
}

async function tcLoadFile(name) {
  var r;
  try { r = await (await fetch("/api/tenants/file?name=" + encodeURIComponent(name))).json(); }
  catch (e) { r = { ok: false, error: e.message }; }
  if (!r.ok) { TC.sel = null; tcEditor().value = ""; TC.orig = ""; TC.readOnly = true; renderTcList(); tcSyncUI(); document.getElementById("tcStatus").className = "tc-status bad"; document.getElementById("tcStatus").textContent = "⚠️ " + (r.error || "could not read file"); return; }
  TC.sel = name; TC.orig = r.text; TC.readOnly = !!r.readOnly;
  tcEditor().value = r.text;
  TC.orig = tcEditor().value; // the textarea normalizes CRLF to LF, so compare against what it holds
  renderTcList(); tcSyncUI();
}

function tcConfirmDiscard(next) {
  if (!tcDirty()) { next(); return; }
  openConfirm({ title: "Discard unsaved changes?", message: "Your edits to config.json." + TC.sel + " haven't been saved.", okLabel: "Discard", onOk: next });
}
function tcSelect(name) { if (name !== TC.sel) tcConfirmDiscard(function () { tcLoadFile(name); }); }

async function openTenantCfg() {
  document.getElementById("tenantModal").classList.add("on");
  await tcRefreshList();
  var list = tenantList();
  var first = (list.filter(function (t) { return t.active; })[0] || list[0] || {}).name;
  await tcLoadFile(first || "active");
}
function closeTenantCfg() {
  var m = document.getElementById("tenantModal");
  if (!m.classList.contains("on")) return;
  tcConfirmDiscard(function () { tcEditor().value = TC.orig; m.classList.remove("on"); });
}

async function tcSave(thenSwitch) {
  var name = TC.sel, text = tcEditor().value;
  if (!name || TC.readOnly || !tcParse().ok) return;
  var j;
  try { j = await postJSON("/api/tenants/file", { name: name, content: text }); }
  catch (e) { j = { ok: false, error: e.message }; }
  if (!j.ok) { toast("⚠️ " + (j.error || "save failed")); return; }
  TC.orig = text;
  await tcRefreshList();
  tcSyncUI();
  if (j.wasActive) await load(); // config.json was refreshed too
  if (thenSwitch) {
    requestTenantSwitch(name, async function (ok) { if (ok) await tcRefreshList(); tcSyncUI(); });
  } else {
    toast("Saved config.json." + name + (j.wasActive ? " (active — config.json updated)" : ""));
  }
}

document.getElementById("tenantCfg").onclick = openTenantCfg;
document.getElementById("tcClose").onclick = closeTenantCfg;
document.getElementById("tcSave").onclick = function () { tcSave(false); };
document.getElementById("tcSaveSwitch").onclick = function () { tcSave(true); };
document.getElementById("tcRevert").onclick = function () { tcEditor().value = TC.orig; tcSyncUI(); };
tcEditor().addEventListener("input", tcSyncUI);
tcEditor().addEventListener("keydown", function (e) {
  if ((e.ctrlKey || e.metaKey) && (e.key === "s" || e.key === "S")) { e.preventDefault(); if (!document.getElementById("tcSave").disabled) tcSave(false); }
});
bindBackdropClose("tenantModal", closeTenantCfg);

// --- Collapsible left rail (search / domain filter) ---
var railToggle = document.getElementById("railToggle");
function applyRailState(collapsed) {
  var body = document.querySelector(".body");
  if (!body) return;
  if (collapsed) body.classList.add("rail-collapsed"); else body.classList.remove("rail-collapsed");
  railToggle.textContent = collapsed ? "\u27E9" : "\u27E8";
  railToggle.title = collapsed ? "Show search panel" : "Collapse search panel";
}
var railCollapsed = false;
try { railCollapsed = localStorage.getItem("mc.railCollapsed") === "1"; } catch (e) {}
applyRailState(railCollapsed);
railToggle.addEventListener("click", function () {
  railCollapsed = !railCollapsed;
  try { localStorage.setItem("mc.railCollapsed", railCollapsed ? "1" : "0"); } catch (e) {}
  applyRailState(railCollapsed);
});

// --- Resizable left rail (drag the divider) ---
var RAIL_MIN = 150, RAIL_MAX = 460;
var railW = 200;
try { var _rw = parseInt(localStorage.getItem("mc.railWidth"), 10); if (_rw >= RAIL_MIN && _rw <= RAIL_MAX) railW = _rw; } catch (e) {}
function setRailWidth(px) {
  railW = Math.max(RAIL_MIN, Math.min(RAIL_MAX, Math.round(px)));
  var body = document.querySelector(".body");
  if (body) body.style.setProperty("--rail-w", railW + "px");
}
setRailWidth(railW);
(function () {
  var handle = document.getElementById("railResize");
  if (!handle) return;
  var dragging = false;
  handle.addEventListener("mousedown", function (e) {
    if (railCollapsed) return;
    dragging = true; handle.classList.add("dragging");
    document.body.style.userSelect = "none"; document.body.style.cursor = "col-resize";
    e.preventDefault();
  });
  window.addEventListener("mousemove", function (e) {
    if (!dragging) return;
    var body = document.querySelector(".body");
    var left = body ? body.getBoundingClientRect().left : 0;
    setRailWidth(e.clientX - left);
  });
  window.addEventListener("mouseup", function () {
    if (!dragging) return;
    dragging = false; handle.classList.remove("dragging");
    document.body.style.userSelect = ""; document.body.style.cursor = "";
    try { localStorage.setItem("mc.railWidth", String(railW)); } catch (e) {}
  });
})();
document.getElementById("feature").addEventListener("click", (e) => {
  if (e.target.dataset.open) {
    const sk = DATA.skills.find(s => s.name === e.target.dataset.open);
    if (sk && sk.path) openReport(sk.path, sk.name); else toast("SKILL.md not available");
    return;
  }
  if (e.target.dataset.skill) run("threat-pulse", "", "", (document.getElementById("tpLookback") || {}).value || "", false, (document.getElementById("tpOutput") || {}).value || "");
});
document.getElementById("quickgo").onclick = () => {
  const v = document.getElementById("quick").value.trim();
  if (!v) { toast("Ask a question or paste an entity"); return; }
  const lb = (document.getElementById("quickLookback") || {}).value || "";
  const out = (document.getElementById("quickOutput") || {}).value || "";
  // Entities route to a skill by regex; free-form questions are sent as-is and
  // routed by the model. Either way this opens the editable preview (no auto-submit).
  // The trailing flag lets sendCompose clear this box once the prompt is sent.
  run("", v, "", lb, false, out, true);
};
document.getElementById("quick").addEventListener("keydown", (e) => { if (e.key === "Enter") document.getElementById("quickgo").click(); });

// ---- Findings tab ----
let FINDINGS = { findings: [], summary: { total: 0, bySeverity: {} } };
let COSTING = { costing: [], summary: { count: 0, totalNaiu: 0 } };
let currentView = "skills";
let costPeriod = "day"; // costing trend granularity: day | week | month
let costUnit = "aic";
let costSkillMode = "total"; // costing display unit: aic | usd
let costModel = "__all"; // costing model filter: __all | <model id>
let sevFilter = new Set(); // empty = show all; otherwise a set of severity strings (multi-select)
let tenFilter = new Set(); // findings tenant filter (multi-select): tenant GUIDs, plus "__none" for untagged
let findSearch = ""; // findings tab free-text filter (lowercased)
let archiveView = null; // when set, the Findings tab shows a read-only archive snapshot instead of the live ledger
let ARCHIVES = []; // metadata for the archive-browser dropdown
let LEGACY_ARCHIVES = []; // archives from before tenant separation (browsable one at a time while separation is on)
let searchArchives = false; // when on + a search term is active, findings search spans live + all archives
try { searchArchives = localStorage.getItem("mc.searchArchives") === "1"; } catch (e) {}
let ALLFINDINGS = null; // cache of the live+archive aggregate for cross-archive search (null = needs fetch)
let _lastLiveTotal = null; // live ledger total last seen, to invalidate ALLFINDINGS when new findings arrive
const SEV_ORDER = ["critical", "high", "medium", "low", "info", "clean"];

// Cross-archive search is active only while the toggle is on, a search term is
// present, and we're not already pinned to a single browsed archive snapshot.
function globalActive() { return searchArchives && !!findSearch && !archiveView; }

// Fetch (once) the live+archive aggregate for cross-archive search and cache it.
// Also refreshes the archive dropdown metadata from the same response.
async function loadAllFindings() {
  try {
    const res = await fetch("/api/findings/all");
    const j = await res.json();
    ALLFINDINGS = (j && j.items) || [];
    if (j && Array.isArray(j.archives)) { ARCHIVES = j.archives; renderArchiveSel(); }
  } catch (e) { ALLFINDINGS = []; }
  return ALLFINDINGS;
}

// Findings source resolves to the live ledger or, when browsing, an archive
// snapshot. Both share the same shape ({ findings, summary }).
function findSource() {
  if (globalActive() && Array.isArray(ALLFINDINGS)) return ALLFINDINGS;
  return archiveView ? (archiveView.findings || []) : (FINDINGS.findings || []);
}
function findCounts() {
  if (globalActive() && Array.isArray(ALLFINDINGS)) {
    const c = {};
    for (const f of ALLFINDINGS) { const s = (f.severity || "info").toLowerCase(); c[s] = (c[s] || 0) + 1; }
    return c;
  }
  const s = archiveView ? archiveView.summary : (FINDINGS && FINDINGS.summary);
  return (s && s.counts) || {};
}

// Jump to the finding autopilot is holding on. It may be filtered out of the
// current view, so clear the filters first rather than silently doing nothing.
function revealFinding(id) {
  if (!id) return;
  if (currentView !== "findings") switchView("findings");
  const find = function () { return document.querySelector('[data-fid="' + id + '"]'); };
  if (!find()) {
    sevFilter.clear();
    tenFilter.clear();
    findSearch = "";
    const s = document.getElementById("findSearch");
    if (s) s.value = "";
    renderFindings();
  }
  const el = find();
  if (!el) { toast("Finding is not in this view"); return; }
  el.scrollIntoView({ behavior: "smooth", block: "center" });
  el.classList.add("flash");
  setTimeout(function () { el.classList.remove("flash"); }, 1800);
}

function esc(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }

function switchView(view) {
  currentView = view;
  document.getElementById("skillsView").style.display = view === "skills" ? "" : "none";
  document.getElementById("findingsView").style.display = view === "findings" ? "" : "none";
  document.getElementById("queriesView").style.display = view === "queries" ? "" : "none";
  document.getElementById("costingView").style.display = view === "costing" ? "" : "none";
  document.getElementById("reportsView").style.display = view === "reports" ? "" : "none";
  document.getElementById("perceptionView").style.display = view === "perception" ? "" : "none";
  document.getElementById("tab-perception").classList.toggle("on", view === "perception");
  document.getElementById("tab-skills").classList.toggle("on", view === "skills");
  document.getElementById("tab-findings").classList.toggle("on", view === "findings");
  document.getElementById("tab-queries").classList.toggle("on", view === "queries");
  document.getElementById("tab-costing").classList.toggle("on", view === "costing");
  document.getElementById("tab-reports").classList.toggle("on", view === "reports");
  if (view === "findings") { renderFindings(); loadActivity(); }
  if (view === "queries") renderQueries();
  if (view === "costing") { renderCosting(); loadCostingData(); }
  // Scanning reports/ is cheap but pointless until the tab is actually opened,
  // so the listing is fetched lazily on first entry (⟳ re-scans on demand).
  if (view === "reports") { if (!REPORTS.scannedAt) loadReports(); sizeRepSplit(); }
  if (view === "perception") loadPerception();
}

// ---- Live investigation status (cross-session) -----------------------------
// Fed by /api/activity, which merges one ledger file per Copilot session from
// the shared repo .mission-control/ dir. Runs started in OTHER sessions show up here too,
// so an analyst running several investigations in parallel can watch all of
// them from whichever session happens to have Mission Control open. Nothing
// here depends on the agent reporting progress — the extension observes the run.
let ACTIVITY = { active: [], recent: [], self: "" };
let recentOpen = false;

async function loadActivity() {
  if (document.hidden) return;
  try {
    const res = await fetch("/api/activity");
    ACTIVITY = await res.json();
  } catch (e) { return; }
  if (ACTIVITY.autopilot) AP.state = ACTIVITY.autopilot;
  else if (AP.state && AP.state.status !== "off") AP.state = { status: "off", trail: AP.state.trail || [] };
  renderLiveStrip();
  renderAutopilot();
}

// ---- Autopilot -------------------------------------------------------------
// The state machine lives server-side, in the session that owns the agent. The
// canvas is a view over it plus four buttons; every transition round-trips so
// two canvases watching the same session can never disagree.
let AP = { state: { status: "off", trail: [] }, limits: {} };
let apTrailOpen = false;

async function apPost(action, extra) {
  try {
    const res = await fetch("/api/autopilot", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.assign({ action: action }, extra || {})),
    });
    const j = await res.json();
    if (j.autopilot) AP.state = j.autopilot;
    if (j.limits) AP.limits = j.limits;
    renderAutopilot();
    return j;
  } catch (e) { toast("⚠️ " + e.message); return null; }
}

async function loadAutopilot() {
  try {
    const res = await fetch("/api/autopilot");
    const j = await res.json();
    AP.state = j.autopilot || AP.state;
    AP.limits = j.limits || {};
  } catch (e) { return; }
  renderAutopilot();
}

function apChipLabel(s) {
  if (s.status === "paused") return "⛔ Paused";
  if (s.status === "off") return "🛰️ Autopilot";
  const bits = [s.runsUsed + "/" + (s.limits && s.limits.maxRuns)];
  if (s.spentAic) bits.push(s.spentAic + " AIC");
  if (s.depth) bits.push("d" + s.depth);
  return "🛰️ " + bits.join(" · ");
}

const AP_TRAIL_LABEL = {
  enabled: "armed",
  "chain-end": "branch ended",
  complete: "complete",
  paused: "held",
  resumed: "resumed",
  stopped: "stopped",
};

// What actually stopped the chain. A governor pause is about the limit, not the
// finding that happened to trip it — showing the finding title there (as the
// banner used to) reads as if that finding were the problem.
const AP_PAUSE_MSG = {
  critical: function () { return "A critical finding needs your eyes before the chain continues."; },
  runs: function (s) {
    return "Run limit reached (" + s.runsUsed + "/" + ((s.limits && s.limits.maxRuns) || "?") +
      "). Resuming starts a fresh allowance.";
  },
  budget: function (s) {
    return "AIC budget spent (" + Math.round(s.spentAic || 0) + "/" + ((s.limits && s.limits.maxAic) || "?") +
      " AIC). Resuming starts a fresh allowance.";
  },
};

function apPauseText(s) {
  const fn = AP_PAUSE_MSG[s.reason];
  const reason = fn ? fn(s) : (s.reason || "");
  // Critical is the one case where the finding IS the message.
  if (s.reason === "critical") return { main: s.findingTitle || reason, sub: "" };
  return { main: reason, sub: s.findingTitle || "" };
}

function renderAutopilot() {
  const s = AP.state || { status: "off", trail: [] };
  const chip = document.getElementById("apChip");
  if (chip) {
    chip.textContent = apChipLabel(s);
    chip.classList.toggle("on", s.status === "armed" || s.status === "running");
    chip.classList.toggle("held", s.status === "paused");
    chip.title = s.status === "off"
      ? "Autopilot — chase recommended follow-ups automatically"
      : "click to stop";
  }
  const ban = document.getElementById("apBanner");
  // Chip text changes every poll (credits tick), but the banner and trail must
  // only be rebuilt when they actually change — otherwise a 2.5s innerHTML swap
  // eats hover and focus on the approve/stop buttons.
  const sig = [s.status, s.reason, s.findingId, s.findingTitle,
    // The banner quotes live numbers when paused; while running it must NOT be
    // part of the signature or the trail would re-render on every credit tick.
    s.status === "paused" ? Math.round(s.spentAic || 0) + "/" + s.runsUsed : "",
    (s.trail || []).length, (s.trail || [])[0] ? (s.trail || [])[0].ts : "", apTrailOpen ? 1 : 0].join("|");
  if (sig === AP._sig) return;
  AP._sig = sig;
  if (ban) {
    if (s.status === "paused") {
      const pt = apPauseText(s);
      ban.className = "ap-banner" + (s.reason === "critical" ? "" : " gov");
      ban.style.display = "";
      ban.innerHTML =
        '<span class="ap-t">' + (s.reason === "critical" ? "⛔ Autopilot held for review" : "⚠️ Autopilot paused") + "</span>" +
        '<span class="ap-msg">' + esc(pt.main) + "</span>" +
        (pt.sub ? '<span class="ap-sub">stopped at: ' + esc(pt.sub) + "</span>" : "") +
        '<span class="ap-acts">' +
          (s.findingId ? '<button class="btn ghost" id="apRev">Review</button>' : "") +
          '<button class="btn ghost" id="apStop">Stop</button>' +
          '<button class="btn" id="apGo">' + (s.reason === "critical" ? "Approve &amp; continue" : "Resume") + "</button>" +
        "</span>";
      const rev = document.getElementById("apRev");
      if (rev) rev.onclick = () => revealFinding(s.findingId);
      const go = document.getElementById("apGo");
      if (go) go.onclick = () => { apPost("resume"); };
      const st = document.getElementById("apStop");
      if (st) st.onclick = apStopFlow;
    } else {
      ban.style.display = "none";
      ban.innerHTML = "";
    }
  }
  const tr = document.getElementById("apTrail");
  if (tr) {
    const rows = (s.trail || []).slice(0, 8);
    if (!rows.length) {
      tr.style.display = "none"; tr.innerHTML = ""; tr.className = "ap-trail"; tr.onclick = null;
    } else if (!apTrailOpen) {
      // Collapsed to a handle rather than hidden outright — dismissing a trail
      // shouldn't be a one-way door while the chain it describes is still live.
      tr.style.display = "";
      tr.className = "ap-trail fold";
      tr.innerHTML = '<div class="tr"><b>▸ Chain trail</b><span class="d">' + rows.length + "</span></div>";
      tr.onclick = function () { apTrailOpen = true; renderAutopilot(); };
    } else {
      tr.style.display = "";
      tr.className = "ap-trail";
      tr.onclick = null;
      tr.innerHTML =
        '<div class="tr th"><b>Chain trail</b><span class="d apx" id="apTrailX" title="' +
        (s.status === "off" ? "Discard this finished chain" : "Collapse") + '">×</span></div>' +
        rows.map(function (t) {
        // Launch rows are labelled by what they launched; the rest carry no
        // skill, so using the kind as the label just repeats the badge.
        const who = t.skill ? t.skill + (t.entity ? " (" + t.entity + ")" : "") : (AP_TRAIL_LABEL[t.kind] || t.kind);
        return '<div class="tr"><b>' + esc(who) + "</b><span>" + esc(t.note || "") + "</span>" +
          '<span class="d">' + (t.depth != null ? "d" + t.depth + " · " : "") + esc(t.kind) + "</span></div>";
      }).join("");
      const x = document.getElementById("apTrailX");
      if (x) x.onclick = apDismissTrail;
    }
  }
}

// Collapsing is a view preference, but discarding a FINISHED chain is not: by
// then its findings are usually archived, so the trail points at work you can no
// longer open. Clear that server-side so it stays gone across panels and
// reloads, rather than reappearing from the ledger.
function apDismissTrail() {
  apTrailOpen = false;
  if ((AP.state || {}).status === "off") { apPost("clear-trail"); return; }
  renderAutopilot();
}

// Arming is two questions in one click: turn autopilot on, and decide whether
// the findings already on the board count as work. Asking is better than
// guessing either way — silently chasing a stale board would spend credits the
// analyst didn't ask for, and silently ignoring it strands real leads.
function apArm(coldStart) {
  apPost("enable", { coldStart: coldStart === true }).then(function (j) {
    if (j && j.ok) {
      apTrailOpen = true;
      toast("🛰️ Autopilot armed");
      renderAutopilot();
    } else if (j) toast("⚠️ " + (j.error || "could not arm autopilot"));
  });
}

async function apArmFlow() {
  let board = null;
  try {
    const res = await fetch("/api/autopilot");
    const j = await res.json();
    if (j && j.limits) AP.limits = j.limits;
    board = j && j.board;
  } catch (e) { board = null; }

  // Nothing eligible on the board — offering a cold start here would be an
  // offer that does nothing, so just arm and wait.
  if (!board || !board.count) { apArm(false); return; }

  const n = board.count;
  document.getElementById("apStartMsg").innerHTML =
    "<b>" + n + " open finding" + (n === 1 ? "" : "s") + "</b> still " +
    (n === 1 ? "has" : "have") + " untried follow-ups. Start working " +
    (n === 1 ? "it" : "them") + " now, or wait for the next finding to come in?";
  document.getElementById("apStartLead").textContent =
    "First up: " + board.skill + (board.entity ? " (" + board.entity + ")" : "") +
    " — from the " + board.severity + ' finding "' + board.title + '".';
  document.getElementById("apStartModal").classList.add("on");
}

function closeApStart() { document.getElementById("apStartModal").classList.remove("on"); }

// Stopping asks why. The answer is written onto the finding autopilot paused at,
// so the judgement survives as a signal rather than evaporating with the banner.
function apStopFlow() {
  const s = AP.state || {};
  if (s.status !== "paused") { apPost("stop"); return; }
  askReason(function (reason) { apPost("stop", { reason: reason }); });
}

function fmtElapsed(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(s / 60);
  if (m < 60) return m + ":" + String(s % 60).padStart(2, "0");
  const h = Math.floor(m / 60);
  return h + "h" + String(m % 60).padStart(2, "0") + "m";
}

function tenantPill(id, title) {
  if (!id) return "";
  const t = tenantList().filter(function (x) { return x.tenantId === id; })[0];
  const name = t ? t.name : shortId(id);
  return '<span class="liveten" title="' + esc(title || "Tenant this run started under") + '">' + esc(name) + "</span>";
}

// Tenant bubble on a finding card. Shown only when it tells you something: one shared
// findings list, more than one configured tenant, and a finding that knows its tenant.
// Skipped when findings are separated by tenant (the picker and the All-tenants source
// badge already say which tenant), for older findings with no tenant, and for
// single-tenant setups where it would just be noise.
function findingTenantBadge(f) {
  if (!f.tenantId) return "";
  if (!sharedTenantList()) return "";
  return tenantPill(f.tenantId, "Tenant this finding was recorded under");
}

// One findings list shared by every tenant, with more than one tenant configured.
function sharedTenantList() {
  if (scopeInfo().enabled) return false;
  return tenantList().filter(function (t) { return t.valid && !t.placeholder; }).length >= 2;
}
// The tenant filter pills apply to that shared list, and to the "All tenants" view
// when findings are separated by tenant.
function allTenantsView() { return isScopeView() && archiveView.file !== "__legacy__"; }
function tenantFilterEligible() { return sharedTenantList() || (scopeInfo().enabled && allTenantsView()); }
function findingTenantKey(f) {
  const id = f._tenantId !== undefined ? f._tenantId : f.tenantId;
  return id || "__none";
}
function tenantMatches(f) {
  return !tenFilter.size || !tenantFilterEligible() || tenFilter.has(findingTenantKey(f));
}
function tenantKeyName(k) {
  if (k === "__none") return allTenantsView() ? "legacy" : "untagged";
  const t = tenantList().filter(function (x) { return x.tenantId === k; })[0];
  return t ? t.name : shortId(k);
}

function liveRow(r) {
  const stale = !!r.stale;
  const p = [];
  p.push('<div class="liverow' + (stale ? " stale" : "") + '">');
  p.push('<span class="livedot"></span>');
  p.push('<span class="liveskill">' + esc(r.skill || "investigation") + "</span>");
  p.push(tenantPill(r.tenantId));
  if (r.entity) p.push('<span class="liveent">' + esc(r.entity) + "</span>");
  const phase = stale ? "No heartbeat \u2014 session may have stopped" : (r.phase || "Working\u2026");
  // Row is a single clipped line; the tooltip carries the untruncated update so
  // hovering reveals the full text instead of the ellipsised summary.
  const phaseTip = stale ? phase : (r.phaseFull || r.phase || phase);
  p.push('<span class="livephase" title="' + esc(phaseTip) + '">' + esc(phase) + "</span>");
  p.push('<span class="livemeta">');
  if (r.todos && r.todos.total) p.push('<span class="lm">' + r.todos.done + "/" + r.todos.total + " steps</span>");
  if (r.subagents > 0) p.push('<span class="lm">' + r.subagents + " agents</span>");
  if (r.toolCount > 0) p.push('<span class="lm">' + r.toolCount + " tools</span>");
  const cost = fmtCostFine((Number(r.creditsNaiu) || 0) / 1e9);
  if (cost) p.push('<span class="lm">' + esc(cost + " " + costUnitLabel()) + "</span>");
  const started = Number(r.startedAt) || Date.now();
  p.push('<span class="lm elapsed" data-start="' + started + '">' + esc(fmtElapsed(Date.now() - started)) + "</span>");
  const sess = r.self ? "this session" : (r.sessionTitle || ("session " + String(r.sessionId || "").slice(0, 6)));
  p.push('<span class="livesess' + (r.self ? " self" : "") + '">' + esc(sess) + "</span>");
  p.push("</span></div>");
  return p.join("");
}

function queuedRow(q, idx) {
  const p = [];
  p.push('<div class="queuerow">');
  p.push('<span class="queuenum">' + (idx + 1) + "</span>");
  p.push('<span class="liveskill">' + esc(q.skill || "investigation") + "</span>");
  if (q.entity) p.push('<span class="liveent">' + esc(q.entity) + "</span>");
  p.push('<span class="livephase">Waiting for the running investigation to finish\u2026</span>');
  p.push('<span class="livemeta">');
  const sess = q.self ? "this session" : (q.sessionTitle || ("session " + String(q.sessionId || "").slice(0, 6)));
  p.push('<span class="livesess' + (q.self ? " self" : "") + '">' + esc(sess) + "</span>");
  // Only this session's process can mutate its own queue file, so a cancel
  // button on another session's entry would silently do nothing.
  if (q.self) p.push('<button class="qcancel" data-qid="' + esc(q.queueId || "") + '" title="Cancel this queued launch">\u2715</button>');
  p.push("</span></div>");
  return p.join("");
}

function recentItem(r) {
  const dur = fmtElapsed((Number(r.endedAt) || 0) - (Number(r.startedAt) || 0));
  const cost = fmtCostFine((Number(r.creditsNaiu) || 0) / 1e9);
  const p = [];
  p.push('<div class="recentitem">');
  p.push('<span class="rskill">' + esc(r.skill || "run") + "</span>");
  p.push(tenantPill(r.tenantId));
  if (r.entity) p.push("<span>" + esc(r.entity) + "</span>");
  if (!r.self) p.push('<span class="livesess">' + esc(r.sessionTitle || ("session " + String(r.sessionId || "").slice(0, 6))) + "</span>");
  p.push('<span style="margin-left:auto">' + esc(dur) + "</span>");
  if (r.toolCount) p.push("<span>" + r.toolCount + " tools</span>");
  if (cost) p.push("<span>" + esc(cost + " " + costUnitLabel()) + "</span>");
  p.push(r.recorded ? "<span>\u2713 recorded</span>" : '<span class="rwarn">\u26A0 not recorded</span>');
  p.push("</div>");
  return p.join("");
}

// Signature of everything the strip actually displays *except* elapsed time,
// which tickElapsed() already updates in place every second. Without excluding
// it, the strip HTML would differ on nearly every poll and rebuild regardless.
// costUnitLabel() is included so a currency switch still forces a redraw.
function activitySig() {
  const one = function (r) {
    return [r.sessionId, r.skill, r.entity, r.tenantId, r.phase, r.toolCount, r.subagents,
      r.creditsNaiu, r.stale ? 1 : 0, r.recorded ? 1 : 0, r.sessionTitle,
      r.todos ? (r.todos.done + "/" + r.todos.total) : ""].join("|");
  };
  return (ACTIVITY.active || []).map(one).join(";") + "#" +
    (ACTIVITY.queued || []).map(function (q) {
      return [q.queueId, q.skill, q.entity, q.sessionId].join("|");
    }).join(";") + "#" +
    (ACTIVITY.recent || []).map(one).join(";") + "#" + costUnitLabel();
}

let _lastStripSig = null;
function renderLiveStrip() {
  const el = document.getElementById("liveStrip");
  if (!el) return;
  const active = ACTIVITY.active || [];
  const queued = ACTIVITY.queued || [];
  const recent = ACTIVITY.recent || [];
  // Skip the rebuild when nothing visible changed — the 2.5s poll would
  // otherwise replace the strip's DOM continuously.
  const sig = activitySig();
  if (sig === _lastStripSig) return;
  _lastStripSig = sig;
  // Zero visual cost at rest: the strip disappears entirely when idle.
  if (!active.length && !queued.length && !recent.length) { el.style.display = "none"; el.innerHTML = ""; return; }
  el.style.display = "";
  let h = "";
  if (active.length) {
    const label = active.length === 1 ? "1 investigation running" : active.length + " investigations running";
    h += '<div class="lshead"><span>' + label + "</span></div>";
    h += active.map(liveRow).join("");
  }
  if (queued.length) {
    const qlabel = "\u23F3 " + queued.length + (queued.length === 1 ? " queued" : " queued")
      + " \u00B7 starts automatically when the current run ends";
    h += '<div class="lshead"><span>' + esc(qlabel) + "</span></div>";
    h += queued.map(queuedRow).join("");
  }
  if (recent.length) {
    const unrec = recent.filter(function (r) { return !r.recorded; }).length;
    let label = "\u23F1 " + recent.length + (recent.length === 1 ? " recent run" : " recent runs");
    if (unrec) label += " \u00B7 " + unrec + " not recorded";
    h += '<div class="recentline" id="recentToggle">' + esc(label)
      + '<span style="margin-left:auto">' + (recentOpen ? "\u25B4" : "\u25BE") + "</span></div>";
    if (recentOpen) h += "<div>" + recent.map(recentItem).join("") + "</div>";
  }
  el.innerHTML = h;
  const tog = document.getElementById("recentToggle");
  if (tog) tog.onclick = function () { recentOpen = !recentOpen; renderLiveStrip(); };
  const cancels = el.querySelectorAll(".qcancel");
  for (let i = 0; i < cancels.length; i++) {
    cancels[i].onclick = function () {
      const qid = this.getAttribute("data-qid");
      this.disabled = true;
      fetch("/api/queue/cancel", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queueId: qid })
      }).then(function () { loadActivity(); }).catch(function () { });
    };
  }
}

// Tick the elapsed counters locally so they move smoothly between server polls.
function tickElapsed() {
  const nodes = document.querySelectorAll("#liveStrip .lm.elapsed");
  if (!nodes.length) return;
  const now = Date.now();
  for (let i = 0; i < nodes.length; i++) {
    const st = Number(nodes[i].getAttribute("data-start")) || now;
    nodes[i].textContent = fmtElapsed(now - st);
  }
}

let _lastFindingsRaw = null;
let _lastScopeSig = null; // active tenant + separation flag; a change resets archive/scope views
let _tenantReloading = false;
// The "ago" field is a relative timestamp the server recomputes on every request
// ("42s ago" ticks every second), so comparing the raw body would report a
// change on nearly every poll and defeat the guard entirely. Strip it out of
// the comparison; the visible text is kept fresh client-side by refreshAgo().
function findingsSig(raw) { return raw.replace(/"ago":"[^"]*"/g, ""); }

// Mirrors relAgo() in extension.mjs so the in-place refresh matches the server.
function relAgoTs(ts) {
  const s = Math.max(0, Math.round((Date.now() - Number(ts)) / 1000));
  if (s < 60) return s + "s ago";
  const m = Math.round(s / 60);
  if (m < 60) return m + "m ago";
  return Math.round(m / 60) + "h ago";
}

// Update just the age labels — text nodes only, no DOM rebuild, no flash.
function refreshAgo() {
  const els = document.querySelectorAll(".fago[data-ts]");
  for (const el of els) {
    const t = relAgoTs(el.getAttribute("data-ts"));
    if (el.textContent !== t) el.textContent = t;
  }
}

async function loadFindings(force) {
  let raw;
  try {
    const res = await fetch("/api/findings");
    raw = await res.text();
  } catch (e) { return; }
  // Archives can change without the live ledger changing (e.g. another session
  // archived a snapshot), so poll them regardless of the guard below. It has its
  // own change check, so this costs nothing visually.
  loadArchives();
  // This polls every 5s, and renderFindings() tears down and rebuilds every card
  // (host.innerHTML = banner, then a createElement loop). Doing that on an
  // unchanged payload is what makes the panel visibly flash — so compare the
  // payload first and leave the DOM alone when nothing moved. View-state changes
  // (search, severity filter, archive switch) call renderFindings() directly and
  // are unaffected by this guard.
  const sig = findingsSig(raw);
  if (!force && sig === _lastFindingsRaw) { refreshAgo(); return; }
  _lastFindingsRaw = sig;
  try { FINDINGS = JSON.parse(raw); } catch (e) { return; }
  // The active tenant is whatever config.json says, and another window (or a
  // hand edit) can change it. This poll already runs, so piggyback on it: when
  // the tenant differs from what the header was built from, reload that state.
  if (DATA.tenants && !_tenantReloading && FINDINGS.activeTenant !== undefined &&
      String(FINDINGS.activeTenant || "") !== String(DATA.tenants.currentTenantId || "")) {
    _tenantReloading = true;
    load().finally(function () { _tenantReloading = false; });
  }
  // The active tenant (or the separate-by-tenant setting) changed: whatever
  // archive/scope view or search cache was on screen belonged to the old ledger.
  const ts = FINDINGS.tenantScope || { enabled: false };
  const tsig = (ts.enabled ? ts.tenantId : "") + "|" + (ts.enabled ? 1 : 0);
  if (_lastScopeSig !== null && _lastScopeSig !== tsig) {
    archiveView = null; ALLFINDINGS = null; _lastArchivesRaw = null;
    setLiveControlsDisabled(false);
  }
  _lastScopeSig = tsig;
  renderScopeSel();
  const n = FINDINGS.summary ? FINDINGS.summary.total : (FINDINGS.findings || []).length;
  // Live ledger changed (new run, dismiss, etc.) → drop the cross-archive cache
  // so the next global search reflects the fresh set.
  if (_lastLiveTotal !== null && _lastLiveTotal !== n) ALLFINDINGS = null;
  _lastLiveTotal = n;
  const badge = document.getElementById("findCount");
  badge.textContent = n;
  badge.classList.toggle("zero", n === 0);
  syncCompactBtn();
  if (currentView === "findings") renderFindings();
}

async function loadCostingData() {
  try {
    const res = await fetch("/api/costing");
    COSTING = await res.json();
  } catch (e) { return; }
  if (currentView === "costing") renderCosting();
  if (currentView === "skills") renderGrid();
}

function renderRoll() {
  const host = document.getElementById("findRoll");
  const src = findSource();
  const elig = tenantFilterEligible();
  // Tenant pills: one per tenant present in the findings, plus "untagged" for older
  // findings. Only worth showing when two or more are present.
  const tenKeys = [];
  if (elig) {
    const seen = {};
    for (const f of src) { const k = findingTenantKey(f); seen[k] = (seen[k] || 0) + 1; }
    Object.keys(seen).sort(function (a, b) { return seen[b] - seen[a] || tenantKeyName(a).localeCompare(tenantKeyName(b)); })
      .forEach(function (k) { tenKeys.push(k); });
  }
  const showTen = tenKeys.length >= 2;
  [...tenFilter].forEach(function (k) { if (!showTen || tenKeys.indexOf(k) < 0) tenFilter.delete(k); });
  const tenOn = showTen && tenFilter.size > 0;
  // Severity counts follow the tenant filter; tenant counts follow the severity filter.
  let by;
  if (tenOn) {
    by = {};
    for (const f of src) { if (!tenantMatches(f)) continue; const s = (f.severity || "info").toLowerCase(); by[s] = (by[s] || 0) + 1; }
  } else by = findCounts();
  const anyActive = sevFilter.size > 0;
  const total = SEV_ORDER.reduce((n, s) => n + (by[s] || 0), 0);
  // "All" clears the filters; each severity pill toggles its own inclusion in the
  // multi-select set. When one or more severities are selected, the selected pills
  // stay lit and the rest dim so the active subset stands out.
  const all = '<span class="sev-all' + (anyActive || tenOn ? "" : " active") + '" data-sev="" title="Show all findings">All ' + total + '</span>';
  const parts = SEV_ORDER.filter(s => by[s] || sevFilter.has(s)).map(s => {
    const cls = anyActive ? (sevFilter.has(s) ? " active" : " dim") : "";
    return '<span class="sev-pill sev-' + s + cls + '" data-sev="' + s + '" title="Filter to ' + s + ' findings (multi-select)">' + (by[s] || 0) + ' ' + s + '</span>';
  });
  let tens = "";
  if (showTen) {
    const cnt = {};
    for (const f of src) {
      if (anyActive && !sevFilter.has((f.severity || "info").toLowerCase())) continue;
      const k = findingTenantKey(f); cnt[k] = (cnt[k] || 0) + 1;
    }
    tens = '<span class="roll-sep"></span>' + tenKeys.map(function (k) {
      const cls = tenOn ? (tenFilter.has(k) ? " active" : " dim") : "";
      const title = k === "__none" ? "Findings recorded before tenants were tracked (multi-select)" : "Filter to " + tenantKeyName(k) + " findings (multi-select)";
      return '<span class="ten-pill' + (k === "__none" ? " none" : "") + cls + '" data-ten="' + esc(k) + '" title="' + esc(title) + '">' +
        (cnt[k] || 0) + ' ' + esc(tenantKeyName(k)) + '</span>';
    }).join("");
  }
  host.innerHTML = all + parts.join("") + tens;
  host.querySelectorAll("[data-sev]").forEach(el => {
    el.onclick = () => {
      const sev = el.getAttribute("data-sev");
      // "All" (empty data-sev) clears both filters; a severity toggles in/out of its set.
      if (!sev) { sevFilter.clear(); tenFilter.clear(); }
      else if (sevFilter.has(sev)) sevFilter.delete(sev);
      else sevFilter.add(sev);
      renderFindings();
    };
  });
  host.querySelectorAll("[data-ten]").forEach(el => {
    el.onclick = () => {
      const k = el.getAttribute("data-ten");
      if (tenFilter.has(k)) tenFilter.delete(k); else tenFilter.add(k);
      renderFindings();
    };
  });
}

// Build a lowercased searchable string covering every visible field of a finding
// so the findings-tab search box matches titles, entities, metrics, and follow-ups.
function findingHay(f) {
  const parts = [f.title, f.skill, f.scope, f.summary, f.severity];
  (f.entities || []).forEach(e => { parts.push(e.type); parts.push(e.value); });
  (f.metrics || []).forEach(m => { parts.push(m.label); parts.push(m.value); });
  (f.domains || []).forEach(d => parts.push(d));
  (f.reports || []).forEach(r => { parts.push(r.label); parts.push(r.path); });
  (f.recommended || []).forEach(r => { parts.push(r.skill); parts.push(r.entity); parts.push(r.reason); parts.push(r.prompt); });
  return parts.filter(Boolean).join(" ").toLowerCase();
}

function renderFindings() {
  syncCompactBtn();
  const host = document.getElementById("findings");
  // Cross-archive search: make sure the live+archive aggregate is loaded before
  // rendering. Show a brief placeholder, then re-render once the fetch resolves.
  if (globalActive() && ALLFINDINGS === null) {
    if (host) host.innerHTML = '<div class="empty-find"><div class="em">🔎</div><p>Searching live + archives…</p></div>';
    loadAllFindings().then(renderFindings);
    return;
  }
  renderRoll();
  const globalMode = globalActive();
  const all = findSource();
  const sevList = sevFilter.size ? all.filter(f => sevFilter.has((f.severity || "info").toLowerCase())) : all;
  const tenList = tenFilter.size ? sevList.filter(tenantMatches) : sevList;
  const list = findSearch ? tenList.filter(f => findingHay(f).includes(findSearch)) : tenList;
  // Banner: cross-archive search takes precedence, else the read-only archive
  // snapshot banner, else nothing (plain live view).
  const archN = ARCHIVES.length;
  const banner = globalMode
    ? '<div class="arc-banner glob"><span class="ab-t">🔎 Live + ' + archN + ' archive' + (archN === 1 ? '' : 's') + '</span>' +
      '<span class="ab-meta">' + list.length + ' match' + (list.length === 1 ? '' : 'es') + ' for “' + esc(findSearch) + '”</span>' +
      '<button class="btn ghost ab-back" id="globOff">✕ Live only</button></div>'
    : (archiveView
      ? (isScopeView()
        ? '<div class="arc-banner"><span class="ab-t">' + (archiveView.file === "__legacy__" ? "📦 Legacy (unassigned)" : "🌐 All tenants") + '</span>' +
          '<span class="ab-meta">read-only · ' + (archiveView.count != null ? archiveView.count : (archiveView.findings || []).length) + ' findings incl. archives</span>' +
          '<button class="btn ghost ab-back" id="arcBack">↩ Back to live</button></div>'
        : '<div class="arc-banner"><span class="ab-t">' + (archiveView.legacy ? '📦 Legacy archived snapshot' : '🗄️ Archived snapshot') + '</span>' +
        '<span class="ab-meta">' + esc(archiveView.stamp || archiveView.file || "") +
        ' · ' + (archiveView.count != null ? archiveView.count : (archiveView.findings || []).length) + ' findings</span>' +
        '<button class="btn ghost ab-back" id="arcBack">↩ Back to live</button></div>')
      : "");
  if (!all.length) {
    host.innerHTML = banner +
      '<div class="empty-find"><div class="em">🛰️</div>' +
      '<p>No findings ' + (archiveView ? 'in this archive.' : 'recorded yet.') + '</p>' +
      (archiveView ? '' :
        '<p style="font-size:12px">Run a skill, then the agent pushes its result here via the ' +
        '<code>record_finding</code> action — with one-click follow-up hunts.</p>') + '</div>';
    wireArcBack();
    return;
  }
  if (!list.length) {
    const bits = [];
    if (sevFilter.size) bits.push('<b>' + esc([...sevFilter].join(", ")) + '</b>');
    if (tenFilter.size) bits.push('<b>' + esc([...tenFilter].map(tenantKeyName).join(", ")) + '</b>');
    if (findSearch) bits.push('matching <b>' + esc(findSearch) + '</b>');
    host.innerHTML = banner +
      '<div class="empty-find"><div class="em">🔍</div>' +
      '<p>No ' + (bits.length ? bits.join(" findings ") : "") + ' findings' +
      (globalMode ? ' across live + archives' : '') + '.</p>' +
      '<p style="font-size:12px">Clear the search or click <b>All</b> above to see everything.</p></div>';
    wireArcBack();
    return;
  }
  host.innerHTML = banner;
  wireArcBack();
  // In global (cross-archive) mode and while browsing an archive, cards are
  // read-only: mutating an archived snapshot from a search result is confusing.
  const readOnly = archiveView || globalMode;
  for (const f of list) {
    const sev = (f.severity || "info").toLowerCase();
    const card = document.createElement("div");
    card.className = "finding b-" + sev;
    if (f.id) card.dataset.fid = f.id;

    const metrics = (f.metrics || []).map(m =>
      '<span class="metric m-' + (m.severity || "") + '">' + esc(m.label) + ' <b>' + esc(m.value) + '</b></span>').join("");
    const ents = (f.entities || []).map(e =>
      '<span class="ent">' + esc(e.type) + ': ' + esc(e.value) + '</span>').join("");

    const reports = (f.reports || []).map(r => {
      const label = r.label || (r.path || "").split(/[\\/]/).pop();
      return '<button class="rep" data-path="' + esc(r.path) + '" data-label="' + esc(label) +
        '" title="' + esc(r.path) + '">📄 ' + esc(label) + '</button>';
    }).join("");

    const recs = (f.recommended || []).map((r, i) => {      const label = r.skill + (r.entity ? ' → ' + r.entity : '');
      // Visible reason is clamped to 2 lines; hovering shows the full summary text.
      const why = r.reason ? '<span class="why" title="' + esc(r.reason) + '">' + esc(r.reason) + '</span>' : '';
      const tailored = r.prompt && r.prompt.trim();
      // Hover title previews the exact prompt that will be sent to chat.
      const tip = tailored ? esc(r.prompt) : 'Generic prompt composed from the manifest';
      const tag = tailored ? '<span class="tuned" title="Tailored to this finding">✎</span>' : '';
      return '<span class="rec"><button data-ri="' + i + '" title="' + tip +
        '">▶ ' + esc(label) + tag + '</button>' + why + '</span>';
    }).join("");

    const credAic = (Number(f.creditsNaiu) || 0) / 1e9;
    const credV = fmtCostFine(credAic);
    const credChip = credV
      ? '<span class="fcredits" title="' + esc("Estimated cost of this investigation \u00b7 " + fmtCredits(f.creditsNaiu) + " AIC consumed (assistant.usage telemetry)") + '">\u26A1 ' + credV + ' ' + esc(costUnitLabel()) + '</span>'
      : "";

    // In global search results, a source badge marks whether each card is from
    // the live ledger or a specific archive snapshot.
    const srcBadge = globalMode
      ? (f._sourceFile
        ? '<span class="fsrc" title="Archived snapshot: ' + esc(f._sourceFile) + '">\uD83D\uDDC4\uFE0F ' + esc(f._source || 'Archive') + '</span>'
        : '<span class="fsrc live" title="From the live ledger">Live</span>')
      : (isScopeView() && f._source
        ? '<span class="fsrc' + (f._sourceFile ? '' : ' live') + '" title="' + esc(f._sourceFile ? 'Archived snapshot: ' + f._sourceFile : 'Live ledger') + '">' + esc(f._source) + '</span>'
        : "");

    card.innerHTML =
      (readOnly ? '' : '<span class="farch" title="Archive this finding (moves it to today\\u2019s Quick archive)">\uD83D\uDDC4\uFE0F</span><span class="dismiss" title="Dismiss">×</span>') +
      '<div class="fh"><span class="ftitle">' + esc(f.title) + '</span>' +
      '<span class="fskill">' + esc(f.skill) + '</span>' +
      findingTenantBadge(f) +
      srcBadge +
      credChip +
      '<button class="frun" title="Compose an editable prompt seeded with this finding">▶ Investigate</button>' +
      '<span class="fmeta">' + esc(f.scope || "") +
        (f.ago ? ' · <span class="fago"' + (f.ts ? ' data-ts="' + Number(f.ts) + '"' : "") + '>' + esc(f.ago) + '</span>' : "") +
      '</span></div>' +
      (f.summary ? '<div class="fsum">' + esc(f.summary) + '</div>' : "") +
      (metrics ? '<div class="fchips">' + metrics + '</div>' : "") +
      (ents ? '<div class="fchips">' + ents + '</div>' : "") +
      (reports ? '<div class="freports"><span class="lbl">Reports</span>' + reports + '</div>' : "") +
      (recs ? '<div class="frecs"><div class="lbl">Recommended follow-ups</div>' + recs + '</div>' : "");

    const dismissEl = card.querySelector(".dismiss");
    if (dismissEl) dismissEl.onclick = () => dismissFinding(f.id);
    const archEl = card.querySelector(".farch");
    if (archEl) archEl.onclick = () => archiveOne(f.id);
    card.querySelectorAll(".rec button").forEach(b => {
      b.onclick = () => {
        const r = (f.recommended || [])[Number(b.dataset.ri)] || {};
        run(r.skill, r.entity || "", r.prompt || "");
      };
    });
    card.querySelectorAll(".rep").forEach(b => {
      b.onclick = () => openReport(b.dataset.path, b.dataset.label);
    });
    card.querySelector(".frun").onclick = () => runFinding(f);

    const row = document.createElement("div");
    row.className = "finding-row";
    const tcol = document.createElement("div");
    tcol.className = "ftime b-" + sev;
    if (f.ts) {
      const st = fmtStamp(f.ts);
      tcol.innerHTML = '<span class="ft-day">' + esc(st.day) + '</span><span class="ft-time">' + esc(st.time) + '</span>';
      tcol.title = new Date(f.ts).toLocaleString() + (f.ago ? " · " + f.ago : "");
    } else {
      tcol.innerHTML = '<span class="ft-day">—</span>';
    }
    row.appendChild(tcol);
    row.appendChild(card);
    host.appendChild(row);
  }
}

// Wire the banner buttons: "↩ Back to live" (archive browse) and "✕ Live only"
// (cross-archive search). Both return to the plain live findings view.
function wireArcBack() {
  const b = document.getElementById("arcBack");
  if (b) b.onclick = () => exitArchive();
  const g = document.getElementById("globOff");
  if (g) g.onclick = () => setSearchArchives(false);
}

// Toggle cross-archive search on/off, persist the choice, and refresh the view.
function setSearchArchives(on) {
  searchArchives = !!on;
  try { localStorage.setItem("mc.searchArchives", searchArchives ? "1" : "0"); } catch (e) {}
  const btn = document.getElementById("findArch");
  if (btn) btn.classList.toggle("on", searchArchives);
  const inp = document.getElementById("findSearch");
  if (inp) inp.placeholder = searchArchives ? "Search findings + archives…" : "Search findings…";
  // Warm the aggregate cache when enabling with a term already typed.
  if (searchArchives && findSearch && ALLFINDINGS === null) { loadAllFindings().then(renderFindings); return; }
  renderFindings();
}

// --- Tenant scope picker (only when "Separate findings by tenant" is on) ---
// "All tenants" and "Legacy" reuse the read-only archive view: same banner,
// same disabled mutation buttons, same "Back to live" exit.
function scopeInfo() { return (FINDINGS && FINDINGS.tenantScope) || { enabled: false }; }
function isScopeView() { return !!(archiveView && String(archiveView.file || "").indexOf("__") === 0); }

function renderScopeSel() {
  const sel = document.getElementById("scopeSel");
  if (!sel) return;
  const s = scopeInfo();
  sel.style.display = s.enabled ? "" : "none";
  if (!s.enabled) return;
  const legacyN = s.legacy ? (s.legacy.live || 0) + (s.legacy.archives || 0) : 0;
  const opts = ['<option value="">📍 ' + esc(s.name || "This tenant") + '</option>', '<option value="all">🌐 All tenants</option>'];
  if (legacyN || (isScopeView() && archiveView.file === "__legacy__")) opts.push('<option value="legacy">📦 Legacy (unassigned)</option>');
  const html = opts.join("");
  if (sel.getAttribute("data-sig") !== html) { sel.innerHTML = html; sel.setAttribute("data-sig", html); }
  sel.value = isScopeView() ? (archiveView.file === "__legacy__" ? "legacy" : "all") : "";
  sel.classList.toggle("active", isScopeView());
}

async function viewScope(which) {
  if (!which) { exitArchive(); return; }
  try {
    const res = await fetch("/api/findings/scope?scope=" + encodeURIComponent(which));
    if (!res.ok) throw new Error("scope unavailable");
    archiveView = await res.json();
  } catch (e) {
    toast("Could not load " + which + " findings");
    archiveView = null;
  }
  setLiveControlsDisabled(!!archiveView);
  renderArchiveSel();
  renderScopeSel();
  renderFindings();
}
document.getElementById("scopeSel").onchange = function () { viewScope(this.value); };

// Populate the archive-browser dropdown. First option returns to the live
// ledger; the rest are snapshots newest-first.
function renderArchiveSel() {
  const sel = document.getElementById("archiveSel");
  if (!sel) return;
  const opts = ['<option value="">📁 Live findings</option>'];
  for (const a of ARCHIVES) {
    const label = (a.stamp || a.file) + (a.count != null ? " · " + a.count : "");
    opts.push('<option value="' + esc(a.file) + '">🗄️ ' + esc(label) + '</option>');
  }
  // Archives from before tenant separation: browsable one file at a time (read-only), not only as the combined Legacy view.
  if (LEGACY_ARCHIVES.length) {
    opts.push('<optgroup label="📦 Legacy (before tenant separation) · ' + LEGACY_ARCHIVES.length + '">');
    for (const a of LEGACY_ARCHIVES) {
      const label = (a.stamp || a.file) + (a.count != null ? " · " + a.count : "");
      opts.push('<option value="legacy:' + esc(a.file) + '">🗄️ ' + esc(label) + '</option>');
    }
    opts.push('</optgroup>');
  }
  sel.innerHTML = opts.join("");
  sel.value = isScopeView() ? "" : (archiveView ? (archiveView.legacy ? "legacy:" : "") + archiveView.file : "");
  sel.classList.toggle("active", !!archiveView && !isScopeView());
  // No snapshots yet → dim the control but keep it visible for discoverability.
  sel.disabled = ARCHIVES.length === 0 && LEGACY_ARCHIVES.length === 0 && !archiveView;
}

let _lastArchivesRaw = null;
async function loadArchives() {
  let raw;
  try {
    const res = await fetch("/api/findings/archives");
    raw = await res.text();
  } catch (e) {
    if (ARCHIVES.length || LEGACY_ARCHIVES.length) { ARCHIVES = []; LEGACY_ARCHIVES = []; renderArchiveSel(); }
    return;
  }
  // Rebuilding the archive <select> on every 5s poll also closes it mid-click.
  if (raw === _lastArchivesRaw) return;
  _lastArchivesRaw = raw;
  try {
    const j = JSON.parse(raw);
    ARCHIVES = (j && j.archives) || [];
    LEGACY_ARCHIVES = (j && j.legacyArchives) || [];
  } catch (e) { ARCHIVES = []; LEGACY_ARCHIVES = []; }
  renderArchiveSel();
}

// Fetch and display a read-only archive snapshot. Live ledger stays intact.
// A value of "legacy:<file>" opens a snapshot from the pre-separation ledger.
async function viewArchive(value) {
  if (!value) { exitArchive(); return; }
  const legacy = String(value).indexOf("legacy:") === 0;
  const file = legacy ? String(value).slice(7) : value;
  try {
    const res = await fetch("/api/findings/archive?file=" + encodeURIComponent(file) + (legacy ? "&scope=legacy" : ""));
    if (!res.ok) throw new Error("not found");
    archiveView = await res.json();
  } catch (e) {
    toast("Could not open archive");
    archiveView = null;
  }
  setLiveControlsDisabled(!!archiveView);
  renderScopeSel();
  renderArchiveSel();
  renderFindings();
}

// Return to the live ledger from an archive snapshot.
function exitArchive() {
  archiveView = null;
  setLiveControlsDisabled(false);
  renderScopeSel();
  renderArchiveSel();
  renderFindings();
}

// The Compact / Clear buttons act on the live ledger, so disable them while an
// archive snapshot is on screen to avoid confusing mutations.
function setLiveControlsDisabled(disabled) {
  ["findClear", "findCompact"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.disabled = disabled;
  });
}

// Format nano-AI units as a compact AIC (AI credits) figure. Returns "" when
// no usage was recorded so the chip is omitted entirely.
function fmtCredits(naiu) {
  const aiu = (Number(naiu) || 0) / 1e9;
  if (aiu <= 0) return "";
  if (aiu >= 100) return String(Math.round(aiu));
  if (aiu >= 1) return aiu.toFixed(1);
  if (aiu >= 0.01) return aiu.toFixed(2);
  return "<0.01";
}

// ---- Costing tab ----
// Reads from the persistent costing ledger (/api/costing) so cost history
// survives findings pruning/clearing. Falls back to credited findings if the
// costing store hasn't loaded yet. Each row: { ts, creditsNaiu, skill }.
function costRows() {
  let src = (COSTING.costing && COSTING.costing.length) ? COSTING.costing : null;
  if (!src) src = (FINDINGS.findings || []).filter(f => Number(f.creditsNaiu) > 0);
  let rows = src
    .filter(r => Number(r.creditsNaiu) > 0)
    .map(r => ({ ts: Number(r.ts) || 0, aic: Number(r.creditsNaiu) / 1e9, skill: r.skill || "unknown", model: r.model || "unknown" }));
  if (costModel !== "__all") rows = rows.filter(r => r.model === costModel);
  return rows;
}
// Distinct models present in the cost ledger (for the Model filter dropdown), sorted by spend desc.
function costModels() {
  let src = (COSTING.costing && COSTING.costing.length) ? COSTING.costing : (FINDINGS.findings || []);
  const m = new Map();
  for (const r of src) {
    if (!(Number(r.creditsNaiu) > 0)) continue;
    const k = r.model || "unknown";
    m.set(k, (m.get(k) || 0) + Number(r.creditsNaiu));
  }
  return Array.from(m.entries()).sort((a, b) => b[1] - a[1]).map(e => e[0]);
}
// Rebuild the Model filter <option>s from the ledger, preserving the current selection.
// If the previously selected model is gone from the data, fall back to "All models".
function syncCostModelOptions() {
  const sel = document.getElementById("costModelSel");
  if (!sel) return;
  const models = costModels();
  if (costModel !== "__all" && models.indexOf(costModel) === -1) costModel = "__all";
  const opts = ['<option value="__all">All models</option>']
    .concat(models.map(md => '<option value="' + esc(md) + '">' + esc(md) + "</option>"));
  const joined = opts.join("");
  if (sel.getAttribute("data-sig") !== joined) {
    sel.innerHTML = joined;
    sel.setAttribute("data-sig", joined);
  }
  sel.value = costModel;
}
function fmtAic(v) { return Math.round(v).toLocaleString(); }
// GitHub Copilot usage-based billing: 1 AI Credit = $0.01 USD (overage rate, eff. 2026-06-01).
// Source: https://docs.github.com/en/copilot/reference/copilot-billing/models-and-pricing
const USD_PER_AIC = 0.01;
// Display currencies (rate = units per 1 USD; FX snapshot ~2026-08-30, display-only).
// dec = decimal places for sub-thousand amounts; JPY carries no fractional unit.
const CURRENCIES = {
  usd: { symbol: "$", perUsd: 1, dec: 2 },
  eur: { symbol: "\u20AC", perUsd: 0.8627, dec: 2 },
  gbp: { symbol: "\u00A3", perUsd: 0.7383, dec: 2 },
  jpy: { symbol: "\u00A5", perUsd: 159.80, dec: 0 },
  cad: { symbol: "CA$", perUsd: 1.3891, dec: 2 },
  aud: { symbol: "A$", perUsd: 1.3949, dec: 2 },
};
function costCur() { return CURRENCIES[costUnit] || null; }
function costUnitSuffix() { return costUnit === "aic" ? " AIC" : ""; }
// Unit label shown alongside a cost figure (AIC or the active currency code,
// e.g. "USD"), so per-item/avg badges always name the currency, not just its symbol.
function costUnitLabel() { return costUnit === "aic" ? "AIC" : costUnit.toUpperCase(); }
// Currency-aware per-item cost formatter for compact badges (skill cards/list,
// findings chips). Preserves sub-AIC precision for AIC and converts to the
// active display currency otherwise. Returns "" for non-positive input.
function fmtCostFine(aic) {
  aic = Number(aic) || 0;
  if (aic <= 0) return "";
  const cur = costCur();
  if (!cur) {
    if (aic >= 100) return Math.round(aic).toLocaleString();
    if (aic >= 1) return aic.toFixed(1);
    if (aic >= 0.01) return aic.toFixed(2);
    return "<0.01";
  }
  const amt = aic * USD_PER_AIC * cur.perUsd;
  if (cur.dec === 0) return cur.symbol + Math.round(amt).toLocaleString();
  if (amt >= 1000) return cur.symbol + Math.round(amt).toLocaleString();
  if (amt >= 0.01) return cur.symbol + amt.toFixed(2);
  return cur.symbol + "<0.01";
}
// Format an AIC amount in the active display unit. compact = terser form for chart axes/bar labels.
function fmtCost(aic, compact) {
  const cur = costCur();
  if (cur) {
    const amt = (Number(aic) || 0) * USD_PER_AIC * cur.perUsd;
    if (compact) {
      if (cur.dec === 0) return cur.symbol + Math.round(amt).toLocaleString();
      return amt >= 10 ? cur.symbol + Math.round(amt).toLocaleString() : cur.symbol + amt.toFixed(2);
    }
    if (amt >= 1000) return cur.symbol + Math.round(amt).toLocaleString();
    return cur.symbol + (cur.dec === 0 ? Math.round(amt).toLocaleString() : amt.toFixed(2));
  }
  return Math.round(aic).toLocaleString();
}
function niceCeil(v) {
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / p;
  const m = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10;
  return m * p;
}
function dayKey(ts) { const d = new Date(ts); d.setHours(0, 0, 0, 0); return d.getTime(); }
function weekKey(ts) { const d = new Date(ts); d.setHours(0, 0, 0, 0); const dow = (d.getDay() + 6) % 7; d.setDate(d.getDate() - dow); return d.getTime(); }
function monthKey(ts) { const d = new Date(ts); return new Date(d.getFullYear(), d.getMonth(), 1).getTime(); }
function bucketLabel(k, period) {
  const d = new Date(k);
  if (period === "month") return d.toLocaleDateString(undefined, { month: "short", year: "2-digit" });
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
function bucketSub(k, period) {
  const d = new Date(k);
  if (period === "month") return d.toLocaleDateString(undefined, { month: "long", year: "numeric" });
  if (period === "week") return "Week of " + d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
  return d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric", year: "numeric" });
}
function buildBuckets(rows, period) {
  const keyFn = period === "month" ? monthKey : period === "week" ? weekKey : dayKey;
  const m = new Map();
  let minKey = null;
  for (const r of rows) {
    const k = keyFn(r.ts);
    m.set(k, (m.get(k) || 0) + r.aic);
    if (minKey === null || k < minKey) minKey = k;
  }
  if (minKey === null) return [];
  const nowKey = keyFn(Date.now());
  const next = (kk) => {
    const d = new Date(kk);
    if (period === "month") return new Date(d.getFullYear(), d.getMonth() + 1, 1).getTime();
    d.setDate(d.getDate() + (period === "week" ? 7 : 1));
    return d.getTime();
  };
  const keys = [];
  let k = minKey, guard = 0;
  while (k <= nowKey && guard < 500) { keys.push(k); k = next(k); guard++; }
  const cap = period === "day" ? 30 : 12;
  return keys.slice(-cap).map(kk => ({ key: kk, value: m.get(kk) || 0, label: bucketLabel(kk, period), sub: bucketSub(kk, period) }));
}
function projectBuckets(hist, period, count) {
  if (hist.length < 2) return [];
  // Fit the trend on complete buckets only — drop the last (current, partial) bucket when we can.
  const basis = hist.length >= 3 ? hist.slice(0, -1) : hist.slice();
  const fit = Math.min(6, basis.length);
  const xs = [], ys = [];
  for (let i = basis.length - fit; i < basis.length; i++) { xs.push(i); ys.push(basis[i].value); }
  const nP = xs.length;
  let sx = 0, sy = 0, sxx = 0, sxy = 0;
  for (let i = 0; i < nP; i++) { sx += xs[i]; sy += ys[i]; sxx += xs[i] * xs[i]; sxy += xs[i] * ys[i]; }
  const denom = (nP * sxx - sx * sx) || 1;
  const slope = (nP * sxy - sx * sy) / denom;
  const inter = (sy - slope * sx) / nP;
  const maxHist = Math.max.apply(null, hist.map(b => b.value)) || 0;
  const cap = maxHist > 0 ? maxHist * 4 : Infinity;
  const nextKey = (kk) => {
    const d = new Date(kk);
    if (period === "month") return new Date(d.getFullYear(), d.getMonth() + 1, 1).getTime();
    d.setDate(d.getDate() + (period === "week" ? 7 : 1));
    return d.getTime();
  };
  const out = [];
  let k = nextKey(hist[hist.length - 1].key);
  for (let j = 1; j <= count; j++) {
    const x = (hist.length - 1) + j;
    let v = inter + slope * x;
    if (!(v > 0)) v = 0;
    if (v > cap) v = cap;
    out.push({ key: k, value: v, label: bucketLabel(k, period), sub: bucketSub(k, period), proj: true });
    k = nextKey(k);
  }
  return out;
}
function costBars(buckets) {
  if (!buckets.length) return '<div class="cost-empty">No costed findings yet.</div>';
  const W = 720, H = 240, padL = 46, padR = 12, padT = 16, padB = 44;
  const x0 = padL, x1 = W - padR, y1 = H - padB;
  const plotW = x1 - x0, plotH = y1 - padT;
  const maxV = Math.max.apply(null, buckets.map(b => b.value));
  const top = niceCeil(maxV);
  const n = buckets.length, slot = plotW / n;
  const bw = Math.max(4, Math.min(46, slot * 0.62));
  const yFor = v => y1 - (v / top) * plotH;
  let s = "";
  const ticks = [0, 0.25, 0.5, 0.75, 1];
  for (const t of ticks) {
    const yy = y1 - t * plotH, val = Math.round(top * t);
    s += '<line x1="' + x0 + '" y1="' + yy.toFixed(1) + '" x2="' + x1 + '" y2="' + yy.toFixed(1) + '" class="cg"/>';
    s += '<text x="' + (x0 - 6) + '" y="' + (yy + 3.5).toFixed(1) + '" class="cyl" text-anchor="end">' + fmtCost(val, true) + "</text>";
  }
  const showEvery = n <= 16 ? 1 : Math.ceil(n / 12);
  buckets.forEach((b, i) => {
    const cx = x0 + slot * i + slot / 2, bx = cx - bw / 2, by = yFor(b.value), bh = y1 - by;
    const cls = b.proj ? "cbarp" : "cbar";
    const tip = b.proj ? " (projected)" : "";
    if (b.value > 0 && bh > 0) {
      s += '<rect x="' + bx.toFixed(1) + '" y="' + by.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(2, bh).toFixed(1) + '" rx="3" class="' + cls + '"><title>' + esc(b.sub) + " \u2014 " + fmtCost(b.value) + esc(costUnitSuffix()) + tip + '</title></rect>';
      if (n <= 16) s += '<text x="' + cx.toFixed(1) + '" y="' + (by - 4).toFixed(1) + '" class="' + (b.proj ? "cbvp" : "cbv") + '" text-anchor="middle">' + fmtCost(b.value, true) + "</text>";
    }
    if (i % showEvery === 0) s += '<text x="' + cx.toFixed(1) + '" y="' + (y1 + 16) + '" class="cxl" text-anchor="middle">' + esc(b.label) + "</text>";
  });
  return '<svg viewBox="0 0 ' + W + " " + H + '" class="costsvg" preserveAspectRatio="xMidYMid meet"><defs><linearGradient id="cbg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffd479"/><stop offset="1" stop-color="#b8860b"/></linearGradient><linearGradient id="cbgP" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7aa2ff"/><stop offset="1" stop-color="#3b5bdb"/></linearGradient></defs>' + s + "</svg>";
}
// All-time avg AIC/run per skill, from the persistent cost ledger (falls back to
// findings). Independent of the costing-tab Model filter — this is a general card
// stat. Returns Map skill -> { avg (AIC), n }.
function skillCostAvg() {
  const src = (COSTING.costing && COSTING.costing.length) ? COSTING.costing : (FINDINGS.findings || []);
  const m = new Map();
  for (const r of src) {
    if (!(Number(r.creditsNaiu) > 0)) continue;
    const k = r.skill || "unknown";
    const e = m.get(k) || { aic: 0, n: 0 };
    e.aic += Number(r.creditsNaiu) / 1e9; e.n += 1;
    m.set(k, e);
  }
  const out = new Map();
  for (const [k, e] of m) out.set(k, { avg: e.aic / Math.max(1, e.n), n: e.n });
  return out;
}
function costBySkill(rows) {
  const m = new Map();
  for (const r of rows) {
    const e = m.get(r.skill) || { aic: 0, n: 0 };
    e.aic += r.aic; e.n += 1;
    m.set(r.skill, e);
  }
  const avg = costSkillMode === "avg";
  const arr = Array.from(m.entries())
    .map(e => ({ skill: e[0], val: avg ? e[1].aic / Math.max(1, e[1].n) : e[1].aic, n: e[1].n }))
    .sort((a, b) => b.val - a.val);
  if (!arr.length) return '<div class="cost-empty">No costed findings in view.</div>';
  const max = arr[0].val || 1;
  return arr.slice(0, 14).map(x => {
    const pct = Math.max(2, (x.val / max) * 100);
    const runs = avg ? ' title="' + esc(x.skill + " — avg over " + x.n + " run" + (x.n === 1 ? "" : "s")) + '"' : ' title="' + esc(x.skill) + '"';
    return '<div class="csrow"><span class="csk"' + runs + ">" + esc(x.skill) + "</span>" +
      '<span class="csbarwrap"><span class="csbar" style="width:' + pct.toFixed(1) + '%"></span></span>' +
      '<span class="csv">' + fmtCost(x.val) + "</span></div>";
  }).join("");
}
function renderCosting() {
  syncCostModelOptions();
  const rows = costRows();
  const now = new Date();
  const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const dow = (now.getDay() + 6) % 7;
  const weekStart = midnight - dow * 86400000;
  const monthStart = new Date(now.getFullYear(), now.getMonth(), 1).getTime();
  const sumSince = t => rows.filter(r => r.ts >= t).reduce((a, r) => a + r.aic, 0);
  const cntSince = t => rows.filter(r => r.ts >= t).length;
  const all = rows.reduce((a, r) => a + r.aic, 0);
  const kpis = [
    { label: "Today", v: sumSince(midnight), c: cntSince(midnight) },
    { label: "This week", v: sumSince(weekStart), c: cntSince(weekStart) },
    { label: "This month", v: sumSince(monthStart), c: cntSince(monthStart) },
    { label: "All-time", v: all, c: rows.length },
  ];
  const sfx = costUnitSuffix();
  document.getElementById("costKpis").innerHTML = kpis.map(k =>
    '<div class="kpi"><div class="kpi-l">' + esc(k.label) + '</div><div class="kpi-v">' + fmtCost(k.v) +
    (costUnit === "aic" ? ' <span class="kpi-u">AIC</span>' : "") +
    '</div><div class="kpi-s">' + k.c + " finding" + (k.c === 1 ? "" : "s") + "</div></div>").join("");
  const buckets = buildBuckets(rows, costPeriod);
  const proj = projectBuckets(buckets, costPeriod, 3);
  const titles = { day: "Daily AI credit usage", week: "Weekly AI credit usage", month: "Monthly AI credit usage" };
  const unit = { day: "days", week: "weeks", month: "months" };
  document.getElementById("costTrendTitle").textContent = titles[costPeriod] + (costUnit === "aic" ? "" : " (" + costUnit.toUpperCase() + ")");
  const winTotal = buckets.reduce((a, b) => a + b.value, 0);
  document.getElementById("costTrendSub").textContent = buckets.length
    ? fmtCost(winTotal) + sfx + " across " + buckets.length + " " + unit[costPeriod] +
      (proj.length ? " \u00b7 " + proj.length + " " + unit[costPeriod] + " projected" : "") : "";
  document.getElementById("costTrend").innerHTML = costBars(buckets.concat(proj));
  let scopeRows = rows;
  if (buckets.length) { const from = buckets[0].key; scopeRows = rows.filter(r => r.ts >= from); }
  document.getElementById("costBySkill").innerHTML = costBySkill(scopeRows);
  const skillSub = document.getElementById("costSkillSub");
  if (skillSub) {
    const unitWord = costUnit === "aic" ? "AIC" : costUnit.toUpperCase();
    skillSub.textContent = (costSkillMode === "avg" ? "avg " + unitWord + " / run" : "total " + unitWord) + " in view window";
  }
  const rate = document.getElementById("costRate");
  if (rate) {
    const cur = costCur();
    rate.textContent = cur ? "@ " + cur.symbol + (+(USD_PER_AIC * cur.perUsd).toFixed(4)) + " / AIC" : "";
  }
  document.getElementById("costScope").textContent = rows.length
    ? "avg " + fmtCost(all / Math.max(1, rows.length)) + sfx + " / finding" : "no costed findings yet";
}

// Short absolute stamp for the findings timeline gutter (e.g. "Aug 28" / "3:52 PM").
function fmtStamp(ts) {  const d = new Date(ts);
  return {
    day: d.toLocaleDateString(undefined, { month: "short", day: "numeric" }),
    time: d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }),
  };
}

// Compose an editable, freeform prompt seeded with a finding's context, then open
// the tailor-before-send modal — mirrors the Queries "Run with context" flow so an
// analyst can pick a finding and drive an ad-hoc follow-up investigation.
function runFinding(f) {
  const lines = [];
  lines.push("- Title: " + (f.title || ""));
  if (f.severity) lines.push("- Severity: " + f.severity);
  if (f.skill) lines.push("- Source skill: " + f.skill);
  if (f.scope) lines.push("- Scope: " + f.scope);
  if (f.ts) lines.push("- Recorded: " + new Date(f.ts).toLocaleString());
  if (f.summary) lines.push("- Summary: " + f.summary);
  const ents = (f.entities || []).map(e => e.type + ": " + e.value);
  if (ents.length) lines.push("- Entities: " + ents.join(", "));
  const reps = (f.reports || []).filter(r => r && r.path)
    .map(r => "- " + r.path + (r.label ? " \u2014 " + r.label : ""));
  let starter =
    '[Describe how you want to investigate or act on this finding \u2014 e.g. "Confirm remediation held and check for lateral movement"]\\n\\n' +
    "Context \u2014 investigation finding recorded in Mission Control:\\n" +
    lines.join("\\n");
  if (reps.length) starter += "\\n\\nReference report file(s) \u2014 read them for full detail:\\n" + reps.join("\\n");
  const t = f.title || "Finding";
  const label = "\uD83C\uDFAF " + (t.length > 42 ? t.slice(0, 42) + "\u2026" : t);
  composeStarter(label, starter);
}

// POST a freeform starter to /api/compose (applies memory directive etc.) and open
// the editable compose modal. Shared by runFinding and the Queries "Run with context".
async function composeStarter(label, starter) {
  try {
    const res = await fetch("/api/compose", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skill: "", entity: "", prompt: starter }),
    });
    const j = await res.json();
    if (j.ok) openCompose(label, "", j.prompt);
    else toast("\u26A0\uFE0F " + (j.error || "could not compose prompt"));
  } catch (e) { toast("\u26A0\uFE0F " + e.message); }
}

async function dismissFinding(id) {
  try {
    const res = await fetch("/api/findings/dismiss", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }),
    });
    FINDINGS = await res.json();
    document.getElementById("findCount").textContent = FINDINGS.summary ? FINDINGS.summary.total : 0;
    renderFindings();
  } catch (e) { toast("⚠️ " + e.message); }
}

// Per-card archive: preserves the finding to today's rolling "Quick archive"
// file, then removes it from the live view. Refreshes the archive dropdown so
// the snapshot is immediately browsable without a reload.
async function archiveOne(id) {
  try {
    const res = await fetch("/api/findings/archive-one", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id }),
    });
    const data = await res.json();
    FINDINGS = data;
    if (Array.isArray(data.archives)) { ARCHIVES = data.archives; renderArchiveSel(); }
    document.getElementById("findCount").textContent = FINDINGS.summary ? FINDINGS.summary.total : 0;
    renderFindings();
    toast("\uD83D\uDDC4\uFE0F Archived to Quick archive");
  } catch (e) { toast("⚠️ " + e.message); }
}

document.getElementById("tab-skills").onclick = () => switchView("skills");
document.getElementById("tab-findings").onclick = () => switchView("findings");
document.getElementById("tab-queries").onclick = () => switchView("queries");
document.getElementById("tab-costing").onclick = () => switchView("costing");
document.getElementById("tab-reports").onclick = () => switchView("reports");
document.getElementById("tab-perception").onclick = () => switchView("perception");
(function wireCostPeriod() {
  const seg = document.getElementById("costPeriodToggle");
  if (!seg) return;
  seg.querySelectorAll("button").forEach(b => {
    b.onclick = () => {
      costPeriod = b.dataset.p;
      seg.querySelectorAll("button").forEach(x => x.classList.toggle("on", x === b));
      try { localStorage.setItem("mc.costPeriod", costPeriod); } catch (e) {}
      renderCosting();
    };
  });
  try {
    const saved = localStorage.getItem("mc.costPeriod");
    if (saved && (saved === "day" || saved === "week" || saved === "month")) {
      costPeriod = saved;
      seg.querySelectorAll("button").forEach(x => x.classList.toggle("on", x.dataset.p === saved));
    }
  } catch (e) {}
  const sel = document.getElementById("costUnitSel");
  if (sel) {
    try {
      const su = localStorage.getItem("mc.costUnit");
      if (su === "aic" || CURRENCIES[su]) { costUnit = su; sel.value = su; }
    } catch (e) {}
    sel.onchange = () => {
      costUnit = CURRENCIES[sel.value] ? sel.value : "aic";
      try { localStorage.setItem("mc.costUnit", costUnit); } catch (e) {}
      renderCosting();
      renderGrid(); // skill-card avg badges follow the currency selection
      renderFindings(); // findings cost chips follow the currency selection too
      renderLiveStrip(); // live per-run cost follows it as well
    };
  }
  const modeSel = document.getElementById("costSkillMode");
  if (modeSel) {
    try {
      const sm = localStorage.getItem("mc.costSkillMode");
      if (sm === "total" || sm === "avg") { costSkillMode = sm; modeSel.value = sm; }
    } catch (e) {}
    modeSel.onchange = () => {
      costSkillMode = modeSel.value === "avg" ? "avg" : "total";
      try { localStorage.setItem("mc.costSkillMode", costSkillMode); } catch (e) {}
      renderCosting();
    };
  }
  const modelSel = document.getElementById("costModelSel");
  if (modelSel) {
    try {
      const cm = localStorage.getItem("mc.costModel");
      if (cm) costModel = cm; // validated against live data in syncCostModelOptions()
    } catch (e) {}
    modelSel.onchange = () => {
      costModel = modelSel.value || "__all";
      try { localStorage.setItem("mc.costModel", costModel); } catch (e) {}
      renderCosting();
    };
  }
})();
// Reuses the shared domain filter + search box, and the report modal for viewing.
function visibleQueries() {
  return (DATA.queries || []).filter(q => {
    if (favOnly && !favQueries.has(q.path)) return false;
    if (activeDomains.size && !q.domains.some(d => activeDomains.has(d))) return false;
    if (searchTerm) {
      const hay = (q.title + " " + (q.description || "") + " " + (q.domains || []).join(" ") +
        " " + (q.mitre || []).join(" ") + " " + (q.tables || []).join(" ")).toLowerCase();
      if (!hay.includes(searchTerm)) return false;
    }
    return true;
  });
}

// ---- Queries tab: multi-select + "run with query files as context" ----
// The canvas SDK has no file-attachment channel (sessionRef.send takes only a
// prompt string), so selected query files are handed off by embedding their
// repo-relative paths in the composed prompt and instructing the agent to read
// them. This mirrors how skills reference their own SKILL.md by path.
let querySel = new Map(); // path -> title
function toggleQuerySel(path, title) {
  if (querySel.has(path)) querySel.delete(path); else querySel.set(path, title);
  renderQueries();
}
function clearQuerySel() { querySel.clear(); renderQueries(); }
function updateQueryBar() {
  const bar = document.getElementById("qbar");
  if (!bar) return;
  if (!querySel.size) { bar.style.display = "none"; bar.innerHTML = ""; return; }
  bar.style.display = "";
  bar.innerHTML =
    '<span class="qbar-n">' + querySel.size + ' selected</span>' +
    '<span class="qbar-paths" title="' + esc([...querySel.keys()].join(", ")) + '">' +
      [...querySel.values()].map(esc).join(" · ") + '</span>' +
    '<button class="btn ghost" id="qbarClear">Clear</button>' +
    '<button class="btn" id="qbarRun">▶ Run with context</button>';
  bar.querySelector("#qbarClear").onclick = clearQuerySel;
  bar.querySelector("#qbarRun").onclick = runQueries;
}
async function runQueries() {
  if (!querySel.size) return;
  const list = [...querySel.entries()]
    .map(([p, t]) => "- " + p + (t ? " — " + t : "")).join("\\n");
  const starter =
    '[Describe what you want to hunt for or ask — e.g. "Hunt for OpenClaw shadow-AI usage in the last 30 days"]\\n\\n' +
    "Reference the following query file(s) for additional context — read them and adapt or run the relevant KQL as needed:\\n" +
    list;
  const label = "🔎 " + querySel.size + " quer" + (querySel.size === 1 ? "y" : "ies");
  try {
    const res = await fetch("/api/compose", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skill: "", entity: "", prompt: starter }),
    });
    const j = await res.json();
    if (j.ok) openCompose(label, "", j.prompt);
    else toast("⚠️ " + (j.error || "could not compose prompt"));
  } catch (e) { toast("⚠️ " + e.message); }
}

function renderQueryCards() {
  const grid = document.getElementById("queryGrid");
  if (!grid) return;
  const qs = sortedQueries(visibleQueries());
  if (!qs.length) {
    grid.innerHTML = '<div class="empty-find" style="grid-column:1/-1"><div class="em">🔎</div>' +
      '<p>No queries match this filter.</p>' +
      '<p style="font-size:12px">Clear the domain filter or search to see all ' +
      ((DATA.queries || []).length) + ' queries.</p></div>';
    updateQueryBar();
    return;
  }
  grid.innerHTML = "";
  for (const q of qs) {
    const card = document.createElement("div");
    card.className = "card";
    const icon = ICONS[(q.domains || [])[0]] || "🔎";
    const chips = (q.domains || []).map(d => '<span class="chip">' + (ICONS[d] || "") + ' ' + d + '</span>').join("");
    const meta = [];
    if (q.created) meta.push('<span class="chip alt" title="Created ' + esc(q.created) + '">📅 ' + esc(q.created) + '</span>');
    if ((q.mitre || []).length) meta.push('<span class="chip alt" title="' + esc((q.mitre || []).join(", ")) + '">🎯 ' + q.mitre.length + ' MITRE</span>');
    if ((q.tables || []).length) meta.push('<span class="chip alt" title="' + esc((q.tables || []).join(", ")) + '">🗂 ' + q.tables.length + ' tables</span>');
    const desc = q.description ? esc(q.description) : '<span style="opacity:.6">No summary available.</span>';
    const sel = querySel.has(q.path);
    card.innerHTML =
      '<div class="top"><span class="ic">' + icon + '</span><span class="nm">' + esc(q.title) + '</span>' +
      '<button class="fav-btn' + (favQueries.has(q.path) ? " on" : "") + '" title="Toggle favorite">⭐</button></div>' +
      '<div class="desc">' + desc + '</div>' +
      '<div class="chips">' + chips + meta.join("") + '</div>' +
      '<div class="row"><button class="btn open">📄 Open</button>' +
      '<button class="btn ghost qsel' + (sel ? " on" : "") + '">' + (sel ? "✓ Added" : "＋ Select") + '</button>' +
      '<span class="qpath" title="' + esc(q.path) + '">' + esc(q.path) + '</span></div>';
    card.querySelector(".open").onclick = () => openReport(q.path, q.title);
    const nmEl = card.querySelector(".nm");
    nmEl.classList.add("qlink"); nmEl.title = "Open " + q.path;
    nmEl.onclick = () => openReport(q.path, q.title);
    card.querySelector(".qsel").onclick = () => toggleQuerySel(q.path, q.title);
    card.querySelector(".fav-btn").onclick = (e) => { e.stopPropagation(); toggleFavQuery(q.path); };
    grid.appendChild(card);
  }
  updateQueryBar();
}

// ---- Queries tab: MITRE ATT&CK coverage map ----
// Tactics (from the vendored ATT&CK reference in DATA.mitre) become columns;
// technique tiles are lit by how many *currently visible* query files cover them
// (sub-techniques roll up to their base technique). Clicking a covered tile opens
// an inline detail panel listing the matching query files with Open/Select, reusing
// the same actions as the card view so the "Run with context" bar keeps working.
let mitreShowAll = false;
try { mitreShowAll = localStorage.getItem("mc.mitreShowAll") === "1"; } catch (e) {}
let mitreSel = null; // selected base technique id

function mitreCoverage() {
  const map = new Map(); // baseId -> [query,...]
  const re = /^T\\d{4}(\\.\\d{3})?$/;
  for (const q of visibleQueries()) {
    const seen = new Set();
    for (const m of (q.mitre || [])) {
      if (!re.test(m)) continue; // skip TAxxxx tactic ids
      const base = m.split(".")[0];
      if (seen.has(base)) continue;
      seen.add(base);
      if (!map.has(base)) map.set(base, []);
      map.get(base).push(q);
    }
  }
  return map;
}

function mtile(id, name, count) {
  const cls = count >= 3 ? "cov3" : count === 2 ? "cov2" : count === 1 ? "cov1" : "dim";
  const sel = mitreSel === id ? " sel" : "";
  const badge = count ? '<span class="cnt">' + count + '</span>' : "";
  return '<div class="mtile ' + cls + sel + '" data-id="' + esc(id) + '" title="' + esc(id + " \\u00b7 " + name) + '">' +
    '<span><span class="tid">' + esc(id) + '</span> ' + esc(name) + '</span>' + badge + '</div>';
}

function renderQueryMitre() {
  const host = document.getElementById("queriesMitre");
  if (!host) return;
  const ref = DATA.mitre;
  if (!ref || !(ref.tactics || []).length) {
    host.innerHTML = '<div class="mitre-empty">MITRE ATT&CK reference unavailable in this build.</div>';
    updateQueryBar();
    return;
  }
  const cov = mitreCoverage();
  const nq = visibleQueries().length;
  const known = new Set();
  host.innerHTML = "";

  const bar = document.createElement("div");
  bar.className = "mitre-bar";
  bar.innerHTML =
    '<span class="mlbl">' + cov.size + ' techniques covered by ' + nq + ' quer' + (nq === 1 ? "y" : "ies") + '</span>' +
    '<label class="mchk"><input type="checkbox" id="mitreAll"' + (mitreShowAll ? " checked" : "") + '> Show all techniques</label>' +
    '<span class="mlbl" style="margin-left:auto">ATT&CK v' + esc(ref.version || "") + '</span>';
  host.appendChild(bar);

  const detail = document.createElement("div");
  detail.id = "mitreDetail";
  host.appendChild(detail);

  const wrap = document.createElement("div");
  wrap.className = "mitre-wrap";
  for (const t of ref.tactics) {
    const col = document.createElement("div");
    col.className = "mitre-col";
    let colCovered = 0;
    const tiles = [];
    for (const tech of (t.techniques || [])) {
      known.add(tech.id);
      const n = (cov.get(tech.id) || []).length;
      if (n) colCovered++;
      if (!n && !mitreShowAll) continue;
      tiles.push(mtile(tech.id, tech.name, n));
    }
    col.innerHTML = '<h4>' + esc(t.name) + '<span class="tc">' + colCovered + ' covered</span></h4>' + tiles.join("");
    wrap.appendChild(col);
  }
  const unmapped = [...cov.keys()].filter(id => !known.has(id)).sort();
  if (unmapped.length) {
    const col = document.createElement("div");
    col.className = "mitre-col";
    const tiles = unmapped.map(id => mtile(id, "(unmapped technique)", (cov.get(id) || []).length));
    col.innerHTML = '<h4>Other / Unmapped<span class="tc">' + unmapped.length + ' covered</span></h4>' + tiles.join("");
    wrap.appendChild(col);
  }
  host.appendChild(wrap);

  bar.querySelector("#mitreAll").onchange = (e) => {
    mitreShowAll = e.target.checked;
    try { localStorage.setItem("mc.mitreShowAll", mitreShowAll ? "1" : "0"); } catch (e2) {}
    renderQueryMitre();
  };
  wrap.querySelectorAll(".mtile").forEach(el => {
    if (el.classList.contains("dim")) return;
    el.onclick = () => showMitreTechnique(el.dataset.id);
  });
  if (mitreSel) renderMitreDetail(mitreSel);
  updateQueryBar();
}

function showMitreTechnique(id) {
  mitreSel = id;
  document.querySelectorAll("#queriesMitre .mtile").forEach(el => el.classList.toggle("sel", el.dataset.id === id));
  renderMitreDetail(id);
}

function renderMitreDetail(id) {
  const box = document.getElementById("mitreDetail");
  if (!box) return;
  const qs = mitreCoverage().get(id) || [];
  let name = "";
  const tacs = [];
  for (const t of ((DATA.mitre || {}).tactics || [])) {
    for (const tech of (t.techniques || [])) {
      if (tech.id === id) { name = tech.name; if (tacs.indexOf(t.name) < 0) tacs.push(t.name); }
    }
  }
  const head =
    '<div class="mdh"><span class="mid">' + esc(id) + '</span>' +
    '<span class="mnm">' + esc(name || "(unmapped technique)") + '</span>' +
    (tacs.length ? '<span class="mtac">' + esc(tacs.join(" \\u00b7 ")) + '</span>' : "") +
    '<button class="mx" id="mitreClose" title="Close">\\u2715</button></div>';
  box.className = "mitre-detail";
  if (!qs.length) {
    box.innerHTML = head + '<div class="mdrow" style="border:none"><span class="mdt">No query files cover this technique.</span></div>';
    box.querySelector("#mitreClose").onclick = clearMitreSel;
    return;
  }
  box.innerHTML = head + qs.map((q, i) =>
    '<div class="mdrow"><span class="mdt">' + esc(q.title) + '<div class="mdp">' + esc(q.path) + '</div></span>' +
    '<button class="btn open" data-i="' + i + '">📄 Open</button>' +
    '<button class="btn ghost qsel' + (querySel.has(q.path) ? " on" : "") + '" data-i="' + i + '">' +
      (querySel.has(q.path) ? "✓ Added" : "＋ Select") + '</button></div>'
  ).join("");
  box.querySelector("#mitreClose").onclick = clearMitreSel;
  box.querySelectorAll(".open").forEach(b => { const q = qs[+b.dataset.i]; b.onclick = () => openReport(q.path, q.title); });
  box.querySelectorAll(".qsel").forEach(b => { const q = qs[+b.dataset.i]; b.onclick = () => toggleQuerySel(q.path, q.title); });
}

function clearMitreSel() {
  mitreSel = null;
  const box = document.getElementById("mitreDetail");
  if (box) { box.innerHTML = ""; box.className = ""; }
  document.querySelectorAll("#queriesMitre .mtile").forEach(el => el.classList.remove("sel"));
}

// ---- List/grid view: sortable + resizable tables ----
// Both tabs can switch between the existing card grid and a dense table with
// per-column sorting + drag-to-resize columns. Tables are built with DOM APIs
// (not innerHTML template strings) to avoid the outer-template-literal newline
// trap and to keep event wiring simple. View mode, sort, and column widths
// persist in localStorage so the analyst's layout survives reloads.
let skillsMode = "cards";
let queriesMode = "cards";
try { skillsMode = localStorage.getItem("mc.view.skills") || "cards"; } catch (e) {}
try { queriesMode = localStorage.getItem("mc.view.queries") || "cards"; } catch (e) {}
let skillSort = { key: "name", dir: 1 };
let querySort = { key: "created", dir: -1 };
try {
  const savedQs = JSON.parse(localStorage.getItem("mc.sort.queries") || "null");
  if (savedQs && savedQs.key && (savedQs.dir === 1 || savedQs.dir === -1)) querySort = savedQs;
} catch (e) {}
function saveQuerySort() { try { localStorage.setItem("mc.sort.queries", JSON.stringify(querySort)); } catch (e) {} }
function querySortVal(q, key) {
  if (key === "created") return q.created || "";
  if (key === "domains") return (q.domains || []).join(",");
  if (key === "mitre") return (q.mitre || []).length;
  if (key === "tables") return (q.tables || []).length;
  if (key === "path") return (q.path || "").toLowerCase();
  if (key === "fav") return favQueries.has(q.path) ? 0 : 1;
  return (q.title || "").toLowerCase();
}
function sortedQueries(qs) {
  const key = querySort.key, dir = querySort.dir;
  return qs.slice().sort((a, b) => {
    const va = querySortVal(a, key), vb = querySortVal(b, key);
    let c = (typeof va === "number" && typeof vb === "number") ? va - vb : String(va).localeCompare(String(vb), undefined, { numeric: true });
    // Undated queries always sink when sorting by date, in either direction.
    if (key === "created" && (!a.created || !b.created) && a.created !== b.created) return a.created ? -1 : 1;
    return c * dir || (a.title || "").localeCompare(b.title || "");
  });
}
function syncQuerySortSel() {
  const sel = document.getElementById("querySortSel");
  if (!sel) return;
  const v = querySort.key + ":" + querySort.dir;
  sel.value = Array.prototype.some.call(sel.options, o => o.value === v) ? v : "custom";
}
function onQuerySortSel(e) {
  const p = String(e.target.value).split(":");
  if (p.length !== 2) return;
  querySort = { key: p[0], dir: parseInt(p[1], 10) };
  saveQuerySort(); renderQueries();
}

function loadColW(k) { try { return JSON.parse(localStorage.getItem("mc.colw." + k) || "{}"); } catch (e) { return {}; } }
function saveColW(k, m) { try { localStorage.setItem("mc.colw." + k, JSON.stringify(m)); } catch (e) {} }

function chipCell(domains) {
  const inner = (domains || []).map(d => '<span class="chip">' + (ICONS[d] || "") + " " + esc(d) + "</span>").join("");
  return '<div class="cellchips">' + inner + "</div>";
}

function startColResize(e, colgroup, ci, storeKey, colKey) {
  e.preventDefault(); e.stopPropagation();
  const col = colgroup.children[ci];
  const startX = e.clientX;
  const startW = col.getBoundingClientRect().width;
  function move(ev) { col.style.width = Math.max(56, startW + (ev.clientX - startX)) + "px"; }
  function up() {
    document.removeEventListener("mousemove", move);
    document.removeEventListener("mouseup", up);
    const m = loadColW(storeKey); m[colKey] = Math.round(col.getBoundingClientRect().width); saveColW(storeKey, m);
  }
  document.addEventListener("mousemove", move);
  document.addEventListener("mouseup", up);
}

function buildTable(host, cfg) {
  host.innerHTML = "";
  const saved = loadColW(cfg.storeKey);
  const table = document.createElement("table");
  table.className = "lst";
  const colgroup = document.createElement("colgroup");
  cfg.cols.forEach(c => {
    const col = document.createElement("col");
    const w = saved[c.key] != null ? saved[c.key] : c.w;
    if (w != null) col.style.width = (typeof w === "number" ? w + "px" : w);
    colgroup.appendChild(col);
  });
  table.appendChild(colgroup);

  const thead = document.createElement("thead");
  const htr = document.createElement("tr");
  cfg.cols.forEach((c, ci) => {
    const th = document.createElement("th");
    if (c.align) th.style.textAlign = c.align;
    const lbl = document.createElement("span"); lbl.textContent = c.label; th.appendChild(lbl);
    if (c.sortable) {
      th.className = "sortable" + (cfg.sort.key === c.key ? " sorted" : "");
      const ind = document.createElement("span"); ind.className = "sort-ind";
      ind.textContent = cfg.sort.key === c.key ? (cfg.sort.dir > 0 ? "▲" : "▼") : "↕";
      th.appendChild(ind);
      th.addEventListener("click", (e) => {
        if (e.target.classList.contains("rsz")) return;
        if (cfg.sort.key === c.key) cfg.sort.dir = -cfg.sort.dir; else { cfg.sort.key = c.key; cfg.sort.dir = c.firstDir || 1; }
        cfg.onsort();
      });
    }
    if (ci < cfg.cols.length - 1) {
      const rsz = document.createElement("span"); rsz.className = "rsz";
      rsz.addEventListener("mousedown", (e) => startColResize(e, colgroup, ci, cfg.storeKey, c.key));
      th.appendChild(rsz);
    }
    htr.appendChild(th);
  });
  thead.appendChild(htr); table.appendChild(thead);

  const tbody = document.createElement("tbody");
  const sortRows = (list) => {
    const out = (list || []).slice();
    const sc = cfg.cols.find(c => c.key === cfg.sort.key);
    if (sc && sc.sortVal) {
      out.sort((a, b) => {
        const va = sc.sortVal(a), vb = sc.sortVal(b);
        if (typeof va === "number" && typeof vb === "number") return (va - vb) * cfg.sort.dir;
        return String(va).localeCompare(String(vb), undefined, { numeric: true }) * cfg.sort.dir;
      });
    }
    return out;
  };
  const rows = sortRows(cfg.rows);
  const groups = cfg.groups || [];
  if (!rows.length && !groups.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td"); td.colSpan = cfg.cols.length;
    td.style.color = "var(--muted)"; td.style.padding = "18px"; td.textContent = cfg.empty || "Nothing to show.";
    tr.appendChild(td); tbody.appendChild(tr);
  }
  const makeRow = (r, child) => {
    const tr = document.createElement("tr");
    cfg.cols.forEach(c => {
      const td = document.createElement("td");
      if (c.align) td.style.textAlign = c.align;
      if (c.cls) td.className = c.cls;
      if (c.title) td.title = c.title(r);
      if (c.build) c.build(td, r);
      else td.innerHTML = c.html ? c.html(r) : "";
      if (child) {
        // Group members animate open: their cell content sits in a 0fr -> 1fr grid wrapper.
        const cx = document.createElement("div"); cx.className = "cx";
        while (td.firstChild) cx.appendChild(td.firstChild);
        const cw = document.createElement("div"); cw.className = "cw"; cw.appendChild(cx);
        td.appendChild(cw);
      }
      tr.appendChild(td);
    });
    return tr;
  };
  rows.forEach(r => tbody.appendChild(makeRow(r, false)));
  // Collapsible groups come after the plain rows, whatever the sort; members sort inside the group.
  groups.forEach(g => {
    const htr = document.createElement("tr");
    htr.className = "grp-row" + (g.open ? " open" : "") + (g.forced ? " forced" : "");
    htr.dataset.group = g.id;
    htr.tabIndex = 0;
    htr.setAttribute("role", "button");
    htr.setAttribute("aria-expanded", g.open ? "true" : "false");
    cfg.cols.forEach(c => {
      const td = document.createElement("td");
      if (c.align) td.style.textAlign = c.align;
      if (c.cls) td.className = c.cls;
      g.build(td, c);
      htr.appendChild(td);
    });
    g.wire(htr);
    tbody.appendChild(htr);
    sortRows(g.rows).forEach((r, i) => {
      const tr = makeRow(r, true);
      tr.className = "grp-child" + (g.open ? " open" : "");
      tr.dataset.group = g.id;
      tr.style.setProperty("--i", Math.min(i, 8));
      tr.inert = !g.open;
      tbody.appendChild(tr);
    });
  });
  table.appendChild(tbody);
  host.appendChild(table);
}

function actionBtn(label, cls, on) {
  const b = document.createElement("button");
  b.className = "btn " + (cls || "");
  b.textContent = label;
  b.addEventListener("click", on);
  return b;
}

function renderSkillsTable() {
  const host = document.getElementById("skillsTable");
  if (!host) return;
  const allRows = visibleSkills().filter(s => s.name !== "threat-pulse");
  const rows = allRows.filter(s => !skillGroupId(s));
  const avgMap = skillCostAvg();
  const groups = [];
  for (const gid of Object.keys(SKILL_GROUPS)) {
    const members = allRows.filter(s => skillGroupId(s) === gid);
    if (!members.length) continue;
    const g = SKILL_GROUPS[gid];
    const open = groupIsOpen(gid), forced = groupFiltering();
    groups.push({
      id: gid, open, forced, rows: members,
      wire: tr => { tr.title = forced ? "Expanded while a search or filter is active" : "Show or hide the " + g.title.toLowerCase(); wireGroupHeader(tr, gid); },
      build: (td, c) => {
        if (c.key === "icon") td.innerHTML = '<span style="font-size:16px">' + g.icon + "</span>";
        else if (c.key === "fav") td.innerHTML = '<span class="gchev">\u25B8</span>';
        else if (c.key === "name") td.innerHTML = esc(g.title) + '<span class="gcount">' + esc(groupCountText(gid, members.length)) + "</span>";
        else if (c.key === "desc") { td.innerHTML = '<span style="color:var(--muted)">' + esc(g.blurb) + "</span>"; td.title = g.blurb; }
        else if (c.key === "domains") td.innerHTML = chipCell([gid]);
        else if (c.key === "cost") td.innerHTML = '<div class="cellcost">' + groupCostBadge(members, true) + "</div>";
        else if (c.key === "actions") {
          const b = actionBtn(open ? "Collapse" : "Expand", "ghost gtoggle", e => { e.stopPropagation(); toggleGroup(gid); });
          if (forced) { b.textContent = "Expanded"; b.disabled = true; }
          const wrap = document.createElement("div"); wrap.className = "lst-actions"; wrap.appendChild(b); td.appendChild(wrap);
        }
      },
    });
  }
  buildTable(host, {
    storeKey: "skills", sort: skillSort, onsort: renderGrid, rows, groups,
    empty: "No skills match the current filter.",
    cols: [
      { key: "icon", label: "", w: 34, cls: "ic-cell", html: s => '<span style="font-size:16px">' + skillIcon(s) + "</span>" },
      { key: "fav", label: "", w: 36, align: "center", cls: "ic-cell", sortable: true, sortVal: s => favSkills.has(s.name) ? 0 : 1, build: (td, s) => {
          const b = document.createElement("button");
          b.className = "fav-btn lst" + (favSkills.has(s.name) ? " on" : "");
          b.textContent = "⭐"; b.title = "Toggle favorite";
          b.onclick = () => toggleFavSkill(s.name);
          td.appendChild(b);
        } },
      { key: "name", label: "Skill", w: 210, sortable: true, cls: "nm", sortVal: s => (s.name || "").toLowerCase(), html: s => esc(s.name) },
      { key: "desc", label: "Description", w: 460, sortable: true, sortVal: s => skillDesc(s).replace(/<[^>]*>/g, "").toLowerCase(), html: s => '<span style="color:var(--muted)">' + esc(skillDesc(s).replace(/<[^>]*>/g, "")) + "</span>", title: s => skillDesc(s).replace(/<[^>]*>/g, "") + (skillPromptTip(s) ? "\\n" + skillPromptTip(s) : "") },
      { key: "domains", label: "Domains", w: 170, sortable: true, sortVal: s => (s.domains || []).join(","), html: s => chipCell(s.domains), title: s => (s.domains || []).join(", ") },
      { key: "cost", label: "Cost/run", w: 140, align: "right", sortable: true,
        sortVal: s => { const ca = avgMap.get(s.name); return ca ? ca.avg : -1; },
        title: s => { const ca = avgMap.get(s.name); return ca ? "Avg " + fmtCost(ca.avg) + " " + costUnitLabel() + " / run \u00b7 " + ca.n + " run" + (ca.n === 1 ? "" : "s") + " recorded" : "No costed runs recorded"; },
        html: s => { const ca = avgMap.get(s.name); const avg = ca ? '<span class="cavg">\u26A1 <b>' + fmtCostFine(ca.avg) + '</b> ' + esc(costUnitLabel()) + '/run</span>' : '<span style="opacity:.4">\u2014</span>'; return '<div class="cellcost">' + avg + perceptionBadge(s, true) + '</div>'; } },
      { key: "actions", label: "", w: 290, build: (td, s) => {
          const wrap = document.createElement("div"); wrap.className = "lst-actions";
          const lb = document.createElement("select"); lb.className = "lst-sel"; lb.title = "Lookback window"; lb.innerHTML = lookbackOptionsHTML();
          const out = document.createElement("select"); out.className = "lst-sel"; out.title = "Output format"; out.innerHTML = outputOptionsHTML();
          wrap.appendChild(lb); wrap.appendChild(out);
          let fleetBox = null;
          if (s.fleet) {
            const fl = document.createElement("label"); fl.className = "fleetck lst"; fl.title = "Fleet-wide sweep (" + s.fleet.label + ")";
            fleetBox = document.createElement("input"); fleetBox.type = "checkbox";
            const span = document.createElement("span"); span.textContent = "🌐";
            fl.appendChild(fleetBox); fl.appendChild(span);
            fleetBox.onchange = () => fl.classList.toggle("on", fleetBox.checked);
            wrap.appendChild(fl);
          }
          if (s.path) wrap.appendChild(actionBtn("📄", "ghost", () => openReport(s.path, s.name)));
          wrap.appendChild(actionBtn("▶ Run", "", () => run(s.name, "", "", lb.value, !!(fleetBox && fleetBox.checked), out.value)));
          td.appendChild(wrap);
        } },
    ],
  });
}

function renderQueriesTable() {
  const host = document.getElementById("queriesTable");
  if (!host) return;
  const rows = visibleQueries();
  buildTable(host, {
    storeKey: "queries", sort: querySort, onsort: () => { saveQuerySort(); renderQueries(); }, rows,
    empty: "No queries match this filter.",
    cols: [
      { key: "icon", label: "", w: 34, cls: "ic-cell", html: q => '<span style="font-size:15px">' + (ICONS[(q.domains || [])[0]] || "🔎") + "</span>" },
      { key: "fav", label: "", w: 36, align: "center", cls: "ic-cell", sortable: true, sortVal: q => favQueries.has(q.path) ? 0 : 1, build: (td, q) => {
          const b = document.createElement("button");
          b.className = "fav-btn lst" + (favQueries.has(q.path) ? " on" : "");
          b.textContent = "⭐"; b.title = "Toggle favorite";
          b.onclick = () => toggleFavQuery(q.path);
          td.appendChild(b);
        } },
      { key: "title", label: "Query", w: 250, sortable: true, cls: "nm", sortVal: q => (q.title || "").toLowerCase(), build: (td, q) => {
          const a = document.createElement("a");
          a.className = "qlink"; a.href = "#"; a.textContent = q.title; a.title = "Open " + q.path;
          a.onclick = (e) => { e.preventDefault(); openReport(q.path, q.title); };
          td.appendChild(a);
        } },
      { key: "created", label: "Created", w: 100, sortable: true, firstDir: -1, cls: "mono", sortVal: q => q.created || "", html: q => q.created ? esc(q.created) : '<span style="opacity:.4">—</span>', title: q => q.created ? "Created " + q.created : "No Created date in the file header" },
      { key: "domains", label: "Domains", w: 150, sortable: true, sortVal: q => (q.domains || []).join(","), html: q => chipCell(q.domains), title: q => (q.domains || []).join(", ") },
      { key: "mitre", label: "MITRE", w: 82, align: "center", sortable: true, sortVal: q => (q.mitre || []).length, html: q => (q.mitre || []).length ? '<span class="chip alt">' + (q.mitre || []).length + "</span>" : '<span style="opacity:.4">—</span>', title: q => (q.mitre || []).join(", ") },
      { key: "tables", label: "Tables", w: 82, align: "center", sortable: true, sortVal: q => (q.tables || []).length, html: q => (q.tables || []).length ? '<span class="chip alt">' + (q.tables || []).length + "</span>" : '<span style="opacity:.4">—</span>', title: q => (q.tables || []).join(", ") },
      { key: "path", label: "Path", w: 260, sortable: true, cls: "mono", sortVal: q => (q.path || "").toLowerCase(), html: q => esc(q.path), title: q => q.path },
      { key: "actions", label: "", w: 160, build: (td, q) => {
          const wrap = document.createElement("div"); wrap.className = "lst-actions";
          wrap.appendChild(actionBtn("📄 Open", "", () => openReport(q.path, q.title)));
          const sel = querySel.has(q.path);
          wrap.appendChild(actionBtn(sel ? "✓ Added" : "＋ Select", "ghost qsel" + (sel ? " on" : ""), () => toggleQuerySel(q.path, q.title)));
          td.appendChild(wrap);
        } },
    ],
  });
  updateQueryBar();
}

// Dispatchers keep the original names used across load()/search/domain filters,
// so switching between card and list view is transparent to every caller.
function renderGrid() {
  const cards = document.getElementById("grid");
  const tbl = document.getElementById("skillsTable");
  const list = skillsMode === "list";
  if (cards) cards.style.display = list ? "none" : "";
  if (tbl) tbl.style.display = list ? "" : "none";
  syncViewToggle("skills");
  renderPulseCost();
  if (list) renderSkillsTable(); else renderSkillCards();
}
// The pinned Threat Pulse banner sits outside the card grid / list, so its
// cost/run badge is populated here rather than in the per-skill renderers.
function renderPulseCost() {
  const host = document.getElementById("tpCost");
  if (!host) return;
  const ca = skillCostAvg().get("threat-pulse");
  host.innerHTML = ca
    ? '<span class="cavg" title="' + esc("Avg " + fmtCost(ca.avg) + " " + costUnitLabel() + " / run \u00b7 " + ca.n + " run" + (ca.n === 1 ? "" : "s") + " recorded") + '">\u26A1 <b>' + fmtCostFine(ca.avg) + '</b> ' + esc(costUnitLabel()) + '/run</span>'
    : '';
}
function renderQueries() {
  const cards = document.getElementById("queryGrid");
  const tbl = document.getElementById("queriesTable");
  const mitre = document.getElementById("queriesMitre");
  const mode = queriesMode === "list" || queriesMode === "mitre" ? queriesMode : "cards";
  if (cards) cards.style.display = mode === "cards" ? "" : "none";
  if (tbl) tbl.style.display = mode === "list" ? "" : "none";
  if (mitre) mitre.style.display = mode === "mitre" ? "" : "none";
  syncViewToggle("queries");
  syncQuerySortSel();
  if (mode === "list") renderQueriesTable();
  else if (mode === "mitre") renderQueryMitre();
  else renderQueryCards();
}
function syncViewToggle(which) {
  const id = which === "skills" ? "skillsViewToggle" : "queriesViewToggle";
  const mode = which === "skills" ? skillsMode : queriesMode;
  document.querySelectorAll("#" + id + " button").forEach(b => b.classList.toggle("on", b.dataset.mode === mode));
}
function setSkillsMode(m) { skillsMode = m; try { localStorage.setItem("mc.view.skills", m); } catch (e) {} renderGrid(); }
function setQueriesMode(m) { queriesMode = m; try { localStorage.setItem("mc.view.queries", m); } catch (e) {} renderQueries(); }
document.querySelectorAll("#skillsViewToggle button").forEach(b => b.addEventListener("click", () => setSkillsMode(b.dataset.mode)));
document.querySelectorAll("#queriesViewToggle button").forEach(b => b.addEventListener("click", () => setQueriesMode(b.dataset.mode)));
document.getElementById("querySortSel").addEventListener("change", onQuerySortSel);

// ---- Report preview modal ----
function openReport(pathRel, label) {
  const q = "/api/report?path=" + encodeURIComponent(pathRel);
  document.getElementById("reportTitle").textContent = label || (pathRel || "").split(/[\\/]/).pop();
  document.getElementById("reportPath").textContent = pathRel || "";
  document.getElementById("reportFrame").src = q;
  const pdfBtn = document.getElementById("reportPdf");
  pdfBtn.style.display = isMdPath(pathRel) ? "" : "none";
  pdfBtn.dataset.path = pathRel || "";
  resetPdfBtn(pdfBtn);
  document.getElementById("reportModal").classList.add("on");
}
function isMdPath(p) { return /[.](md|markdown)$/i.test(p || ""); }
function resetPdfBtn(btn) { btn.dataset.mode = ""; btn.textContent = "\u21E9 PDF"; btn.disabled = false; }
// Export a markdown report to PDF. The server renders it with the installed Edge/Chrome and the
// PDF opens in the same preview frame (its viewer has save and print); the button then flips to
// "Report" to go back. With no browser installed it loads the print view instead, where the
// browser's own "Save as PDF" does the job.
async function exportPdf(pathRel, btn, frame) {
  if (!isMdPath(pathRel)) { toast("PDF export is for markdown reports"); return; }
  const reportUrl = "/api/report?path=" + encodeURIComponent(pathRel);
  if (btn.dataset.mode === "pdf") { frame.src = reportUrl; resetPdfBtn(btn); return; }
  btn.disabled = true; btn.textContent = "Rendering\u2026";
  try {
    const res = await fetch("/api/report/pdf", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ path: pathRel }) });
    const j = await res.json();
    if (j.ok) {
      frame.src = "/api/report?path=" + encodeURIComponent(j.pdf) + "&t=" + Date.now();
      btn.dataset.mode = "pdf"; btn.textContent = "\u21A9 Report";
      toast("PDF saved to " + j.pdf);
    } else if (j.reason === "no-browser") {
      frame.src = reportUrl + "&print=dialog";
      resetPdfBtn(btn);
      toast("No Edge or Chrome found. Showing the print view: choose Save as PDF.");
    } else {
      resetPdfBtn(btn);
      toast("PDF export failed (" + (j.reason || j.error || "error") + ")");
    }
  } catch (e) {
    resetPdfBtn(btn);
    toast("PDF export failed");
  } finally {
    btn.disabled = false;
  }
}
document.getElementById("reportPdf").onclick = function () { exportPdf(this.dataset.path, this, document.getElementById("reportFrame")); };
document.getElementById("repPdf").onclick = function () { if (repSelected) exportPdf(repSelected.path, this, document.getElementById("repFrame")); };
function setReportFull(on) {
  document.getElementById("reportModal").classList.toggle("full", on);
  const b = document.getElementById("reportFull");
  b.textContent = on ? "\u2921 Exit full screen" : "\u2922 Full screen";
  try { localStorage.setItem("mc.report.full", on ? "1" : "0"); } catch (e) {}
}
function closeReport() {
  document.getElementById("reportModal").classList.remove("on");
  document.getElementById("reportFrame").src = "about:blank";
}
document.getElementById("reportClose").onclick = closeReport;
document.getElementById("reportFull").onclick = () => setReportFull(!document.getElementById("reportModal").classList.contains("full"));
try { if (localStorage.getItem("mc.report.full") === "1") setReportFull(true); } catch (e) {}
bindBackdropClose("reportModal", closeReport);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") { if (document.getElementById("confirmModal").classList.contains("on")) { closeConfirm(); return; } closeReport(); closeCompose(); closeConfirm(); closeTenantCfg(); closeMemFile(); } });

// ---- Perception tab: best finished session per input -----------------------
// /api/perception reads the local session cache (written by the
// perception-session-cache skill). The Perception MCP is only reachable by the
// agent, so Sync / Validate and every action on a card are ordinary run()
// launches: the same compose modal, memory prefix and record_finding postfix as
// a Findings follow-up. Prompts are authored server-side (perception.mjs) the
// way an agent writes a follow-up: the skill's natural trigger phrase first,
// then the evidence (full session id, input, "reuse this exact session").
let PERC = null;
let percSig = "";
let percLoading = false;
let percMine = false;
let percPartial = false;
let percReports = false;
let percSearch = "";
let percVerdicts = new Set();    // active verdict filters: "tp" | "fp" | "benign" | "inc" (triage cards only)
let percSelected = new Set();    // session ids ticked for a bulk Pull full session
const PERC_PULL_MAX = 20;        // sessions per bulk pull: one agent turn works through them one by one
let percCollapsed = new Set();   // "lane:<id>" and "pb:<id>" the analyst folded
try {
  percMine = localStorage.getItem("mc.perception.mine") === "1";
  percPartial = localStorage.getItem("mc.perception.partial") === "1";
    percReports = localStorage.getItem("mc.perception.reports") === "1";
  const pvl = JSON.parse(localStorage.getItem("mc.perception.verdicts") || "[]");
  if (Array.isArray(pvl)) percVerdicts = new Set(pvl.map(String).filter(function (k) { return ["tp", "fp", "benign", "inc"].indexOf(k) >= 0; }));
  const pcl = JSON.parse(localStorage.getItem("mc.perception.collapsed") || "[]");
  if (Array.isArray(pcl)) percCollapsed = new Set(pcl.map(String));
} catch (e) {}

function pDay(iso) { return iso ? String(iso).slice(0, 10) : "?"; }
function pAge(iso) {
  const t = Date.parse(iso || "");
  if (!t) return "";
  const m = (Date.now() - t) / 60000;
  if (m < 2) return "just now";
  if (m < 90) return Math.round(m) + "m ago";
  if (m < 2880) return Math.round(m / 60) + "h ago";
  return Math.round(m / 1440) + "d ago";
}
function savePercCollapsed() {
  try { localStorage.setItem("mc.perception.collapsed", JSON.stringify([...percCollapsed])); } catch (e) {}
}
// A cache update the agent is running right now (or has queued): shown in the header chip.
function percBusy() {
  const isCache = function (r) { return r && r.skill === "perception-session-cache"; };
  return (ACTIVITY.active || []).some(isCache) || (ACTIVITY.queued || []).some(isCache);
}

async function loadPerception(refresh) {
  if (percLoading) return;
  percLoading = true;
  try {
    const res = await fetch("/api/perception" + (refresh ? "?refresh=1" : ""));
    const j = await res.json();
    const c = j.cache || {};
    const sig = [j.hasCache, c.updatedAt, c.validated, c.count, j.shown, j.savedReports, c.unvalidatedCandidates, percBusy()].join("|");
    const changed = !PERC || sig !== percSig;
    PERC = j;
    percSig = sig;
    const badge = document.getElementById("perceptionCount");
    badge.textContent = j.shown || 0;
    badge.classList.toggle("zero", !j.shown);
    if (changed || refresh) renderPerception();
  } catch (e) {
    if (currentView === "perception") toast("\u26A0\uFE0F " + e.message);
  } finally { percLoading = false; }
}

// The SOC lane's playbooks: the verdict filter applies only to their cards.
const VERDICT_PLAYBOOKS = ["triage-security-copilot", "investigate-incident"];

// "tp" | "fp" | "benign" | "inc" for a card with a Perception verdict, else null.
function percVerdictKey(it) {
  if (!it.verdict) return null;
  return { TP: "tp", FP: "fp", BENIGN: "benign" }[it.verdict.kind] || "inc";
}

function percVisible(it) { return percMatch(it, false); }

function percMatch(it, ignoreVerdict) {
  if (it.quality === "partial" && !percPartial) return false;
  if (percMine && !it.mine) return false;
  if (percReports && !(it.reports && it.reports.length > 0)) return false;
  if (!ignoreVerdict && percVerdicts.size && VERDICT_PLAYBOOKS.indexOf(it.playbook) >= 0 && !percVerdicts.has(percVerdictKey(it))) return false;
  if (percSearch) {
    const hay = [it.title, it.subtitle, it.inputValue, it.playbookName, it.initiator, it.sessionId, it.summary, it.verdict && it.verdict.classification].join(" ").toLowerCase();
    if (hay.indexOf(percSearch) < 0) return false;
  }
  return true;
}

// The session id (first 8 chars) as a link to the session in the Defender portal.
function percSessionLink(it) {
  return '<a class="psid" href="' + esc(it.portalUrl) + '" target="_blank" rel="noopener" title="Open session ' + esc(it.sessionId) + ' in the Defender portal">' +
    esc(String(it.sessionId || "").slice(0, 8)) + " \u2197</a>";
}

function percRun(a) { if (a) run(a.skill, a.entity || "", a.prompt || ""); }

// ---- Bulk "Pull full session" -------------------------------------------------
// Ticked cards (or a whole playbook via its header checkbox) become ONE prompt through the same run() path as a
// single pull: compose modal, memory prefix, record_finding postfix, queueing. The saved reports it writes show
// up on the cards on the next poll (the server watches the saved-report folders).
function percSelectedItems() {
  const out = [];
  ((PERC && PERC.lanes) || []).forEach(function (l) { (l.playbooks || []).forEach(function (pb) {
    (pb.items || []).forEach(function (it) { if (percSelected.has(it.sessionId)) out.push({ pb: pb, it: it }); });
  }); });
  return out;
}

function renderPercSelBar() {
  const bar = document.getElementById("pSelBar");
  if (!bar) return;
  const sel = percSelectedItems();
  if (!sel.length) { bar.style.display = "none"; bar.innerHTML = ""; return; }
  const by = {};
  sel.forEach(function (x) { by[x.pb.portalName] = (by[x.pb.portalName] || 0) + 1; });
  const parts = Object.keys(by).map(function (k) { return by[k] + " " + k; }).join(", ");
  const over = sel.length > PERC_PULL_MAX;
  bar.style.display = "";
  bar.innerHTML = '<span class="sb-n"><b>' + sel.length + '</b> selected</span><span class="sb-d">' + esc(parts) + "</span>" +
    (over ? '<span class="sb-warn" title="One prompt works through the sessions one by one; pull the rest in a second batch">max ' + PERC_PULL_MAX + " per pull</span>" : "") +
    '<span class="grow"></span><button class="btn ghost" id="pSelClear">Clear</button>' +
    '<button class="btn" id="pSelPull"' + (over ? " disabled" : "") + ' title="Compose ONE prompt that pulls every selected session (reuses each exact session, starts no new Perception run, saves a markdown report for each)">\uD83D\uDCE5 Pull ' + sel.length + " full session" + (sel.length === 1 ? "" : "s") + "</button>";
  document.getElementById("pSelClear").onclick = function () { percSelected.clear(); renderPerception(); };
  document.getElementById("pSelPull").onclick = percPullSelected;
}

// Header checkboxes: checked when every shown session of the playbook is ticked, indeterminate when some are.
function syncPercSelAll() {
  document.querySelectorAll("#pBody .pb-selall").forEach(function (c) {
    const ids = (c.dataset.ids || "").split(",").filter(Boolean);
    const n = ids.filter(function (id) { return percSelected.has(id); }).length;
    c.checked = ids.length > 0 && n === ids.length;
    c.indeterminate = n > 0 && n < ids.length;
  });
}

async function percPullSelected() {
  const sel = percSelectedItems();
  if (!sel.length) return;
  if (sel.length > PERC_PULL_MAX) { toast("Select up to " + PERC_PULL_MAX + " sessions per pull"); return; }
  const groups = [];
  const idx = {};
  sel.forEach(function (x) {
    if (!(x.pb.id in idx)) { idx[x.pb.id] = groups.length; groups.push({ pb: x.pb, items: [] }); }
    groups[idx[x.pb.id]].items.push(x.it);
  });
  const lines = [];
  lines.push("Pull the full Perception sessions listed below (" + sel.length + " session" + (sel.length === 1 ? "" : "s") + ") \u2014 reuse each exact session and read its outputs. Do NOT start, stop or re-run any Perception session; if one turns out to be unusable, say why and continue with the next.");
  lines.push("");
  lines.push("For each session, follow the workflow of its skill (named in each section) to read and validate it (REFERENCE \u00A75), and save its full markdown report in that skill's reports/perception/ folder with the Perception session link line at the top. Work through them one after another and keep chat output to one line per session (verdict or outcome, report path), then finish with a short table. The Mission Control Perception tab shows each saved report on its card.");
  groups.forEach(function (g) {
    lines.push("");
    lines.push("### " + g.pb.portalName + " (" + g.pb.skill + ") \u2014 " + g.items.length + " session" + (g.items.length === 1 ? "" : "s"));
    g.items.forEach(function (it) {
      const v = it.verdict ? " \u2014 Perception verdict: " + (it.verdict.classification || it.verdict.kind) + (it.verdict.determination ? " / " + it.verdict.determination : "") : "";
      lines.push("- " + it.sessionId + " \u2014 " + it.title + (it.inputValue && it.inputKind !== "article" ? " (" + it.inputKind + " " + it.inputValue + ")" : "") + " \u2014 completed " + pDay(it.createdAt) + v);
    });
  });
  const skill = groups[0].pb.skill;
  // The selection is cleared only once the prompt is actually sent to chat (cancelling keeps it so it can be adjusted).
  const ids = sel.map(function (x) { return x.it.sessionId; });
  await run(skill, sel.length + " sessions", lines.join("\\n"));
  if (PENDING) PENDING.onSent = function () {
    ids.forEach(function (id) { percSelected.delete(id); });
    renderPerception();
  };
}

function renderPercHead() {
  const el = document.getElementById("pCache");
  const P = PERC;
  const vb = document.getElementById("pPending");
  document.getElementById("pMine").classList.toggle("on", percMine);
  document.getElementById("pPartial").classList.toggle("on", percPartial);
  document.getElementById("pReports").classList.toggle("on", percReports);
  if (!P || !P.hasCache) {
    el.className = "pcache";
    el.innerHTML = "No Perception session cache yet. Click <b>Sync</b> to build it through the Perception MCP (read-only, no Perception charge).";
    el.title = "";
    vb.style.display = "none";
    return;
  }
  const c = P.cache;
  const ageH = c.updatedAt ? (Date.now() - Date.parse(c.updatedAt)) / 3600000 : 1e9;
  el.className = "pcache" + (ageH > 24 ? " stale" : "");
  const bits = [];
  if (percBusy()) bits.push("\u23F3 <b>cache update running\u2026</b>");
  bits.push("<b>" + c.count + "</b> sessions cached");
  bits.push("covers back to <b>" + esc(pDay(c.floor)) + "</b>");
  bits.push("newest " + esc(pDay(c.newest)));
  bits.push(c.updatedAt ? "synced <b>" + esc(pAge(c.updatedAt)) + "</b>" + (ageH > 24 ? " (stale)" : "") : "never synced");
  bits.push("<b>" + (P.shown || 0) + "</b> complete shown");
  if (c.partialHidden && !percPartial) bits.push(c.partialHidden + " partial hidden");
  el.innerHTML = bits.join(" \u00B7 ");
  el.title = "Only the best finished session per input is listed: duplicates, failed, stopped and in-progress runs are hidden. " +
    "The cache holds the sessions the Perception MCP list returned (it sees roughly the last 7 days of activity), back to " + pDay(c.floor) + "; " +
    "this is the depth of what was seen, never a claim that older runs do not exist.";
  // Pending work chip: only while unvalidated candidates remain (triage inputs still lacking a verdict are counted in it).
  const n = c.unvalidatedCandidates || 0;
  vb.style.display = n ? "" : "none";
  vb.textContent = n + " awaiting validation \u00B7 Validate next " + Math.min(25, n);
  vb.title = "Validate the next " + Math.min(25, n) + " newest unvalidated inputs without fetching new sessions (read-only, no Perception charge)";
  document.getElementById("pMine").title = P.mineId
    ? "Only sessions started by " + P.mineId + " (guessed from the sessions your skills indexed here; override with the mc.perception.initiator preference)"
    : "Only sessions you started (no initiator could be guessed on this machine yet)";
}

function percVerdictClass(it) {
  if (!it.verdict) return "";
  return " pv-" + ({ TP: "tp", FP: "fp", BENIGN: "benign" }[it.verdict.kind] || "inc");
}

function percVerdictBadge(it) {
  const v = it.verdict;
  if (!v) return "";
  const map = { TP: ["v-tp", "\uD83D\uDD34 True positive"], FP: ["v-fp", "\uD83D\uDFE2 False positive"], BENIGN: ["v-benign", "\uD83D\uDD35 Benign"] };
  const m = map[v.kind] || ["v-inc", "\uD83D\uDFE1 Inconclusive"];
  const label = v.kind === "OTHER" && v.classification ? "\uD83D\uDFE1 " + v.classification : m[1];
  const what = it.inputKind === "incident" ? "incident" : "alert";
  const extra = [v.determination ? "Determination: " + v.determination : "", v.confidence ? "Confidence: " + v.confidence : ""].filter(Boolean);
  const tip = "Perception's verdict for this " + what + ": " + (v.classification || "no classification") + (extra.length ? " (" + extra.join(", ") + ")" : "") +
    ". This is Perception's assessment [asserted]; it is not Defender's classification" +
    (m[0] === "v-inc" ? " and is not a verdict, so do not treat it as clean or malicious." : ".");
  const detail = [v.determination, v.confidence ? v.confidence + " confidence" : ""].filter(Boolean).join(" \u00B7 ");
  return '<span class="pc-v ' + m[0] + '" title="' + esc(tip) + '">' + esc(label) + "</span>" +
    (detail ? '<span class="pc-vd" title="' + esc(extra.join(", ")) + '">' + esc(detail) + "</span>" : "");
}

function percQualityBadge(it) {
  const src = { validated: "Validated against the session's output files", index: "A Perception skill already used this session and saved a report for it", "ti-report": "Its threat intelligence report was confirmed earlier" }[it.qualitySource] || "";
  const outs = (it.outputs || []).map(function (o) { return o.name + (o.size != null ? " (" + fmtRepSize(o.size) + ")" : ""); }).join(", ");
  const tip = (it.quality === "partial" ? "Finished but incomplete: " + (it.qualityNote || "see the session") + ". " : "") + src + (outs ? ". Outputs: " + outs : "");
  return '<span class="pc-q q-' + it.quality + '" title="' + esc(tip) + '">' + (it.quality === "partial" ? "\u25D0 partial" : "\u2714 complete") + "</span>";
}

function percRunsChip(o) {
  const tot = (o.succeeded || 0) + (o.failed || 0) + (o.running || 0) + (o.waiting || 0);
  if (!tot) return "";
  const parts = [];
  if (o.succeeded) parts.push(o.succeeded + " other succeeded");
  if (o.failed) parts.push(o.failed + " failed or stopped");
  if (o.running) parts.push(o.running + " in progress");
  if (o.waiting) parts.push(o.waiting + " waiting for input");
  return '<span class="pc-runs" title="Hidden runs of the same input: ' + esc(parts.join(", ")) + '">+' + tot + " other run" + (tot === 1 ? "" : "s") + " hidden</span>";
}

// Freeform follow-up seeded with the session's context (mirrors Findings' "Investigate" button).
function percInvestigate(it) {
  const lines = [];
  lines.push("- Playbook: " + it.playbookName);
  lines.push("- Input: " + it.title + (it.subtitle ? " (" + it.subtitle + ")" : ""));
  lines.push("- Perception session: " + it.sessionId);
  lines.push("- Completed: " + pDay(it.createdAt) + (it.mine ? " (started by me)" : it.initiator ? " (started by " + it.initiator + ")" : ""));
  lines.push("- Validation: " + it.quality + (it.qualityNote ? " - " + it.qualityNote : ""));
  if (it.summary) lines.push("- Summary: " + it.summary);
  const reps = (it.reports || []).map(function (r) { return "- " + r.path; });
  let starter =
    '[Describe how you want to investigate or act on this Perception session \u2014 e.g. "Check whether our own data confirms its findings and propose detections"]\\n\\n' +
    "Context \u2014 Perception session from the Mission Control Perception tab (reuse it; do not start a new Perception run):\\n" +
    lines.join("\\n");
  if (reps.length) starter += "\\n\\nSaved report file(s) \u2014 read them for full detail:\\n" + reps.join("\\n");
  const t = it.title || "Perception session";
  composeStarter("\uD83C\uDFAF " + (t.length > 42 ? t.slice(0, 42) + "\u2026" : t), starter);
}

function buildPercCard(it) {
  const card = document.createElement("div");
  card.className = "pcard q-" + it.quality + (it.mine ? " mine" : "") + percVerdictClass(it);
  const acts = [];
  const addAct = function (a, cls, text) {
    acts.push(a);
    return '<span class="rec"><button class="' + cls + '" data-ai="' + (acts.length - 1) + '" title="' +
      esc((a.reason ? a.reason + "\\n\\n" : "") + a.prompt) + '">' + text +
      '<span class="tuned" title="Tailored to this session">\u270E</span></button></span>';
  };
  const A = it.actions || {};
  let recs = "";
  if (A.pull) recs += addAct(A.pull, "pull", "\uD83D\uDCE5 " + esc(A.pull.label));
  (A.pivots || []).forEach(function (p) { recs += addAct(p, "piv", "\u25B6 " + esc(p.skill)); });
  recs += '<span class="rec"><button class="inv" title="Compose an editable prompt seeded with this session">\uD83C\uDFAF Investigate\u2026</button></span>';
  if (A.newRun) recs += addAct(A.newRun, "new", "\uFF0B " + esc(A.newRun.label));
  const reps = (it.reports || []).map(function (r) {
    return '<button class="rep" data-path="' + esc(r.path) + '" data-label="' + esc(r.label) + '" title="' + esc(r.path) + '">\uD83D\uDCC4 ' + esc(r.label) + "</button>";
  }).join("");
  const agents = (it.agents || []).map(function (a) { return '<span class="pagent done" title="Agent run completed">\u2714 ' + esc(a.replace(/ Agent$/, "")) + "</span>"; }).join("");
  const by = it.mine ? '<span class="me">you</span>' : esc(it.initiator || "?");
  card.innerHTML =
    '<div class="pc-h"><input type="checkbox" class="pc-sel" title="Select for a bulk Pull full session"' + (percSelected.has(it.sessionId) ? " checked" : "") + ' /><span class="pc-title">' + esc(it.title) + "</span>" + percQualityBadge(it) + percVerdictBadge(it) +
    '<span class="pc-meta" title="' + esc(it.createdAt || "") + '">' + esc(pDay(it.createdAt)) + " \u00B7 " + esc(pAge(it.createdAt)) + " \u00B7 by " + by + " \u00B7 " + percSessionLink(it) + "</span></div>" +
    (it.subtitle ? '<div class="pc-sub">' + esc(it.subtitle) + "</div>" : "") +
    (it.summary ? '<div class="pc-sum" title="' + esc(it.summary) + '">' + esc(it.summary) + "</div>" : "") +
    ((agents || it.otherRuns) ? '<div class="pc-row">' + agents + percRunsChip(it.otherRuns || {}) + "</div>" : "") +
    (reps ? '<div class="pc-row"><span class="lbl">Saved reports</span>' + reps + "</div>" : "") +
    '<div class="pc-acts">' + recs + '<a class="plink" href="' + esc(it.portalUrl) + '" target="_blank" rel="noopener" title="Open this session in the Defender portal">\u2197 Portal</a></div>';
  card.querySelectorAll("button[data-ai]").forEach(function (b) { b.onclick = function () { percRun(acts[Number(b.dataset.ai)]); }; });
  card.querySelectorAll(".rep").forEach(function (b) { b.onclick = function () { openReport(b.dataset.path, b.dataset.label); }; });
  card.querySelector(".inv").onclick = function () { percInvestigate(it); };
  if (percSelected.has(it.sessionId)) card.classList.add("sel");
  card.querySelector(".pc-sel").onchange = function (e) {
    if (e.target.checked) percSelected.add(it.sessionId); else percSelected.delete(it.sessionId);
    card.classList.toggle("sel", e.target.checked);
    renderPercSelBar();
    syncPercSelAll();
  };
  return card;
}

function buildPercPlaybook(pb) {
  const wrap = document.createElement("div");
  wrap.className = "pbook";
  const items = (pb.items || []).filter(percVisible);
  const folded = percCollapsed.has("pb:" + pb.id);
  const h = document.createElement("div");
  h.className = "pbook-h";
  h.innerHTML = (items.length ? '<input type="checkbox" class="pb-selall" data-pb="' + esc(pb.id) + '" title="Select every session shown in ' + esc(pb.portalName) + ' for a bulk Pull full session" />' : "") +
    '<span class="pb-t">' + (folded ? "\u25B8 " : "\u25BE ") + esc(pb.portalName) + "</span>" +
    (pb.agents || []).map(function (a) { return '<span class="pagent" title="Agent in this playbook">' + esc(a.replace(/ Agent$/, "")) + "</span>"; }).join("") +
    (pb.note ? '<span class="pb-info" title="' + esc(pb.note) + '">i</span>' : "") +
    '<span class="pb-n">' + items.length + (items.length !== (pb.items || []).length ? " of " + pb.items.length : "") + "</span>" +
    '<span class="pb-acts">' +
    (pb.refreshAction ? '<button class="btn ghost pb-sync" title="' + esc(pb.refreshAction.reason + (pb.awaiting ? " (" + pb.awaiting + " awaiting validation)" : "") + "\\n\\n" + pb.refreshAction.prompt) + '">\u27F3 Sync</button>' : "") +
    (pb.newRun ? '<button class="btn ghost pb-new" title="' + esc(pb.newRun.reason + "\\n\\n" + pb.newRun.prompt) + '">\uFF0B New run</button>'
      : '<span class="pb-portal" title="This playbook cannot be started over the Perception MCP; start it from the Defender portal (Threat Analytics).">portal-only</span>') +
    "</span>";
  h.onclick = function () {
    if (percCollapsed.has("pb:" + pb.id)) percCollapsed.delete("pb:" + pb.id); else percCollapsed.add("pb:" + pb.id);
    savePercCollapsed();
    renderPerception();
  };
  const nb = h.querySelector(".pb-new");
  if (nb) nb.onclick = function (e) { e.stopPropagation(); percRun(pb.newRun); };
  const rb = h.querySelector(".pb-sync");
  if (rb) rb.onclick = function (e) { e.stopPropagation(); percRun(pb.refreshAction); };
  const sa = h.querySelector(".pb-selall");
  if (sa) {
    sa.onclick = function (e) { e.stopPropagation(); };
    sa.onchange = function () {
      items.forEach(function (it) { if (sa.checked) percSelected.add(it.sessionId); else percSelected.delete(it.sessionId); });
      wrap.querySelectorAll(".pcard").forEach(function (c) {
        const cb = c.querySelector(".pc-sel");
        if (cb) { cb.checked = sa.checked; c.classList.toggle("sel", sa.checked); }
      });
      renderPercSelBar();
      syncPercSelAll();
    };
    sa.dataset.ids = items.map(function (it) { return it.sessionId; }).join(",");
  }
  wrap.appendChild(h);
  if (folded) return wrap;
  if (pb.note) {
    const n = document.createElement("div");
    n.className = "pb-note";
    n.innerHTML = esc(pb.note) + (PERC && PERC.portal && PERC.portal.sessions ? ' <a href="' + esc(PERC.portal.sessions) + '" target="_blank" rel="noopener">Open Sessions in the Defender portal \u2197</a>' : "");
    wrap.appendChild(n);
  }
  if (!items.length) {
    const e = document.createElement("div");
    e.className = "p-empty";
    if ((pb.items || []).length) e.textContent = "No sessions match the current filters (" + pb.items.length + " hidden).";
    else if (pb.awaiting) {
      e.innerHTML = pb.awaiting + " input" + (pb.awaiting === 1 ? "" : "s") + ' with a succeeded session awaiting validation. <button class="lnk">Validate \u2192</button>';
      e.querySelector(".lnk").onclick = function () { percRun(PERC.validateAction); };
    } else e.textContent = "No completed session in the cache.";
    wrap.appendChild(e);
    return wrap;
  }
  items.forEach(function (it) { wrap.appendChild(buildPercCard(it)); });
  return wrap;
}

function buildPercOther(other) {
  const lane = document.createElement("div");
  lane.className = "plane other";
  const folded = percCollapsed.has("lane:other");
  const h = document.createElement("div");
  h.className = "plane-h";
  h.innerHTML = '<span class="pl-t">' + (folded ? "\u25B8 " : "\u25BE ") + 'Other (read-only)</span><span class="pl-b">Active-testing and policy-deploying playbooks: Mission Control never starts these, open them in the Defender portal</span>';
  h.onclick = function () {
    if (percCollapsed.has("lane:other")) percCollapsed.delete("lane:other"); else percCollapsed.add("lane:other");
    savePercCollapsed();
    renderPerception();
  };
  lane.appendChild(h);
  if (folded) return lane;
  other.forEach(function (pb) {
    if (percReports) return;
    const items = (pb.items || []).filter(function (it) {
      if (percMine && !it.mine) return false;
      if (percSearch && [it.title, it.playbookName, it.initiator, it.sessionId].join(" ").toLowerCase().indexOf(percSearch) < 0) return false;
      return true;
    });
    if (!items.length) return;
    const wrap = document.createElement("div");
    wrap.className = "pbook";
    wrap.innerHTML = '<div class="pbook-h"><span class="pb-t">' + esc(pb.portalName) + '</span><span class="pb-n">' + items.length + (pb.total > items.length ? " of " + pb.total + " targets" : "") + "</span></div>";
    items.forEach(function (it) {
      const card = document.createElement("div");
      card.className = "pcard";
      card.innerHTML = '<div class="pc-h"><span class="pc-title">' + esc(it.title) + "</span>" +
        '<span class="pc-meta">' + esc(pDay(it.createdAt)) + " \u00B7 " + esc(pAge(it.createdAt)) + " \u00B7 by " + (it.mine ? '<span class="me">you</span>' : esc(it.initiator || "?")) + " \u00B7 " + percSessionLink(it) + "</span></div>" +
        (percRunsChip(it.otherRuns || {}) ? '<div class="pc-row">' + percRunsChip(it.otherRuns || {}) + "</div>" : "") +
        '<div class="pc-acts"><span class="rec"><button class="rd" title="' + esc(it.readPrompt) + '">\uD83D\uDCD6 Read summary<span class="tuned" title="Read-only prompt">\u270E</span></button></span>' +
        '<a class="plink" href="' + esc(it.portalUrl) + '" target="_blank" rel="noopener">\u2197 Open in portal</a></div>';
      card.querySelector(".rd").onclick = function () { composeStarter("\uD83D\uDCD6 " + it.playbookName, it.readPrompt); };
      wrap.appendChild(card);
    });
    lane.appendChild(wrap);
  });
  return lane;
}

// Verdict filter pills, shown inside the SOC lane (triage and investigation verdicts are SOC-specific).
function buildPercVerdictPills(lane) {
  const el = document.createElement("div");
  el.className = "vpills";
  // Counts honor Mine / Partial / Reports / search but not the verdict filter itself, so every pill shows what it would reveal.
  const counts = { tp: 0, fp: 0, inc: 0, benign: 0 };
  let any = 0;
  (lane.playbooks || []).forEach(function (pb) {
    (pb.items || []).forEach(function (it) {
      const k = percVerdictKey(it);
      if (k) { any++; if (percMatch(it, true)) counts[k]++; }
    });
  });
  if (!any) return null;
  const defs = [["tp", "v-tp", "\uD83D\uDD34 True positive"], ["fp", "v-fp", "\uD83D\uDFE2 False positive"], ["inc", "v-inc", "\uD83D\uDFE1 Inconclusive"]];
  if (counts.benign || percVerdicts.has("benign")) defs.push(["benign", "v-benign", "\uD83D\uDD35 Benign"]);
  el.innerHTML = '<span class="vlbl" title="Perception\u2019s verdict on triaged alerts and investigated incidents. Selecting any shows only the Triage alert and Investigate attack cards with that verdict.">Verdict</span>' +
    defs.map(function (d) {
      return '<button class="vpill pc-v ' + d[1] + (percVerdicts.has(d[0]) ? " on" : "") + (counts[d[0]] ? "" : " zero") + '" data-vk="' + d[0] + '" title="Show only ' +
        esc(d[2].replace(/^\S+\s/, "")) + ' verdicts">' + esc(d[2]) + " " + counts[d[0]] + "</button>";
    }).join("") +
    (percVerdicts.size ? '<button class="vclear">\u2715 Clear</button>' : "");
  el.querySelectorAll(".vpill").forEach(function (b) {
    b.onclick = function () {
      const k = b.dataset.vk;
      if (percVerdicts.has(k)) percVerdicts.delete(k); else percVerdicts.add(k);
      try { localStorage.setItem("mc.perception.verdicts", JSON.stringify([...percVerdicts])); } catch (e) {}
      renderPerception();
    };
  });
  const cl = el.querySelector(".vclear");
  if (cl) cl.onclick = function () {
    percVerdicts.clear();
    try { localStorage.setItem("mc.perception.verdicts", "[]"); } catch (e) {}
    renderPerception();
  };
  return el;
}

function renderPerception() {
  renderPercHead();
  // A selection only ever covers cards that are on screen: drop ticks for sessions a filter or a refresh removed.
  if (percSelected.size) {
    const visible = new Set();
    ((PERC && PERC.lanes) || []).forEach(function (l) { (l.playbooks || []).forEach(function (pb) {
      (pb.items || []).filter(percVisible).forEach(function (it) { visible.add(it.sessionId); });
    }); });
    [...percSelected].forEach(function (id) { if (!visible.has(id)) percSelected.delete(id); });
  }
  const host = document.getElementById("pBody");
  const P = PERC;
  if (!P || !P.hasCache) {
    host.innerHTML = '<div class="empty-find"><div class="em"><span class="pico"></span></div><p>No Perception session cache found on this machine.</p>' +
      '<p style="font-size:12px">Click <b>Sync</b>: the agent reads your Perception sessions through the Perception MCP, keeps only the newest and best per input, and validates them. It is read-only and starts nothing.</p></div>';
    return;
  }
  host.innerHTML = "";
  if (!P.shown && P.cache.unvalidatedCandidates) {
    const b = document.createElement("div");
    b.className = "empty-find";
    b.innerHTML = '<div class="em">\u2705</div><p>' + P.cache.count + " sessions are cached but none are validated yet.</p>" +
      '<p style="font-size:12px">' + P.cache.unvalidatedCandidates + ' inputs have a succeeded session to check. <button class="lnk" id="pBannerValidate">Validate the newest 25 \u2192</button></p>';
    host.appendChild(b);
    document.getElementById("pBannerValidate").onclick = function () { percRun(PERC.validateAction); };
  }
  (P.lanes || []).forEach(function (lane) {
    const wrap = document.createElement("div");
    wrap.className = "plane";
    const folded = percCollapsed.has("lane:" + lane.id);
    let n = 0;
    (lane.playbooks || []).forEach(function (pb) { n += (pb.items || []).filter(percVisible).length; });
    const h = document.createElement("div");
    h.className = "plane-h";
    h.innerHTML = '<span class="pl-t">' + (folded ? "\u25B8 " : "\u25BE ") + esc(lane.title) + '</span><span class="pl-b">' + esc(lane.blurb) + '</span><span class="pl-n">' + n + " session" + (n === 1 ? "" : "s") + "</span>";
    h.onclick = function () {
      if (percCollapsed.has("lane:" + lane.id)) percCollapsed.delete("lane:" + lane.id); else percCollapsed.add("lane:" + lane.id);
      savePercCollapsed();
      renderPerception();
    };
    wrap.appendChild(h);
    if (!folded && lane.id === "soc") {
      const pills = buildPercVerdictPills(lane);
      if (pills) wrap.appendChild(pills);
    }
    if (!folded) (lane.playbooks || []).forEach(function (pb) { wrap.appendChild(buildPercPlaybook(pb)); });
    host.appendChild(wrap);
  });
  if ((P.other || []).length) host.appendChild(buildPercOther(P.other));
  const f = document.createElement("div");
  f.className = "p-foot";
  f.innerHTML = "One card per input: the best finished session (quality, then agents completed, then newest). Duplicate, failed, stopped and in-progress runs are hidden. " +
    "The cache holds what the Perception MCP list returned (it sees roughly the last 7 days of activity), back to " + esc(pDay(P.cache.floor)) + ": older runs can exist, " +
    '<a href="' + esc((P.portal && P.portal.sessions) || "#") + '" target="_blank" rel="noopener">open the Perception sessions page \u2197</a>. ' +
    "\uD83D\uDCE5 and \u25B6 reuse the cached session and start nothing; \uFF0B New run asks first and is billed by Perception. " +
    'How the playbooks fit together: <a href="https://aka.ms/perceptionOpsGuide" target="_blank" rel="noopener">Perception Operations Guide \u2197</a>.';
  host.appendChild(f);
  renderPercSelBar();
  syncPercSelAll();
}

document.getElementById("pSync").onclick = function () {
  if (PERC && PERC.refreshAction) percRun(PERC.refreshAction); else toast("Perception data not loaded yet");
};
document.getElementById("pPending").onclick = function () { if (PERC && PERC.validateAction) percRun(PERC.validateAction); };
document.getElementById("pMine").onclick = function () {
  percMine = !percMine;
  try { localStorage.setItem("mc.perception.mine", percMine ? "1" : "0"); } catch (e) {}
  renderPerception();
};
document.getElementById("pPartial").onclick = function () {
  percPartial = !percPartial;
  try { localStorage.setItem("mc.perception.partial", percPartial ? "1" : "0"); } catch (e) {}
  renderPerception();
};
document.getElementById("pReports").onclick = function () {
  percReports = !percReports;
  try { localStorage.setItem("mc.perception.reports", percReports ? "1" : "0"); } catch (e) {}
  renderPerception();
};
document.getElementById("pSearch").addEventListener("input", function (e) { percSearch = e.target.value.trim().toLowerCase(); renderPerception(); });
// Picks up a finished Sync/Validate without a manual reload: cheap (the server memoizes on file mtimes).
setInterval(function () { if (currentView === "perception" && !document.hidden) loadPerception(); }, 5000);

// ---- Reports tab: browse reports/ and preview inline ------------------------
// The rendering half already exists: /api/report serves any repo file (markdown
// through md.mjs, SVG/HTML with a real content type) and openReport() pops it
// full-screen. This section only adds the *browser* — /api/reports lists what is
// on disk, and the tree/list feeds the same URL into an inline iframe.
let REPORTS = { files: [], dirs: [], total: 0, scannedAt: 0 };
let repMode = "tree";        // "tree" | "recent"
let repFilter = "";
let repType = "all";         // all | md | svg | html | kql
let repSelected = null;      // { path, name }
let repOpenDirs = new Set(); // expanded folders, by repo-relative dir path
try {
  const m = localStorage.getItem("mc.reports.mode");
  if (m === "tree" || m === "recent") repMode = m;
  const t = localStorage.getItem("mc.reports.type");
  if (t === "all" || t === "md" || t === "svg" || t === "html" || t === "kql") repType = t;
  const d = JSON.parse(localStorage.getItem("mc.reports.dirs") || "[]");
  if (Array.isArray(d)) repOpenDirs = new Set(d.map(String));
} catch (e) {}

const REP_ICON = { md: "\uD83D\uDCDD", svg: "\uD83D\uDCCA", html: "\uD83C\uDF10", kql: "\uD83D\uDD0E" };

function saveRepDirs() {
  try { localStorage.setItem("mc.reports.dirs", JSON.stringify([...repOpenDirs])); } catch (e) {}
}

// Pin the split pane to the bottom of the viewport. A fixed calc() can't survive
// the tabs row or the filter row wrapping on a narrow panel, so the real height
// is measured from wherever the split actually lands. Only meaningful while the
// tab is visible — getBoundingClientRect() reads 0 on a display:none element.
function sizeRepSplit() {
  if (currentView !== "reports") return;
  const split = document.getElementById("repSplit");
  if (!split) return;
  const main = document.querySelector(".main");
  const pad = main ? parseFloat(getComputedStyle(main).paddingBottom) || 0 : 16;
  split.style.height = Math.max(320, Math.round(window.innerHeight - split.getBoundingClientRect().top - pad)) + "px";
}
window.addEventListener("resize", sizeRepSplit);
// The rail collapsing or being dragged also reflows .main, which can wrap the
// tabs/filter rows and move the split. A ResizeObserver catches every one of
// those without each caller having to remember to re-measure.
try {
  const main = document.querySelector(".main");
  if (main && window.ResizeObserver) new ResizeObserver(sizeRepSplit).observe(main);
} catch (e) {}

async function loadReports(refresh) {
  try {
    const res = await fetch("/api/reports" + (refresh ? "?refresh=1" : ""));
    REPORTS = await res.json();
  } catch (e) {
    REPORTS = { files: [], dirs: [], total: 0, scannedAt: Date.now() };
    toast("\u26A0\uFE0F " + e.message);
  }
  const badge = document.getElementById("reportCount");
  badge.textContent = REPORTS.total || 0;
  badge.classList.toggle("zero", !REPORTS.total);
  renderReports();
}

// Files surviving the search box and the type dropdown. The server already
// returns newest-first, so both view modes inherit that ordering.
function repVisible() {
  const q = repFilter.trim().toLowerCase();
  return (REPORTS.files || []).filter(f => {
    if (repType !== "all" && f.kind !== repType) return false;
    if (!q) return true;
    return f.path.toLowerCase().includes(q);
  });
}

function fmtRepSize(bytes) {
  const n = Number(bytes) || 0;
  return n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB";
}

function renderReports() {
  document.querySelectorAll("#repViewToggle button").forEach(b => b.classList.toggle("on", b.dataset.mode === repMode));
  const files = repVisible();
  const count = document.getElementById("repCount");
  const filtered = files.length !== (REPORTS.total || 0);
  count.textContent = REPORTS.total
    ? (filtered ? files.length + " of " + REPORTS.total : REPORTS.total + " report" + (REPORTS.total === 1 ? "" : "s"))
    : "";
  const tree = document.getElementById("repTree");
  // Expanding a folder rebuilds every row, which would otherwise snap a
  // scrolled-down tree back to the top and lose the analyst's place.
  const keepScroll = tree.scrollTop;
  tree.innerHTML = "";
  if (!files.length) {
    const d = document.createElement("div");
    d.className = "rep-empty";
    d.textContent = REPORTS.total ? "No reports match this filter." : "No reports found under reports/.";
    tree.appendChild(d);
    return;
  }
  if (repMode === "recent") renderRepList(tree, files); else renderRepTree(tree, files);
  tree.scrollTop = keepScroll;
}

// Flat "most recent first" list — folder shown as a dim prefix so the origin is
// still readable without the tree.
function renderRepList(host, files) {
  for (const f of files) {
    host.appendChild(repFileRow(f, f.dir ? f.dir + "/" + f.name : f.name, 0));
  }
}

// Collapsible folder tree. Folders are derived from the *visible* files so an
// active filter prunes empty branches instead of leaving dead folders behind.
function renderRepTree(host, files) {
  const byDir = new Map();
  for (const f of files) {
    if (!byDir.has(f.dir)) byDir.set(f.dir, []);
    byDir.get(f.dir).push(f);
  }
  // Every directory that holds visible files, plus its ancestors.
  const dirs = new Set();
  for (const d of byDir.keys()) {
    if (!d) continue;
    const parts = d.split("/");
    for (let i = 1; i <= parts.length; i++) dirs.add(parts.slice(0, i).join("/"));
  }
  // Filtering implies intent to find something, so auto-expand rather than
  // making the analyst click through folders to see what matched.
  const forceOpen = !!repFilter.trim();
  const children = (parent) => [...dirs]
    .filter(d => (parent ? d.startsWith(parent + "/") : true) && d.split("/").length === (parent ? parent.split("/").length + 1 : 1))
    .sort();

  const emit = (dir, depth) => {
    const kids = children(dir);
    const own = byDir.get(dir) || [];
    if (dir) {
      const open = forceOpen || repOpenDirs.has(dir);
      // Count includes nested files so a collapsed parent still advertises its size.
      let n = 0;
      for (const [d, arr] of byDir) if (d === dir || d.startsWith(dir + "/")) n += arr.length;
      host.appendChild(repDirRow(dir, depth, open, n));
      if (!open) return;
    }
    for (const k of kids) emit(k, dir ? depth + 1 : 0);
    for (const f of own) host.appendChild(repFileRow(f, f.name, dir ? depth + 1 : 0));
  };
  emit("", 0);
}

function repDirRow(dir, depth, open, n) {
  const b = document.createElement("button");
  b.className = "repnode repdir";
  b.style.paddingLeft = (10 + depth * 14) + "px";
  b.innerHTML = '<span class="caret">' + (open ? "\u25BE" : "\u25B8") + '</span>' +
    '<span class="ico">\uD83D\uDCC1</span>' +
    '<span class="fname">' + esc(dir.split("/").pop()) + '</span>' +
    '<span class="dcount">' + n + '</span>';
  b.title = dir;
  b.onclick = () => {
    if (repOpenDirs.has(dir)) repOpenDirs.delete(dir); else repOpenDirs.add(dir);
    saveRepDirs();
    renderReports();
  };
  return b;
}

function repFileRow(f, label, depth) {
  const b = document.createElement("button");
  b.className = "repnode repfile" + (repSelected && repSelected.path === f.path ? " on" : "");
  b.dataset.path = f.path; // lets selectReport move the highlight without a rebuild
  b.style.paddingLeft = (10 + depth * 14) + "px";
  b.innerHTML = '<span class="ico">' + (REP_ICON[f.kind] || "\uD83D\uDCC4") + '</span>' +
    '<span class="fname">' + esc(label) + '</span>';
  b.title = f.path + "  \u00b7  " + fmtRepSize(f.size);
  b.onclick = () => selectReport(f);
  return b;
}

// Load a report into the inline preview. The path is repo-relative, so it goes
// straight to the same endpoint the full-screen modal uses.
function selectReport(f) {
  repSelected = { path: f.path, name: f.name };
  const q = "/api/report?path=" + encodeURIComponent(f.path);
  const frame = document.getElementById("repFrame");
  frame.src = q;
  frame.style.display = "";
  document.getElementById("repBlank").style.display = "none";
  document.getElementById("repTitle").textContent = f.name;
  document.getElementById("repPath").textContent = f.dir ? "reports/" + f.dir : "reports";
  document.getElementById("repExpand").style.display = "";
  document.getElementById("repPdf").style.display = isMdPath(f.path) ? "" : "none";
  resetPdfBtn(document.getElementById("repPdf"));
  // Selection only moves a highlight, so nudge the two affected rows rather
  // than rebuilding several hundred of them (which would also fight scrolling).
  document.querySelectorAll("#repTree .repfile.on").forEach(el => el.classList.remove("on"));
  const row = document.querySelector('#repTree .repfile[data-path="' + CSS.escape(f.path) + '"]');
  if (row) row.classList.add("on");
}

document.getElementById("repSearch").addEventListener("input", (e) => { repFilter = e.target.value; renderReports(); });
document.getElementById("repTypeSel").addEventListener("change", (e) => {
  repType = e.target.value;
  try { localStorage.setItem("mc.reports.type", repType); } catch (err) {}
  renderReports();
});
document.getElementById("repTypeSel").value = repType;
document.getElementById("repRefresh").onclick = () => { toast("Re-scanning reports\u2026"); loadReports(true); };
document.getElementById("repExpand").onclick = () => { if (repSelected) { openReport(repSelected.path, repSelected.name); setReportFull(true); } };
document.querySelectorAll("#repViewToggle button").forEach(b => b.addEventListener("click", () => {
  repMode = b.dataset.mode;
  try { localStorage.setItem("mc.reports.mode", repMode); } catch (e) {}
  renderReports();
}));

// --- Resizable tree/preview divider (mirrors the left rail's drag handle) ---
(function () {
  const MIN = 200, MAX = 620;
  let w = 330;
  try { const s = parseInt(localStorage.getItem("mc.reports.width"), 10); if (s >= MIN && s <= MAX) w = s; } catch (e) {}
  const split = document.getElementById("repSplit");
  const handle = document.getElementById("repResize");
  const setW = (px) => {
    w = Math.max(MIN, Math.min(MAX, Math.round(px)));
    if (split) split.style.setProperty("--rep-w", w + "px");
  };
  setW(w);
  if (!handle || !split) return;
  let dragging = false;
  handle.addEventListener("mousedown", (e) => {
    dragging = true; handle.classList.add("dragging");
    document.body.style.userSelect = "none"; document.body.style.cursor = "col-resize";
    e.preventDefault();
  });
  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    setW(e.clientX - split.getBoundingClientRect().left);
  });
  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false; handle.classList.remove("dragging");
    document.body.style.userSelect = ""; document.body.style.cursor = "";
    try { localStorage.setItem("mc.reports.width", String(w)); } catch (e) {}
  });
})();
// --- Prune findings dialog (age + severity) ---
let pruneSel = new Set(SEV_ORDER); // selected severities to prune; all by default
function pruneMatchCount() {
  const days = Number(document.getElementById("pruneAge").value) || 0;
  const cutoff = days > 0 ? Date.now() - days * 86400000 : 0;
  const useSev = pruneSel.size > 0 && pruneSel.size < SEV_ORDER.length;
  let n = 0;
  for (const f of (FINDINGS.findings || [])) {
    const sev = (f.severity || "info").toLowerCase();
    if (useSev && !pruneSel.has(sev)) continue;
    if (pruneSel.size === 0) continue;
    if (cutoff && !((Number(f.ts) || 0) < cutoff)) continue;
    n++;
  }
  return n;
}
function renderPruneSevs() {
  const by = (FINDINGS.summary && FINDINGS.summary.counts) || {};
  const host = document.getElementById("pruneSevs");
  host.innerHTML = SEV_ORDER.map(function (s) {
    const on = pruneSel.has(s);
    return '<span class="sev-pill sev-' + s + (on ? "" : " dim") + '" data-sev="' + s + '">' + (by[s] || 0) + " " + s + "</span>";
  }).join("");
  host.querySelectorAll(".sev-pill").forEach(function (p) {
    p.onclick = function () {
      const s = p.getAttribute("data-sev");
      if (pruneSel.has(s)) pruneSel.delete(s); else pruneSel.add(s);
      renderPruneSevs();
      updatePrunePreview();
    };
  });
}
function updatePrunePreview() {
  const n = pruneMatchCount();
  const m = (FINDINGS.findings || []).length;
  const el = document.getElementById("prunePreview");
  el.textContent = n ? ("Matches " + n + " of " + m + " finding" + (m === 1 ? "" : "s") + ".") : "No findings match.";
  const ok = document.getElementById("pruneOk");
  ok.textContent = n ? ("\uD83D\uDDD1\uFE0F Delete " + n) : "\uD83D\uDDD1\uFE0F Delete";
  ok.disabled = !n;
  const arc = document.getElementById("pruneArchive");
  if (arc) {
    arc.textContent = n ? ("🗄️ Archive " + n) : "🗄️ Archive";
    arc.disabled = !n;
  }
}
function openPrune() {
  const m = (FINDINGS.findings || []).length;
  if (!m) { toast("Nothing to clear"); return; }
  pruneSel = new Set(SEV_ORDER);
  document.getElementById("pruneAge").value = "0";
  renderPruneSevs();
  updatePrunePreview();
  document.getElementById("pruneModal").classList.add("on");
}
function closePrune() { document.getElementById("pruneModal").classList.remove("on"); }
async function doPrune() {
  const days = Number(document.getElementById("pruneAge").value) || 0;
  const sevs = [...pruneSel];
  const body = { olderThanDays: days, severities: sevs.length === SEV_ORDER.length ? [] : sevs };
  try {
    const res = await fetch("/api/findings/prune", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    FINDINGS = await res.json();
    sevFilter.clear();
    const t = FINDINGS.summary ? FINDINGS.summary.total : (FINDINGS.findings || []).length;
    const cnt = document.getElementById("findCount");
    cnt.textContent = t;
    cnt.classList.toggle("zero", !t);
    syncCompactBtn();
    renderFindings();
    closePrune();
    toast("Findings pruned");
  } catch (e) { toast("⚠️ " + e.message); }
}
// Archive uses the SAME criteria as prune, but preserves the matched findings to
// a timestamped snapshot before removing them from the live view.
async function doArchive() {
  const days = Number(document.getElementById("pruneAge").value) || 0;
  const sevs = [...pruneSel];
  const body = { olderThanDays: days, severities: sevs.length === SEV_ORDER.length ? [] : sevs };
  try {
    const res = await fetch("/api/findings/archive", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const j = await res.json();
    FINDINGS = { findings: j.findings, summary: j.summary };
    ARCHIVES = j.archives || ARCHIVES;
    sevFilter.clear();
    archiveView = null;
    setLiveControlsDisabled(false);
    const t = FINDINGS.summary ? FINDINGS.summary.total : (FINDINGS.findings || []).length;
    const cnt = document.getElementById("findCount");
    cnt.textContent = t;
    cnt.classList.toggle("zero", !t);
    syncCompactBtn();
    renderArchiveSel();
    renderFindings();
    closePrune();
    toast("Archived " + (j.archived || 0) + " → " + (j.file || "archive"));
  } catch (e) { toast("⚠️ " + e.message); }
}
document.getElementById("pruneAge").onchange = updatePrunePreview;
document.getElementById("pruneClose").onclick = closePrune;
document.getElementById("pruneCancel").onclick = closePrune;
document.getElementById("pruneOk").onclick = function () { if (!this.disabled) doPrune(); };
document.getElementById("pruneArchive").onclick = function () { if (!this.disabled) doArchive(); };
bindBackdropClose("pruneModal", closePrune);
document.getElementById("findClear").onclick = openPrune;
document.getElementById("archiveSel").onchange = (e) => viewArchive(e.target.value);
document.getElementById("findSearch").addEventListener("input", (e) => { findSearch = e.target.value.trim().toLowerCase(); renderFindings(); });
document.getElementById("findArch").onclick = () => setSearchArchives(!searchArchives);
// Reflect the persisted cross-archive-search choice on first paint.
(function initSearchArchives() {
  const btn = document.getElementById("findArch");
  if (btn) btn.classList.toggle("on", searchArchives);
  const inp = document.getElementById("findSearch");
  if (inp && searchArchives) inp.placeholder = "Search findings + archives…";
})();

loadFindings();
setInterval(loadFindings, 5000);
// Live investigation strip: a faster poll for in-flight status (cheap, local,
// and skipped while the window is hidden) plus a 1s local tick so the elapsed
// timers move smoothly rather than jumping every poll.
loadActivity();
loadAutopilot();
setInterval(loadActivity, 2500);
setInterval(tickElapsed, 1000);
loadCostingData();
loadPerception();

load();</script>
</body>
</html>`;
}

// Small helper so the client script has the same emoji map without importing.
function domainIconsForClient() {
    return {
        incidents: "🔴", identity: "🔐", spn: "🤖", endpoint: "🖥️",
        email: "📧", admin: "🔑", cloud: "☁️", exposure: "🛡️", perception: '<span class="pico"></span>',
    };
}
