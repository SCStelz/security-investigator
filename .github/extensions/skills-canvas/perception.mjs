// Data layer for the Mission Control Perception tab.
//
// The Perception MCP is only reachable by the agent, so this module never calls
// it. It reads what the perception-session-cache skill already keeps on disk
// (temp/perception_session_cache.json, via session_cache.py) and turns ~1,000
// noisy portal sessions into a small browsable list: only the BEST finished
// session per input, grouped Operations-Guide lane -> playbook. Sync and
// Validate are agent prompts (the tab launches the perception-session-cache
// skill through the normal compose/run path), not code here.
//
// Everything is best-effort: a missing cache, index or reports folder yields a
// smaller (or empty) payload, never an exception.
//
// The grouping/ranking rules mirror session_cache.py (group_key, effective_quality,
// rank_key); keep the two in step.

import { open, readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";

const CACHE_FILE = ["temp", "perception_session_cache.json"];
const INDEX_FILE = ["temp", "perception_sessions.json"];
const REPORTS_DIR = ["reports", "perception"];
const SESSION_RE = /perception\/session\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i;
// The mandatory per-report header (REFERENCE §9): "**Perception session:** [link] ..." or "... none (<reason>)".
const SESSION_LINE_RE = /^\s*\*\*Perception sessions?:\*\*(.*)$/im;
// Folders holding batch reports that list many sessions; they belong to no single card.
const SKIP_REPORT_DIRS = new Set(["session-cache"]);
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const PREF_INITIATOR = "mc.perception.initiator"; // overrides the guessed "my" initiator id

const TI_PLAYBOOKS = new Set(["analyze-article", "proactive-protection", "detect-emerging-threats"]);
// Playbooks whose card carries Perception's verdict (parsed from the report during validation).
const VERDICT_PLAYBOOKS = new Set(["triage-security-copilot", "investigate-incident"]);
// Playbooks whose card description is read from the session during validation (recon report Summary, posture summary.md).
const SUMMARY_PLAYBOOKS = new Set(["run-reconnaissance", "assess-identity-risk", "prioritize-posture"]);
const QUALITY_RANK = { complete: 2, partial: 1, failed: 0 };
const OTHER_PER_PLAYBOOK = 8;
const PLAYBOOK_REFRESH_LIMIT = 50; // per-playbook Sync validates more than the global batch of 25

// Lane -> playbook order follows the Operations Guide ("From first alert to verified outcome").
// agents: static, used for chips and for ranking equally good sessions.
// startable: false = portal-only (the MCP cannot start it), so the tab offers no run button.
const PLAYBOOKS = {
    "triage-security-copilot": { portal: "Triage alert", skill: "perception-triage-alert", agents: ["Triage Agent"], kind: "alert", startable: true, hint: "a Defender alert ID",
        // Observed limitation (REFERENCE section 3 step 7): automatic Triage Agent runs are not returned by list_sessions, so they can never be cards here.
        note: "Shows the runs the Perception MCP returns. Automatic Triage Agent runs are not returned by the API, so an alert can be triaged without a card here: its verdict is on the alert itself, and the agent\u2019s reasoning is only in the Defender portal." },
    "investigate-incident": { portal: "Investigate attack", skill: "perception-investigate-attack", agents: ["Attack Investigation Agent"], kind: "incident", startable: true, hint: "a Defender incident number" },
    "analyze-article": { portal: "Extract threat intelligence", skill: "perception-extract-threat-intel", agents: ["Threat Intelligence Agent"], kind: "article", startable: true, hint: "a threat article (title, ID or URL)" },
    "detect-emerging-threats": { portal: "Detect emerging threats", skill: "perception-extract-threat-intel", agents: ["Threat Intelligence Agent", "Detection Authoring Agent"], kind: "article", startable: false, hint: "" },
    "proactive-protection": { portal: "Protect against a threat", skill: "perception-protect-against-threat", agents: ["Threat Intelligence Agent", "Recon Agent", "Detection Authoring Agent", "Posture Prioritization Agent"], kind: "article", startable: true, hint: "a threat article (title, ID or URL)" },
    "run-reconnaissance": { portal: "Identify attack paths", skill: "perception-identify-attack-paths", agents: ["Recon Agent"], kind: "subscription", startable: true, hint: "an Azure subscription ID" },
    "assess-identity-risk": { portal: "Assess identity risks", skill: "perception-assess-identity-risk", agents: ["Recon Agent"], kind: "identity", startable: true, hint: "a user-assigned managed identity" },
    "prioritize-posture": { portal: "Plan for posture remediation", skill: "perception-plan-posture-remediation", agents: ["Posture Prioritization Agent"], kind: "none", startable: true, hint: "" },
};

const LANES = [
    { id: "soc", title: "SOC", blurb: "Respond to an alert or an incident", playbooks: ["triage-security-copilot", "investigate-incident"] },
    { id: "threat", title: "Threat-led", blurb: "Turn a threat article into intelligence, detections and protection", playbooks: ["analyze-article", "detect-emerging-threats", "proactive-protection"] },
    { id: "exposure", title: "Exposure", blurb: "Find attack paths, identity risk and what to fix first", playbooks: ["run-reconnaissance", "assess-identity-risk", "prioritize-posture"] },
];

// Active testing or policy-deploying playbooks: listed read-only, never run from here (REFERENCE §1.4).
const BLOCKED = {
    "red-web-pentest": "Run web pen test",
    "find-fix-web-app-security-risks": "Protect web app",
    "threat-informed-posture-hardening": "Close identity attack paths",
    "phishing-resistant-authentication": "Reduce credential phishing risk",
};

// ---- helpers ---------------------------------------------------------------

const tsOf = (v) => {
    const t = Date.parse(String(v || "").replace(/(\.\d{3})\d+/, "$1"));
    return Number.isFinite(t) ? t : 0;
};
const isoOf = (v) => {
    const t = tsOf(v);
    return t ? new Date(t).toISOString() : null;
};
const lc = (v) => String(v == null ? "" : v).toLowerCase();

async function readJson(file) {
    try {
        return JSON.parse((await readFile(file, "utf8")).replace(/^\uFEFF/, ""));
    } catch {
        return null;
    }
}
async function mtimeOf(file) {
    try {
        return (await stat(file)).mtimeMs;
    } catch {
        return 0;
    }
}

function artKey(s) {
    return s.articleId || s.articleUrl || s.title || s.id;
}

/** One key per (playbook, input): sessions that are re-runs of the same thing. */
export function groupKey(s) {
    const pb = s.playbook || "?";
    if (pb === "prioritize-posture") return pb;
    if (TI_PLAYBOOKS.has(pb)) return `${pb}|${lc(artKey(s))}`;
    const ins = {};
    for (const i of s.inputs || []) if (i && i.type) ins[i.type] = i.value;
    for (const [t, tag] of [["defenderIncidentId", "incident"], ["defenderAlertId", "alert"], ["defenderTriageAlertId", "alert"]]) {
        if (ins[t]) return `${pb}|${tag}:${lc(ins[t])}`;
    }
    if (ins.azureSubscriptionId) {
        return `${pb}|sub:${lc(ins.azureSubscriptionId)}` + (ins.azureIdentityId ? `|id:${lc(ins.azureIdentityId)}` : "");
    }
    if (BLOCKED[pb] && ins.target) return `${pb}|target:${lc(ins.target)}`;
    return `${pb}|${s.title || s.id}`;
}

/** { quality, source } for a session: validated beats "a skill saved a report for it" beats a validated TI report. */
export function effectiveQuality(s, idx) {
    if (s.quality in QUALITY_RANK) return { quality: s.quality, source: "validated" };
    if (s.status === "succeeded") {
        const e = idx.get(s.id);
        if (e) return { quality: lc(e.coverage).startsWith("partial") ? "partial" : "complete", source: "index" };
        if (s.playbook === "analyze-article" && s.tiReport === true) return { quality: "complete", source: "ti-report" };
    }
    return { quality: null, source: null };
}

function agentRatio(s) {
    const exp = (PLAYBOOKS[s.playbook] || {}).agents || [];
    return exp.length ? Math.min(1, (s.agents || []).length / exp.length) : 1;
}

/** (quality rank, agents completed / expected, createdAt) — higher is better. */
function betterThan(a, b, idx) {
    const ra = QUALITY_RANK[effectiveQuality(a, idx).quality] ?? -1;
    const rb = QUALITY_RANK[effectiveQuality(b, idx).quality] ?? -1;
    if (ra !== rb) return ra > rb;
    const ga = agentRatio(a), gb = agentRatio(b);
    if (ga !== gb) return ga > gb;
    if ((a.thin || 0) !== (b.thin || 0)) return (a.thin || 0) < (b.thin || 0); // a thin report (stopped/empty agent step) loses a tie
    if (!!a.verdict !== !!b.verdict) return !!a.verdict; // the session whose verdict was read wins a tie
    return tsOf(a.createdAt) > tsOf(b.createdAt);
}

// ---- titles ----------------------------------------------------------------

const stripPlaybookPrefix = (t) => String(t || "").replace(/^[^-]{3,40}? - /, "");

function describe(s, meta) {
    const inp = (type) => (s.inputs || []).find((i) => i.type === type);
    const pb = s.playbook;
    if (meta.kind === "incident") {
        const i = inp("defenderIncidentId") || inp("defenderAlertId");
        const m = /^(?:Incident|Alert):\s*([^\s]+)\s*-\s*(.*)$/s.exec(i?.displayName || "");
        const id = i?.value || (m && m[1]) || "";
        const name = (m && m[2]) || "";
        return { kind: i?.type === "defenderAlertId" ? "alert" : "incident", value: id, title: (i?.type === "defenderAlertId" ? "Alert " : "Incident #") + id, subtitle: name };
    }
    if (meta.kind === "alert") {
        const i = inp("defenderTriageAlertId");
        const id = i?.value || "";
        const name = String(i?.displayName || "").replace(new RegExp("\\s*-\\s*" + id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$"), "");
        return { kind: "alert", value: id, title: name || "Alert " + id, subtitle: id };
    }
    if (meta.kind === "article") {
        const t = s.articleTitle || s.articleUrl || stripPlaybookPrefix(s.title);
        return { kind: "article", value: s.articleId || s.articleUrl || "", title: t, subtitle: s.articleUrl && s.articleTitle ? s.articleUrl : "" };
    }
    if (meta.kind === "subscription") {
        const i = inp("azureSubscriptionId");
        return { kind: "subscription", value: i?.value || "", title: i?.displayName || stripPlaybookPrefix(s.title), subtitle: "" };
    }
    if (meta.kind === "identity") {
        const sub = inp("azureSubscriptionId");
        const id = inp("azureIdentityId");
        const arm = String(id?.value || "");
        const dn = String(id?.displayName || "");
        return { kind: "identity", value: arm, title: (dn.startsWith("/") ? dn.split("/").pop() : dn) || arm.split("/").pop() || stripPlaybookPrefix(s.title), subtitle: sub?.displayName || "" };
    }
    if (pb === "prioritize-posture") return { kind: "none", value: "", title: meta.portal, subtitle: "" };
    return { kind: "other", value: "", title: stripPlaybookPrefix(s.title) || s.id, subtitle: "" };
}

// A cheap change signature for the saved-report folders: directory mtimes only (a new report file bumps its
// folder), so the tab picks up a report written by a Pull without re-reading every file on each poll.
async function reportsSig(repoRoot) {
    const out = [];
    async function walk(dir, depth) {
        if (depth > 3) return;
        let entries;
        try {
            entries = await readdir(dir, { withFileTypes: true });
        } catch {
            return;
        }
        out.push(await mtimeOf(dir));
        for (const e of entries) if (e.isDirectory() && !e.name.startsWith(".") && !e.isSymbolicLink()) await walk(path.join(dir, e.name), depth + 1);
    }
    await walk(path.join(repoRoot, ...REPORTS_DIR), 0);
    return out.join(",");
}

// ---- saved reports ---------------------------------------------------------

async function scanReports(repoRoot) {
    const root = path.join(repoRoot, ...REPORTS_DIR);
    const bySession = new Map(); // guid -> [{path,label}]
    const dirFiles = new Map(); // dir (repo-relative) -> [file names]
    const hits = []; // {guid, rel, dir, name}
    async function walk(dir, rel, depth) {
        if (depth > 4) return;
        let entries;
        try {
            entries = await readdir(dir, { withFileTypes: true });
        } catch {
            return;
        }
        for (const e of entries) {
            if (e.name.startsWith(".") || e.isSymbolicLink()) continue;
            const abs = path.join(dir, e.name);
            const r = rel + "/" + e.name;
            if (e.isDirectory()) {
                if (depth === 0 && SKIP_REPORT_DIRS.has(e.name)) continue;
                await walk(abs, r, depth + 1);
                continue;
            }
            if (!e.isFile() || !/\.md$/i.test(e.name)) continue;
            if (!dirFiles.has(rel)) dirFiles.set(rel, []);
            dirFiles.get(rel).push(e.name);
            let head = "";
            try {
                const fh = await open(abs, "r");
                try {
                    const buf = Buffer.alloc(6144);
                    const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
                    head = buf.subarray(0, bytesRead).toString("utf8").split(/\r?\n/).slice(0, 30).join("\n");
                } finally {
                    await fh.close();
                }
            } catch {
                continue;
            }
            // Prefer the explicit header line; fall back to the first link only for older reports without one.
            const headerLine = SESSION_LINE_RE.exec(head);
            const m = SESSION_RE.exec(headerLine ? headerLine[1] : head);
            if (m) hits.push({ guid: lc(m[1]), rel: r, dir: rel, name: e.name });
        }
    }
    await walk(root, "reports/perception", 0);
    const add = (guid, p, label) => {
        const list = bySession.get(guid) || [];
        if (!list.some((x) => x.path === p)) list.push({ path: p, label });
        bySession.set(guid, list);
    };
    for (const h of hits) {
        add(h.guid, h.rel, h.name);
        // Verbatim per-agent reports saved next to a skill's report.md live one level below the skill folder.
        if (h.dir.split("/").length >= 4) {
            for (const n of dirFiles.get(h.dir) || []) if (n !== h.name) add(h.guid, h.dir + "/" + n, n);
        } else {
            // Flat layout (older reports, e.g. reports/perception/investigate-attack/incident_<id>_<date>.md): a verbatim
            // Perception file saved beside it is attached when its name carries this session's first 8 characters.
            const id8 = h.guid.slice(0, 8);
            for (const n of dirFiles.get(h.dir) || []) if (n !== h.name && lc(n).includes(id8)) add(h.guid, h.dir + "/" + n, n);
        }
    }
    return bySession;
}

// ---- prompts (authored like an agent-written follow-up: natural trigger phrase, then evidence) -------------------

const dateOf = (iso) => (iso ? iso.slice(0, 10) : "unknown date");
const REUSE_TAIL = "Do NOT start a new Perception run; if this session turns out to be unusable, say why and stop.";

function sessionFacts(item) {
    const bits = [`Perception session ${item.sessionId} (${item.playbookName}, completed ${dateOf(item.createdAt)}, validation: ${item.quality})`];
    if (item.quality === "partial" && item.qualityNote) bits.push(`validation note: ${item.qualityNote}`);
    return bits.join("; ");
}

function actionsFor(item, meta) {
    const pb = item.playbook;
    const thing = item.inputKind === "article" ? `the article "${item.title}"`
        : item.inputKind === "incident" ? `incident ${item.inputValue}`
            : item.inputKind === "alert" ? `alert ${item.inputValue}`
                : item.inputKind === "subscription" ? `subscription ${item.inputValue}`
                    : item.inputKind === "identity" ? `the managed identity ${item.title}`
                        : "the tenant";
    const facts = sessionFacts(item);
    const saved = item.reports.length ? ` A saved report exists: ${item.reports[0].path}.` : "";
    const ctx = `Context from the Mission Control Perception tab: ${facts}.${saved}`;

    const pullPrompts = {
        "investigate-incident": `Search existing Perception investigations for incident ${item.inputValue} — reuse this exact session and read its outputs: ${facts}. Validate the report, save the full markdown report, and summarize the attack story with evidence tags. ${REUSE_TAIL}`,
        "triage-security-copilot": `Search existing Perception triage verdicts for alert ${item.inputValue} — reuse this exact session and read its triage report: ${facts}. Validate it, save the markdown report, and compare Perception's verdict with Defender's classification. ${REUSE_TAIL}`,
        "analyze-article": `Search existing Perception threat intel for ${thing} — reuse this exact session and read its threat intelligence report: ${facts}. Validate it, save the full markdown report, and present the TTPs, indicators and recommended actions. ${REUSE_TAIL}`,
        "detect-emerging-threats": `Search existing Perception threat intel for ${thing} — this session came from the portal-only Detect emerging threats playbook; reuse this exact session and read its threat intelligence and detection reports: ${facts}. Validate them, save the full markdown report, and present the TTPs and the proposed detections. ${REUSE_TAIL}`,
        "proactive-protection": `Search existing Perception protect runs for ${thing} — reuse this exact session and read all of its agent reports: ${facts}. Validate each stage, save the full markdown report with one verbatim file per Perception agent report, and present threat intelligence, attack paths, detections and posture fixes. ${REUSE_TAIL}`,
        "run-reconnaissance": `Find or read the Perception Identify attack paths (Recon Agent) run for ${thing} — reuse this exact session and read its reconnaissance report: ${facts}. Validate coverage, save the full markdown report, and verify the High and Medium paths against our own data. ${REUSE_TAIL}`,
        "assess-identity-risk": `Assess identity risks with Perception for ${thing} — reuse this exact session and read its reconnaissance report: ${facts}. Validate coverage, save the markdown report, and cross-check the identity's roles and scope in the Exposure Graph. ${REUSE_TAIL}`,
        "prioritize-posture": `Find the latest Perception Plan for posture remediation run, validate it, show the trend across recent runs and re-test its themes against our own data — reuse this exact session: ${facts}. Save the markdown report and add it to the history ledger. ${REUSE_TAIL}`,
    };
    const pull = {
        skill: meta.skill,
        entity: item.inputKind === "none" ? "" : (item.inputKind === "article" ? item.title : item.inputValue || item.title),
        label: "Pull full session",
        reason: "Read this exact cached session's outputs, validate them and save a markdown report (free: no new Perception run)",
        prompt: pullPrompts[pb] || `${ctx} Read it. ${REUSE_TAIL}`,
    };

    const P = [];
    const piv = (skill, entity, reason, prompt) => P.push({ skill, entity, reason, prompt });
    // Shared by the Extract threat intelligence card and the Protect / Detect emerging cards: every one of those
    // sessions carries a threat_intelligence_report.md from the same Threat Intelligence Agent.
    const campaignPivot = () => piv("threat-intel-campaign", item.title, "Turn the article into a tested hunting campaign",
        `Ingest the threat intelligence for ${thing} and build a hunting campaign. ${ctx} Use the Threat Intelligence report from that session (its threat_intelligence_report.md) as the source, test the hunts in Advanced Hunting and publish them to queries/threat-intelligence/.`);
    const tiPivots = () => {
        piv("perception-tune-detection", item.title, "Replay and tune the detections this session proposed, then re-encode a Detection Wizard link",
            `Tune detections from an existing Perception session for ${thing}. ${ctx} Use exactly this session (do not start a run): read its detection_report.md, list the candidates with readiness and measured volume, replay the ones that require tuning against our data, and hand back a Detection Wizard link without deploying anything.`);
        piv("perception-extract-threat-intel", item.title, "Read the Threat Intelligence report: TTPs, indicators, hunting queries",
            `Search existing Perception threat intel for ${thing} and present the Threat Intelligence report from this exact session. ${ctx} Verify its hunting queries and an IOC sweep against our tenant (bounded, read-only), then list what is worth turning into detections.`);
        campaignPivot();
        piv("detection-authoring", item.title, "Author custom detections from this session's detection report (author-only; no deploy)",
            `Create custom detections for ${thing} from the detection report of Perception session ${item.sessionId}. ${ctx} Author-only: validate each query, write the manifest and give me the Detection Wizard link. Do not deploy anything.`);
        piv("perception-identify-attack-paths", "", "Map attack paths in the Azure subscription from config.json",
            `Find or read the Perception Identify attack paths (Recon Agent) run for the subscription in config.json and verify its findings. Why: Perception session ${item.sessionId} analyzed ${thing}; check whether the techniques it describes have a path to critical assets here. Reuse an existing run first; ask before any paid run.`);
        piv("perception-plan-posture-remediation", "", "See what to fix first, with the posture plan",
            `Find the latest Perception Plan for posture remediation run, validate it, show the trend across recent runs and re-test its themes against our own data. Why: Perception session ${item.sessionId} analyzed ${thing}; flag the posture themes that relate to it.`);
    };
    if (pb === "proactive-protection" || pb === "detect-emerging-threats") tiPivots();
    if (pb === "analyze-article") {
        campaignPivot();
        piv("ioc-investigation", item.title, "Sweep the article's indicators in this tenant",
            `Investigate the indicators from the Perception Threat Intelligence report for ${thing}. ${ctx} Read the report's indicator table and check each IP, domain, URL and hash against our tenant (bounded, read-only).`);
        piv("perception-protect-against-threat", item.title, "Go deeper: detections, attack paths and posture (new run is confirm-first and paid)",
            `Search existing Perception protect runs for ${thing}. ${ctx} If a finished Protect against a threat run exists, reuse it; otherwise show the cost estimate and ask before starting one.`);
    }
    if (pb === "investigate-incident") {
        piv("incident-investigation", item.inputValue, "Run our own incident investigation and compare it with Perception's story",
            `Investigate incident ${item.inputValue}. ${ctx} Treat Perception's attack story as an unverified hypothesis: collect the alerts, entities and evidence yourself and highlight where we agree or disagree with it.`);
        piv("user-investigation", item.title, "Check the primary user from this incident",
            `Investigate the primary user account involved in incident ${item.inputValue}. ${ctx} Identify the account from the Perception report (read the saved report or the session output), then run the user investigation and note anything Perception did not cover.`);
        piv("computer-investigation", item.title, "Check the primary device from this incident",
            `Investigate the primary device involved in incident ${item.inputValue}. ${ctx} Identify the device from the Perception report (read the saved report or the session output), then run the device investigation and note anything Perception did not cover.`);
        piv("detection-authoring", item.title, "Turn the attack techniques into custom detections",
            `Create custom detections for the attack techniques seen in incident ${item.inputValue}. ${ctx} Take the techniques and indicators from the Perception report, check our existing detections for coverage gaps first, then author-only and hand me the Detection Wizard link. Do not deploy anything.`);
    }
    if (pb === "triage-security-copilot") {
        piv("incident-investigation", item.inputValue, "Investigate the incident that contains this alert",
            `Investigate the incident that contains Defender alert ${item.inputValue}. ${ctx} Find the incident, then compare Perception's verdict with the evidence we collect; flag any disagreement for human review.`);
        piv("perception-investigate-attack", item.inputValue, "Ask Perception for the full attack story of the parent incident",
            `Search existing Perception investigations for the incident that contains alert ${item.inputValue}. ${ctx} Find the incident, reuse an existing Investigate attack session if there is one, and only offer a new run (with the cost estimate) if there is none.`);
    }
    if (pb === "run-reconnaissance" || pb === "assess-identity-risk") {
        piv("exposure-investigation", item.title, "Rank likelihood (CVEs, reachability) for the resources on these paths",
            `Run an exposure review for the resources named in the Perception Recon report. ${ctx} Read the report's High and Medium paths, then check CVEs, internet exposure and attack paths for those resources with the exposure graph. Perception ranks blast radius; this ranks likelihood.`);
        piv("ai-agent-posture", item.title, "Check AI agents that can reach these identities and resources",
            `Audit AI agent posture for agents related to the resources in the Perception Recon report. ${ctx} Look for agents whose tools, owners or credentials connect to the identities or resources on the reported paths.`);
        piv("app-registration-posture", item.title, "Audit app registrations and service principals on these paths",
            `Audit app registrations and service principals related to ${thing}. ${ctx} Use the role assignments and identities in the Perception Recon report as the starting list and check permissions, owners and credential hygiene.`);
        if (pb === "assess-identity-risk") {
            piv("scope-drift-detection-spn", item.title, "Check whether this identity's behavior drifted from its baseline",
                `Run service principal scope drift detection for ${thing}. ${ctx} Compare the last 7 days against the 90-day baseline and relate any new access to the roles in the Perception report.`);
        }
    }
    if (pb === "prioritize-posture") {
        piv("exposure-investigation", "", "Re-test the exposure themes (VM management ports, storage, internet-facing devices)",
            `Run an exposure review for the themes in the Perception posture plan. ${ctx} Re-test the themes this repo can see and report N of M re-confirmed, with the delta from Perception's counts.`);
        piv("ai-agent-posture", "", "Re-test the AI-agent themes (owners, credentials, tools)",
            `Audit AI agent posture for the AI-agent themes in the Perception posture plan. ${ctx} Report the delta from Perception's counts; do not pick a winner.`);
    }

    const rerun = meta.startable ? {
        skill: meta.skill,
        entity: item.inputKind === "none" ? "" : (item.inputKind === "article" ? item.title : item.inputValue || item.title),
        label: "New run",
        reason: "Start a fresh session for the same input (confirm-first: the skill shows the Perception cost and waits for your yes)",
        prompt: `Run a NEW Perception ${meta.portal} session for ${thing}. ${ctx} A finished session already exists: show it and the cost estimate first, and start a fresh run only after I explicitly confirm. Warn me if another session of the same input is running.`,
    } : null;
    return { pull, pivots: P, newRun: rerun };
}

function newRunFor(meta) {
    if (!meta.startable) return null;
    return {
        skill: meta.skill,
        entity: "",
        label: "New run",
        reason: "Start a Perception " + meta.portal + " session (confirm-first: the skill shows the Perception cost and waits for your yes)",
        prompt: `Start a new Perception ${meta.portal} session with the ${meta.skill} skill. Ask me for the input${meta.hint ? " (" + meta.hint + ")" : ""} if it is not obvious, check for an existing finished session first, then show the cost estimate and wait for my explicit confirmation before starting anything.`,
    };
}

// ---- main ------------------------------------------------------------------

function shortId(v) {
    return v ? String(v).slice(0, 8) : "";
}

function counts(members, best) {
    const c = { succeeded: 0, failed: 0, running: 0, waiting: 0 };
    for (const m of members) {
        if (m === best) continue;
        if (m.statusDetail === "waitingForInput") c.waiting++;
        else if (m.status === "running" || m.status === "notStarted") c.running++;
        else if (m.status === "failed") c.failed++;
        else if (m.status === "succeeded") c.succeeded++;
    }
    return c;
}

let memo = null;

/**
 * Build the Perception tab payload.
 * `prefs` is the stored UI prefs map (used for the initiator override). Cached on the mtimes of the cache,
 * the local index and config.json; `refresh` also rescans saved reports.
 */
export async function loadPerception(repoRoot, { refresh = false, prefs = {} } = {}) {
    const cachePath = path.join(repoRoot, ...CACHE_FILE);
    const indexPath = path.join(repoRoot, ...INDEX_FILE);
    const cfgPath = path.join(repoRoot, "config.json");
    const sig = [await mtimeOf(cachePath), await mtimeOf(indexPath), await mtimeOf(cfgPath), await reportsSig(repoRoot), prefs[PREF_INITIATOR] || ""].join("|");
    if (!refresh && memo && memo.sig === sig && Date.now() - memo.at < 5000) return memo.payload;

    const raw = await readJson(cachePath);
    const cfg = (await readJson(cfgPath)) || {};
    const tenantId = GUID_RE.test(cfg.tenant_id || "") ? cfg.tenant_id : "";
    const tid = tenantId ? `?tid=${tenantId}` : "";
    const portalUrl = (guid) => `https://security.microsoft.com/perception/session/${guid}${tid}`;
    const sessionsPage = `https://security.microsoft.com/perception/sessions${tid}`;

    const idxList = await readJson(indexPath);
    const idx = new Map();
    for (const e of Array.isArray(idxList) ? idxList : []) if (e && e.sessionId) idx.set(e.sessionId, e);

    if (!raw || !raw.sessions || !Object.keys(raw.sessions).length) {
        const payload = { hasCache: false, cache: { count: 0, floor: null, newest: null, updatedAt: null, validated: 0, unvalidatedCandidates: 0 }, lanes: [], other: [], mineId: null, portal: { sessions: sessionsPage }, shown: 0 };
        memo = { sig, at: Date.now(), payload };
        return payload;
    }

    const all = Object.values(raw.sessions);
    const reportsBy = await scanReports(repoRoot);
    for (const e of idx.values()) {
        const rp = String(e.reportPath || "").replace(/\\/g, "/");
        if (!rp || rp.startsWith("/") || rp.includes("..")) continue;
        const list = reportsBy.get(lc(e.sessionId)) || [];
        if (!list.some((x) => x.path === rp) && (await mtimeOf(path.join(repoRoot, rp)))) {
            list.push({ path: rp, label: rp.split("/").pop() });
            reportsBy.set(lc(e.sessionId), list);
        }
    }

    // "Me": an explicit pref wins, otherwise the most common initiator among sessions a skill indexed on this machine.
    let mineId = (prefs[PREF_INITIATOR] || "").trim() || null;
    if (!mineId) {
        const tally = new Map();
        for (const id of idx.keys()) {
            const ini = raw.sessions[id]?.initiator;
            if (ini) tally.set(ini, (tally.get(ini) || 0) + 1);
        }
        let top = 0;
        for (const [k, n] of tally) if (n > top) { top = n; mineId = k; }
    }

    // Article summaries are shared across every session of an article.
    const artSummary = new Map();
    for (const s of all) if (s.summary && !artSummary.has(lc(artKey(s)))) artSummary.set(lc(artKey(s)), s.summary);

    const groups = new Map();
    for (const s of all) {
        const pb = s.playbook;
        if (!(pb in PLAYBOOKS) && !(pb in BLOCKED)) continue;
        const k = groupKey(s);
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(s);
    }

    const buildItem = (best, members, meta, qual) => {
        const d = describe(best, meta);
        const q = qual || effectiveQuality(best, idx);
        const guid = lc(best.id);
        const item = {
            sessionId: best.id,
            playbook: best.playbook,
            playbookName: meta.portal,
            title: d.title,
            subtitle: d.subtitle,
            inputKind: d.kind,
            inputValue: d.value,
            createdAt: isoOf(best.createdAt),
            initiator: shortId(best.initiator),
            mine: !!(mineId && best.initiator === mineId),
            quality: q.quality,
            qualitySource: q.source,
            qualityNote: best.qualityNote || "",
            agents: best.agents || [],
            outputs: (best.outputs || []).map((o) => ({ name: o.name, size: o.size })),
            summary: best.summary || String((best.verdict && best.verdict.reasoning) || "").replace(/\*\*/g, "") ||
                (SUMMARY_PLAYBOOKS.has(best.playbook) ? ([...members].sort((a, b) => tsOf(b.createdAt) - tsOf(a.createdAt)).find((m) => m.summary) || {}).summary : "") ||
                artSummary.get(lc(artKey(best))) || "",
            verdict: best.verdict ? { classification: best.verdict.classification || "", kind: best.verdict.kind || "OTHER", determination: best.verdict.determination || "", confidence: best.verdict.confidence || "" } : null,
            reports: (reportsBy.get(guid) || []).slice(0, 6),
            portalUrl: portalUrl(best.id),
            otherRuns: counts(members, best),
        };
        return item;
    };

    let validated = 0;
    for (const s of all) if (s.quality in QUALITY_RANK) validated++;

    const byPlaybook = new Map();
    const awaiting = new Map(); // playbook -> inputs with a succeeded session but nothing validated yet
    let needValidate = 0;
    let newerRuns = 0; // of needValidate: inputs whose card is stale because a newer run was never validated
    let partialHidden = 0;
    for (const [, members] of groups) {
        const pb = members[0].playbook;
        if (pb in BLOCKED) continue;
        const meta = PLAYBOOKS[pb];
        const ok = members.filter((m) => m.status === "succeeded" && effectiveQuality(m, idx).quality in QUALITY_RANK && effectiveQuality(m, idx).quality !== "failed");
        let best = null;
        if (ok.length) {
            best = ok[0];
            for (const m of ok) if (betterThan(m, best, idx)) best = m;
            const item = buildItem(best, members, meta);
            if (!byPlaybook.has(pb)) byPlaybook.set(pb, []);
            byPlaybook.get(pb).push(item);
            if (item.quality === "partial") partialHidden++;
        }
        const completes = members.filter((m) => m.status === "succeeded" && effectiveQuality(m, idx).quality === "complete");
        const unread = (m) => m.status === "succeeded" && !m.validatedAt && !idx.has(m.id);
        // An input that already has a complete session is only pending for a "challenger": an unvalidated run newer than
        // its best complete one (mirrors session_cache.py need-validate), so a re-run input does not keep a stale card.
        let bestComplete = null;
        for (const m of completes) if (!bestComplete || betterThan(m, bestComplete, idx)) bestComplete = m;
        const challenger = !!bestComplete && members.some((m) => unread(m) && tsOf(m.createdAt) > tsOf(bestComplete.createdAt));
        // These cards also need Perception's verdict, which only validation reads (index-backed sessions included).
        const needs = VERDICT_PLAYBOOKS.has(pb)
            ? !members.some((m) => m.verdict) && members.some((m) => m.status === "succeeded" && !m.verdictChecked)
            : SUMMARY_PLAYBOOKS.has(pb)
                ? !members.some((m) => m.summary) && members.some((m) => m.status === "succeeded" && !m.summaryChecked)
                : bestComplete ? challenger : members.some(unread);
        if (needs) {
            needValidate++;
            if (challenger && !VERDICT_PLAYBOOKS.has(pb) && !SUMMARY_PLAYBOOKS.has(pb)) newerRuns++;
            awaiting.set(pb, (awaiting.get(pb) || 0) + 1);
        }
    }

    const lanes = LANES.map((l) => ({
        id: l.id,
        title: l.title,
        blurb: l.blurb,
        playbooks: l.playbooks.map((pb) => {
            const meta = PLAYBOOKS[pb];
            const items = (byPlaybook.get(pb) || []).sort((a, b) => tsOf(b.createdAt) - tsOf(a.createdAt));
            for (const it of items) it.actions = actionsFor(it, meta);
            return {
                id: pb,
                portalName: meta.portal,
                skill: meta.skill,
                agents: meta.agents,
                startable: meta.startable,
                note: meta.note || null,
                newRun: newRunFor(meta),
                refreshAction: {
                    skill: "perception-session-cache",
                    entity: "",
                    label: "Sync " + meta.portal,
                                    reason: `Fetch new Perception sessions and validate up to ${PLAYBOOK_REFRESH_LIMIT} of the newest unvalidated ${meta.portal} sessions (read-only, no Perception charge)`,
                    prompt: `Sync the Perception session cache for the ${meta.portal} playbook (mode: refresh, playbook: ${pb}): fetch new sessions with list_sessions (the session list cannot be filtered by playbook, so this is the normal incremental refresh), then validate up to ${PLAYBOOK_REFRESH_LIMIT} of the newest unvalidated ${pb} candidates, one per input: session_cache.py need-validate --playbook ${pb} --limit ${PLAYBOOK_REFRESH_LIMIT}. Read-only: do not start, stop or re-run any Perception session. Finish with the one-line result.`,
                },
                awaiting: awaiting.get(pb) || 0,
                items,
            };
        }),
    }));

    // Read-only "Other": newest finished session per target for each blocked playbook. Never validated, never run from here.
    const other = [];
    for (const [pb, portalName] of Object.entries(BLOCKED)) {
        const rows = [];
        for (const [, members] of groups) {
            if (members[0].playbook !== pb) continue;
            const done = members.filter((m) => m.status === "succeeded").sort((a, b) => tsOf(b.createdAt) - tsOf(a.createdAt));
            if (!done.length) continue;
            const s = done[0];
            const tgt = (s.inputs || []).find((i) => i.type === "target");
            rows.push({
                sessionId: s.id,
                playbook: pb,
                playbookName: portalName,
                title: tgt?.displayName || stripPlaybookPrefix(s.title) || s.id,
                subtitle: "",
                createdAt: isoOf(s.createdAt),
                initiator: shortId(s.initiator),
                mine: !!(mineId && s.initiator === mineId),
                portalUrl: portalUrl(s.id),
                otherRuns: counts(members, s),
                readPrompt: `Read the summary of Perception session ${s.id} (${portalName}, ${dateOf(isoOf(s.createdAt))}) with the Perception MCP get_session_summary and list_outputs tools, and describe what it found. Read-only: do not start, stop, re-run or retest anything, and do not read credentials or secrets out of any output.`,
            });
        }
        rows.sort((a, b) => tsOf(b.createdAt) - tsOf(a.createdAt));
        if (rows.length) other.push({ id: pb, portalName, total: rows.length, items: rows.slice(0, OTHER_PER_PLAYBOOK) });
    }

    let shown = 0;
    let savedReports = 0;
    for (const l of lanes) for (const p of l.playbooks) { shown += p.items.filter((i) => i.quality === "complete").length; for (const i of p.items) savedReports += i.reports.length; }

    const payload = {
        hasCache: true,
        cache: {
            count: all.length,
            floor: raw.floor || null,
            newest: raw.newest || null,
            updatedAt: raw.updatedAt || null,
            validated,
            unvalidatedCandidates: needValidate,
            newerRunsPending: newerRuns,
            partialHidden,
        },
        lanes,
        other,
        mineId: mineId ? shortId(mineId) : null,
        portal: { sessions: sessionsPage },
        shown,
        savedReports,
        refreshAction: {
            skill: "perception-session-cache",
            entity: "",
            label: "Sync",
            reason: "Fetch new Perception sessions and validate the newest 25 (read-only, no Perception charge)",
            prompt: "Sync the Perception session cache (mode: refresh): fetch new sessions with list_sessions, then validate up to 25 of the newest unvalidated candidates, one per input. Read-only: do not start, stop or re-run any Perception session. Finish with the one-line result.",
        },
        validateAction: {
            skill: "perception-session-cache",
            entity: "",
            label: "Validate next 25",
            reason: "Validate the next 25 newest unvalidated inputs without fetching new sessions (read-only, no Perception charge)",
            prompt: "Validate the Perception session cache (mode: validate): take the next batch of up to 25 newest unvalidated candidates from need-validate (one per input), check each one's outputs, record complete / partial / failed, and finish with the one-line result. Do not refresh the session list. Read-only: do not start, stop or re-run any Perception session.",
        },
    };
    memo = { sig, at: Date.now(), payload };
    return payload;
}
