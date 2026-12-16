// Synthetic-fixture check for perception.mjs (the Mission Control Perception tab's data layer).
// Builds a throwaway repo root with a fake session cache, local index and saved report, then asserts the
// rules the tab depends on: one best session per input, failed / in-progress / unvalidated runs hidden,
// active-testing playbooks read-only, drill-down prompts that reuse the exact session. No tenant data.
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { loadPerception, groupKey, effectiveQuality, PREF_INITIATOR } from "./perception.mjs";

let bad = 0;
const ok = (cond, msg) => {
    if (!cond) {
        console.log("FAIL: " + msg);
        bad++;
    }
};

const guid = (n) => `${n.toString(16).padStart(8, "0")}-0000-4000-8000-000000000000`;
let seq = 0;
const daysAgo = (d) => new Date(Date.now() - d * 86400000).toISOString().replace(/\.\d+Z$/, ".1234567+00:00");
function sess(playbook, inputs, over = {}) {
    const id = guid(++seq);
    const art = inputs.find((i) => i.type === "defenderThreatIntelligenceId");
    return {
        id, playbook, status: "succeeded", statusDetail: "completed", createdAt: daysAgo(1), updatedAt: daysAgo(1),
        title: `${playbook} - ${art ? art.displayName : inputs[0] ? inputs[0].displayName : "x"}`, method: "Manual", initiator: "init-other-0000",
        ...(over.quality ? { validatedAt: daysAgo(0) } : {}),
        inputs, articleId: art ? art.value : null, articleTitle: art ? art.displayName : null, articleUrl: null, isTi: !!art, ...over,
    };
}
const article = (id, title) => [{ type: "defenderThreatIntelligenceId", value: id, displayName: title }];
const incident = (n) => [{ type: "defenderIncidentId", value: String(n), displayName: `Incident: ${n} - Test incident ${n}` }];

const root = await mkdtemp(path.join(os.tmpdir(), "mc-perception-"));
try {
    ok((await loadPerception(root, { refresh: true })).hasCache === false, "no cache -> hasCache false");

    const all = [];
    const add = (s) => (all.push(s), s);
    // Article A: validated complete (older) must beat a newer unvalidated success, a newer failure and a running run.
    // The card stays the validated one, but the newer unvalidated success is pending as a "challenger" for validation.
    const aDone = add(sess("analyze-article", article("art-a", "Article A"), { createdAt: daysAgo(5), quality: "complete", initiator: "init-me-00000000" }));
    add(sess("analyze-article", article("art-a", "Article A"), { createdAt: daysAgo(1) }));
    add(sess("analyze-article", article("art-a", "Article A"), { status: "failed", statusDetail: "stopped", createdAt: daysAgo(0.5) }));
    add(sess("analyze-article", article("art-a", "Article A"), { status: "running", statusDetail: "inProgress", createdAt: daysAgo(0.2) }));
    // Article B: only an unvalidated success -> hidden, counted as awaiting validation.
    add(sess("analyze-article", article("art-b", "Article B")));
    // Incident 100: a newer partial loses to an older complete; incident 101: partial only; incident 102: newest complete wins.
    const i100 = add(sess("investigate-incident", incident(100), { createdAt: daysAgo(6), quality: "complete", verdictChecked: true }));
    add(sess("investigate-incident", incident(100), { createdAt: daysAgo(2), quality: "partial", qualityNote: "missing report.md", verdictChecked: true }));
    add(sess("investigate-incident", incident(101), { quality: "partial", qualityNote: "report.md is only 90 bytes", verdictChecked: true }));
    add(sess("investigate-incident", incident(102), { createdAt: daysAgo(7), quality: "complete", verdictChecked: true }));
    const i102 = add(sess("investigate-incident", incident(102), { createdAt: daysAgo(3), quality: "complete", verdictChecked: true, verdict: { classification: "True Positive", kind: "TP", determination: "Security testing", confidence: "High", reasoning: "Lab **testing** activity." } }));
    add(sess("investigate-incident", incident(103), { quality: "failed", verdictChecked: true }));
    // Posture has no input: one card, the newest complete run.
    add(sess("prioritize-posture", [], { createdAt: daysAgo(9), quality: "complete" }));
    const post = add(sess("prioritize-posture", [], { createdAt: daysAgo(4), quality: "complete", summary: "Top posture risks: exposed VM management ports.", summaryChecked: true }));
    // Recon: the card description comes from the report Summary read during validation. A newest session without one
    // still shows the older session's text; an input with no description read yet is pending.
    add(sess("run-reconnaissance", [{ type: "azureSubscriptionId", value: "sub-1", displayName: "Sub One (sub-1)" }], { createdAt: daysAgo(8), quality: "complete", summary: "Subscription sub-1 holds 40 resources; 2 High paths.", summaryChecked: true }));
    const reconNew = add(sess("run-reconnaissance", [{ type: "azureSubscriptionId", value: "sub-1", displayName: "Sub One (sub-1)" }], { createdAt: daysAgo(2), quality: "complete", summaryChecked: true }));
    add(sess("run-reconnaissance", [{ type: "azureSubscriptionId", value: "sub-2", displayName: "Sub Two (sub-2)" }], { createdAt: daysAgo(3), quality: "complete" }));
    const pFull = add(sess("proactive-protection", article("art-p", "Article P"), { quality: "complete" }));
    // A newer run whose recon step was thin (stopped/empty) loses the tie to the fuller older run (rank_key parity with session_cache.py).
    add(sess("proactive-protection", article("art-p", "Article P"), { quality: "complete", createdAt: daysAgo(0.2), thin: 1 }));
    // Portal-only playbook still shows its sessions, with no run button.
    add(sess("detect-emerging-threats", article("art-c", "Article C"), { quality: "complete" }));
    // Active testing: read-only "Other", deduped per target.
    const pen = (n) => sess("red-web-pentest", [{ type: "target", value: "app.example.invalid", displayName: "app.example.invalid" }], { createdAt: daysAgo(n) });
    add(pen(3)); add(pen(2)); add(pen(1));
    // A session a skill already used and saved a report for (local index) counts as complete and links its report.
    const idx = add(sess("triage-security-copilot", [{ type: "defenderTriageAlertId", value: "alert-1", displayName: "Suspicious thing - alert-1" }], { initiator: "init-me-00000000", verdict: { classification: "False Positive", kind: "FP", reasoning: "A legitimate system notification." } }));

    await mkdir(path.join(root, "temp"), { recursive: true });
    await mkdir(path.join(root, "reports", "perception", "triage-alert"), { recursive: true });
    await writeFile(path.join(root, "temp", "perception_session_cache.json"),
        JSON.stringify({ version: 1, updatedAt: new Date().toISOString(), floor: daysAgo(10), newest: daysAgo(0), sessions: Object.fromEntries(all.map((s) => [s.id, s])) }));
    await writeFile(path.join(root, "temp", "perception_sessions.json"),
        JSON.stringify([{ kind: "alert", key: "alert-1", sessionId: idx.id, playbook: "triage-security-copilot", status: "succeeded", reportPath: "reports/perception/triage-alert/alert_1.md" }]));
    await writeFile(path.join(root, "reports", "perception", "triage-alert", "alert_1.md"),
        `# Alert\n\n**Perception session:** [x](https://security.microsoft.com/perception/session/${idx.id}?tid=t)\n`);
    await writeFile(path.join(root, "config.json"), JSON.stringify({ tenant_id: "11111111-2222-3333-4444-555555555555" }));

    const P = await loadPerception(root, { refresh: true });
    ok(P.hasCache && P.cache.count === all.length, "cache count");
    const items = (pb) => P.lanes.flatMap((l) => l.playbooks).find((p) => p.id === pb).items;

    const a = items("analyze-article");
    ok(a.length === 1 && a[0].sessionId === aDone.id, "article A: one card = the validated complete session");
    ok(a[0].otherRuns.succeeded === 1 && a[0].otherRuns.failed === 1 && a[0].otherRuns.running === 1, "article A: other-run counts " + JSON.stringify(a[0].otherRuns));
    ok(a[0].mine === true, "article A: initiated by the guessed 'me'");
    ok(P.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "analyze-article").awaiting === 2, "article B (never validated) and article A (newer run than its validated card) await validation");

    const inc = items("investigate-incident");
    const byVal = Object.fromEntries(inc.map((i) => [i.inputValue, i]));
    ok(byVal["100"] && byVal["100"].sessionId === i100.id && byVal["100"].quality === "complete", "incident 100: complete beats newer partial");
    ok(byVal["101"] && byVal["101"].quality === "partial", "incident 101: partial shown as partial");
    ok(byVal["102"] && byVal["102"].sessionId === i102.id, "incident 102: newest complete wins");
    ok(!byVal["103"], "failed-only incident not listed");
    ok(byVal["102"].verdict && byVal["102"].verdict.kind === "TP" && byVal["102"].verdict.determination === "Security testing" && byVal["102"].verdict.confidence === "High", "incident verdict surfaced with determination and confidence");
    ok(byVal["102"].summary === "Lab testing activity." && !byVal["100"].verdict, "incident reasoning shown without markdown; no verdict when none was read");

    const pp = items("prioritize-posture");
    ok(pp.length === 1 && pp[0].sessionId === post.id, "posture: one card, newest complete");

    ok(items("proactive-protection").length === 1 && items("proactive-protection")[0].sessionId === pFull.id, "thin newer run loses the tie to the fuller run");

    const det = P.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "detect-emerging-threats");
    ok(det.items.length === 1 && det.newRun === null && det.startable === false, "detect-emerging-threats is portal-only: no new-run action");
    ok(det.items[0].actions.newRun === null, "no per-card new run for a portal-only playbook");

    const tri = items("triage-security-copilot");
    ok(tri.length === 1 && tri[0].qualitySource === "index" && tri[0].quality === "complete", "index-backed session counts as complete");
    ok(tri[0].reports.some((r) => r.path === "reports/perception/triage-alert/alert_1.md"), "saved report linked");
    ok(tri[0].mine === true && P.mineId === "init-me-", "mine guessed from indexed sessions: " + P.mineId);
    ok(tri[0].portalUrl.endsWith("?tid=11111111-2222-3333-4444-555555555555"), "portal url carries tid");
    ok(tri[0].verdict && tri[0].verdict.kind === "FP" && tri[0].summary.includes("legitimate"), "triage verdict and reasoning surfaced");

    ok(P.shown === 9, "shown = complete cards only (partial excluded): " + P.shown);
    const blockedLane = P.lanes.flatMap((l) => l.playbooks).some((p) => p.id === "red-web-pentest");
    ok(!blockedLane, "active-testing playbook is not in a lane");
    const other = P.other.find((o) => o.id === "red-web-pentest");
    ok(other && other.items.length === 1 && other.total === 1, "pentest sessions deduped per target in Other");
    ok(other.items[0].readPrompt.includes("Read-only") && !("actions" in other.items[0]), "Other items are read-only (no actions)");

    // Drill-down prompts reuse the exact session and never start a run.
    const pull = inc[0].actions.pull;
    ok(pull.skill === "perception-investigate-attack" && pull.prompt.includes(inc[0].sessionId) && pull.prompt.includes("Do NOT start a new"), "pull prompt reuses exact session");
    ok(inc[0].actions.pivots.map((p) => p.skill).includes("incident-investigation"), "investigation pivots");
    // Threat-intel-campaign is offered on every card whose session carries a Threat Intelligence report.
    for (const pbId of ["analyze-article", "proactive-protection", "detect-emerging-threats"]) {
        const card = P.lanes.flatMap((l) => l.playbooks).find((p) => p.id === pbId).items[0];
        const camp = card.actions.pivots.find((p) => p.skill === "threat-intel-campaign");
        ok(camp && camp.prompt.includes(card.sessionId) && /threat_intelligence_report\.md/.test(camp.prompt), pbId + " card offers threat-intel-campaign with its session context");
    }
    ok(!inc[0].actions.pivots.some((p) => p.skill === "threat-intel-campaign"), "incident cards do not offer threat-intel-campaign");
    ok(inc[0].actions.newRun.prompt.includes("explicitly confirm"), "new run is confirm-first");
    ok(P.refreshAction.skill === "perception-session-cache" && /read-only/i.test(P.refreshAction.prompt), "refresh action prompt");
    ok(P.refreshAction.label === "Sync" && /new Perception sessions and validate the newest 25/.test(P.refreshAction.reason) && /mode: refresh/.test(P.refreshAction.prompt), "global Sync wording keeps mode: refresh");
    ok(/mode: validate/.test(P.validateAction.prompt) && /Do not refresh the session list/.test(P.validateAction.prompt), "validate chip prompt is validate-only");
    const triPb = P.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "triage-security-copilot");
    ok(triPb.refreshAction.label.startsWith("Sync ") && /validate up to 50/.test(triPb.refreshAction.reason) && /--playbook triage-security-copilot --limit 50/.test(triPb.refreshAction.prompt), "per-playbook Sync wording and limit");
    // The automatic-triage limitation note is on the Triage alert section only.
    ok(triPb.note && /Automatic Triage Agent runs are not returned/.test(triPb.note), "triage section carries the automatic-run limitation note");
    ok(P.lanes.flatMap((l) => l.playbooks).filter((p) => p.id !== "triage-security-copilot").every((p) => p.note === null), "no other playbook carries a note");
    ok(P.cache.unvalidatedCandidates === 3 && P.cache.newerRunsPending === 1, "pending = article B + article A newer run + recon sub-2 without a description: " + P.cache.unvalidatedCandidates + " / newer " + P.cache.newerRunsPending);
    const recon = P.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "run-reconnaissance");
    const sub1 = recon.items.find((i) => i.inputValue === "sub-1");
    ok(sub1 && sub1.sessionId === reconNew.id && sub1.summary.startsWith("Subscription sub-1 holds 40"), "recon card falls back to the older session's description: " + (sub1 && sub1.summary));
    ok(recon.items.find((i) => i.inputValue === "sub-2").summary === "" && recon.awaiting === 1, "recon without a read description is awaiting, not invented");
    ok(items("prioritize-posture")[0].summary.startsWith("Top posture risks"), "posture card shows its summary.md text");

    // Pref override of "me".
    const P2 = await loadPerception(root, { refresh: true, prefs: { [PREF_INITIATOR]: "init-other-0000" } });
    ok(P2.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "investigate-incident").items.every((i) => i.mine), "initiator override respected");

    // A report saved after the first load (a Pull) shows up on the next poll without a forced refresh.
    ok(P.savedReports === 1, "one saved report linked so far: " + P.savedReports);
    await mkdir(path.join(root, "reports", "perception", "investigate-attack"), { recursive: true });
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", "incident_102.md"),
        `# Incident 102\n\n**Perception session:** [x](https://security.microsoft.com/perception/session/${i102.id}?tid=t)\n`);
    const P3 = await loadPerception(root, { prefs: { [PREF_INITIATOR]: "init-other-0000" } });
    ok(P3.savedReports === 2 && P3.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "investigate-incident").items.find((i) => i.inputValue === "102").reports.length === 1,
        "new saved report appears without refresh=1: " + P3.savedReports);

    // Layouts: a verbatim Perception file saved beside a FLAT skill report is attached when its name carries the
    // session's first 8 characters; in a per-run folder every sibling .md is attached.
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", `perception_report_incident_102_${i102.id.slice(0, 8)}_verbatim.md`), "# Investigation Report\n");
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", "perception_report_other_deadbeef_verbatim.md"), "# Not this session\n");
    await mkdir(path.join(root, "reports", "perception", "investigate-attack", "incident_100_20261201"), { recursive: true });
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", "incident_100_20261201", "report.md"),
        `# Incident 100\n\n**Perception session:** [x](https://security.microsoft.com/perception/session/${i100.id}?tid=t)\n`);
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", "incident_100_20261201", "perception_report.md"), "# Investigation Report\n");
    const P4 = await loadPerception(root, { prefs: { [PREF_INITIATOR]: "init-other-0000" } });
    const invItems = P4.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "investigate-incident").items;
    const names = (v) => invItems.find((i) => i.inputValue === v).reports.map((r) => r.label).sort().join(",");
    ok(names("102") === `incident_102.md,perception_report_incident_102_${i102.id.slice(0, 8)}_verbatim.md`, "flat layout: verbatim sibling attached by session id8 only: " + names("102"));
    ok(names("100") === "perception_report.md,report.md", "per-run folder: both files attached: " + names("100"));

    // Batch reports never attach to a card: the session-cache folder is skipped, and an explicit
    // "**Perception session:** none" header (or a header naming another session) wins over table links below it.
    await mkdir(path.join(root, "reports", "perception", "session-cache"), { recursive: true });
    await writeFile(path.join(root, "reports", "perception", "session-cache", "Validate_batch.md"),
        `# Batch\n\n| Session |\n|---|\n| [x](https://security.microsoft.com/perception/session/${i102.id}?tid=t) |\n`);
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", "batch_none.md"),
        `# Batch\n\n**Perception session:** none (batch summary)\n\n| [x](https://security.microsoft.com/perception/session/${i102.id}?tid=t) |\n`);
    await writeFile(path.join(root, "reports", "perception", "investigate-attack", "header_wins.md"),
        `# One run\n\n**Perception session:** [x](https://security.microsoft.com/perception/session/${i100.id}?tid=t)\n\n| [x](https://security.microsoft.com/perception/session/${i102.id}?tid=t) |\n`);
    const P5 = await loadPerception(root, { prefs: { [PREF_INITIATOR]: "init-other-0000" } });
    const invItems5 = P5.lanes.flatMap((l) => l.playbooks).find((p) => p.id === "investigate-incident").items;
    const names5 = (v) => invItems5.find((i) => i.inputValue === v).reports.map((r) => r.label).sort().join(",");
    ok(names5("102") === names("102"), "batch / 'none' reports are not attached to a session: " + names5("102"));
    ok(names5("100") === "header_wins.md,perception_report.md,report.md", "header line decides the session, not the first table link: " + names5("100"));

    // Group keys stay in step with session_cache.py: re-runs share a key, other playbooks/inputs do not.
    ok(groupKey(all[0]) === groupKey(all[1]) && groupKey(all[0]) !== groupKey(all[4]), "groupKey");
    ok(effectiveQuality({ id: "x", status: "failed" }, new Map([["x", {}]])).quality === null, "failed session is never effective");
} finally {
    await rm(root, { recursive: true, force: true });
}

console.log(bad ? `\n${bad} problem(s)` : "clean — perception.mjs rules hold");
process.exit(bad ? 1 : 0);
