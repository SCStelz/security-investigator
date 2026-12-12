// Tenant config variants (config.json.<name>) for the Mission Control tenant
// switcher. Switching a tenant is the same operation the AGENTS.md convention
// documents: copy config.json.<name> over config.json. All tooling reads
// config.json, so the copy makes the selection take effect everywhere.
//
// config.json and config.json.* are gitignored + local. They can hold API
// tokens, so nothing here logs file contents.

import { readFile, writeFile, readdir, rename, unlink } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";

const VARIANT_RE = /^config\.json\.([A-Za-z0-9_-]+)$/;
const NAME_RE = /^[A-Za-z0-9_-]+$/;
const MAX_BYTES = 256 * 1024;

const variantFile = (name) => "config.json." + name;

/** Variant names are a strict whitelist; `template` is the shipped example, not a tenant. */
export function validName(name) {
    return typeof name === "string" && NAME_RE.test(name) && name !== "template";
}

/** Parse config text; returns { obj } or { error }. Must be a JSON object. */
function parseConfig(text) {
    try {
        const obj = JSON.parse(text);
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
            return { error: "Config must be a JSON object" };
        }
        return { obj };
    } catch (e) {
        return { error: e.message };
    }
}

async function readText(p) {
    try {
        return await readFile(p, "utf8");
    } catch {
        return null;
    }
}

/** Atomic write: temp file (name can't match VARIANT_RE) then rename over the target. */
async function writeAtomic(target, text) {
    const tmp = path.join(path.dirname(target), ".tmp-" + path.basename(target).replace(/\./g, "_"));
    try {
        await writeFile(tmp, text, "utf8");
        await rename(tmp, target);
    } catch (e) {
        try { await unlink(tmp); } catch { /* ignore */ }
        throw e;
    }
}

/** Read config.json + every variant once. */
async function snapshot(repoRoot) {
    const cfgText = await readText(path.join(repoRoot, "config.json"));
    const cfg = cfgText == null ? null : parseConfig(cfgText);
    const variants = [];
    let entries = [];
    try { entries = await readdir(repoRoot); } catch { /* ignore */ }
    for (const file of entries.sort()) {
        const m = VARIANT_RE.exec(file);
        if (!m || m[1] === "template") continue;
        const text = await readText(path.join(repoRoot, file));
        if (text == null) continue;
        const parsed = parseConfig(text);
        variants.push({
            name: m[1],
            file,
            text,
            valid: !parsed.error,
            placeholder: !parsed.error && /^YOUR_/.test(String(parsed.obj.tenant_id || "")),
            error: parsed.error || null,
            tenantId: parsed.obj ? String(parsed.obj.tenant_id || "") : "",
            workspaceId: parsed.obj ? String(parsed.obj.sentinel_workspace_id || "") : "",
        });
    }
    // The active variant is the one whose tenant_id matches config.json; when several
    // share a tenant_id, an identical copy wins, else the first by name.
    let activeName = null;
    const tid = cfg && cfg.obj ? String(cfg.obj.tenant_id || "") : "";
    if (tid && !/^YOUR_/.test(tid)) {
        const same = variants.filter((v) => v.valid && v.tenantId === tid);
        const exact = same.find((v) => v.text === cfgText);
        activeName = (exact || same[0] || {}).name || null;
    }
    return { cfgText, cfg, tid, variants, activeName };
}

/** Raw tenant_id from config.json (sync, so run-start hooks can stamp it without racing). */
export function currentTenantIdSync(repoRoot) {
    try {
        const cfg = JSON.parse(readFileSync(path.join(repoRoot, "config.json"), "utf8"));
        const id = String((cfg && cfg.tenant_id) || "").trim();
        return /^YOUR_/.test(id) ? "" : id;
    } catch {
        return "";
    }
}

/** Summary for the dropdown + modal list. */
export async function listTenants(repoRoot) {
    const s = await snapshot(repoRoot);
    return {
        active: s.activeName,
        currentTenantId: s.tid || null,
        configExists: s.cfgText != null,
        templateExists: (await readText(path.join(repoRoot, "config.json.template"))) != null,
        tenants: s.variants.map((v) => ({
            name: v.name,
            file: v.file,
            tenantId: v.tenantId,
            workspaceId: v.workspaceId,
            valid: v.valid,
            placeholder: v.placeholder,
            error: v.error,
            active: v.name === s.activeName,
        })),
    };
}

/** Raw text of a variant, or of the live config.json when name === "active". */
export async function readTenantFile(repoRoot, name) {
    if (name === "active") {
        const text = await readText(path.join(repoRoot, "config.json"));
        return text == null ? { ok: false, error: "config.json not found" } : { ok: true, name, text, readOnly: true };
    }
    if (!validName(name)) return { ok: false, error: "Invalid tenant name" };
    const text = await readText(path.join(repoRoot, variantFile(name)));
    return text == null ? { ok: false, error: "Tenant config not found" } : { ok: true, name, text };
}

/**
 * Switch tenants: sync any unsaved edits in config.json back into its matching
 * variant (so a hand edit isn't lost), then copy the target over config.json.
 */
export async function switchTenant(repoRoot, name) {
    if (!validName(name)) return { ok: false, error: "Invalid tenant name" };
    const s = await snapshot(repoRoot);
    const target = s.variants.find((v) => v.name === name);
    if (!target) return { ok: false, error: `config.json.${name} not found` };
    if (!target.valid) return { ok: false, error: `config.json.${name} is not valid JSON: ${target.error}` };
    if (!target.tenantId) return { ok: false, error: `config.json.${name} has no tenant_id` };
    if (/^YOUR_/.test(target.tenantId)) return { ok: false, error: `Fill in tenant_id in config.json.${name} before switching to it` };

    let syncedBack = null;
    const current = s.activeName ? s.variants.find((v) => v.name === s.activeName) : null;
    if (current && s.cfgText != null && s.cfg && !s.cfg.error && current.text !== s.cfgText) {
        await writeAtomic(path.join(repoRoot, current.file), s.cfgText);
        syncedBack = current.file;
        if (current.name === name) target.text = s.cfgText;
    }
    await writeAtomic(path.join(repoRoot, "config.json"), target.text);
    return { ok: true, name, syncedBack };
}

/** Create config.json.<name> from config.json.template (never overwrites). */
export async function createTenant(repoRoot, name) {
    if (!validName(name)) return { ok: false, error: "Use letters, numbers, dash or underscore (not 'template')" };
    const tpl = await readText(path.join(repoRoot, "config.json.template"));
    if (tpl == null) return { ok: false, error: "config.json.template not found" };
    try {
        await writeFile(path.join(repoRoot, variantFile(name)), tpl, { encoding: "utf8", flag: "wx" });
    } catch (e) {
        return { ok: false, error: e.code === "EEXIST" ? `config.json.${name} already exists` : e.message };
    }
    return { ok: true, name };
}

/** Save an edited variant. If it is the active one, also refresh config.json. */
export async function saveTenantFile(repoRoot, name, content) {
    if (!validName(name)) return { ok: false, error: "Invalid tenant name" };
    if (typeof content !== "string") return { ok: false, error: "Content must be text" };
    if (Buffer.byteLength(content, "utf8") > MAX_BYTES) return { ok: false, error: "File is too large" };
    const parsed = parseConfig(content);
    if (parsed.error) return { ok: false, error: "Invalid JSON: " + parsed.error };
    if (!String(parsed.obj.tenant_id || "").trim()) return { ok: false, error: "tenant_id is required" };

    const s = await snapshot(repoRoot);
    if (!s.variants.some((v) => v.name === name)) return { ok: false, error: `config.json.${name} not found` };
    const wasActive = s.activeName === name;

    await writeAtomic(path.join(repoRoot, variantFile(name)), content);
    if (wasActive) await writeAtomic(path.join(repoRoot, "config.json"), content);
    return { ok: true, name, wasActive };
}
