import WikiEnums from "@/assets/configuration/AttackFlowTemplates/SourceWikiEnumeration";
import { sourceData } from "@/assets/configuration/AttackFlowTemplates/SourceEnumeration";
import { getDomainCodeFromLabel } from "@/assets/configuration/AttackFlowTemplates/TTPFrameworkConstants";

/** The framework codes accepted by {@link searchCatalog}. */
export const FRAMEWORK_CODES = ["ENT", "MOB", "ICS", "ATL", "F3", "SPA", "SSH", "D3F"] as const;

export type FrameworkCode = typeof FRAMEWORK_CODES[number];

export interface TtpInput {
    tactic_id?: string;
    technique_id?: string;
    subtechnique_id?: string;
}

export interface Ttp {
    tactic: string | null;
    technique: string | null;
    subtechnique: string | null;
}

const subtechniqueParents = new Map(
    sourceData.relationships.techniqueSubtechniques!.map(r => [r.subtechniqueId, r.techniqueId])
);

/** Returns the tactics that a technique belongs to. */
function tacticsOf(techniqueId: string): string[] {
    const ids = sourceData.relationships.tacticTechniques
        .filter(r => r.techniqueId === techniqueId)
        .map(r => r.tacticId);
    return [...new Set(ids)];
}

function describeTactics(ids: string[]): string {
    return ids.map(id => `${id} (${sourceData.tactics[id]?.name ?? "unknown"})`).join(", ");
}

/** Lists every tactic, optionally restricted to one framework. */
export function listTactics(framework?: FrameworkCode) {
    return Object.values(sourceData.tactics)
        .map(t => ({ id: t.id, name: t.name, framework: getDomainCodeFromLabel(t.label) }))
        .filter(t => !framework || t.framework === framework);
}

/**
 * Searches techniques, subtechniques and D3FEND countermeasures. Every word of
 * the query has to match; matches on the ID or the name are ranked first.
 */
export function searchCatalog(query: string, framework?: FrameworkCode, tacticId?: string, limit = 10) {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
    const results = [];
    for (const entry of WikiEnums.wiki) {
        if (framework && entry.matrix !== framework) { continue; }
        if (tacticId && !tacticsOf(entry.id).includes(tacticId)) { continue; }
        const id = entry.id.toLowerCase();
        const name = entry.name.toLowerCase();
        const description = entry.description.toLowerCase();
        let score = 0;
        for (const term of terms) {
            if (id === term) {
                score += 100;
            } else if (name.includes(term) || id.includes(term)) {
                score += 10;
            } else if (description.includes(term)) {
                score += 1;
            } else {
                score = -1;
                break;
            }
        }
        if (score >= 0) {
            results.push({ entry, score });
        }
    }
    results.sort((a, b) => b.score - a.score);
    return {
        total: results.length,
        results: results.slice(0, limit).map(({ entry }) => ({
            id: entry.id,
            name: entry.name,
            type: entry.type,
            framework: entry.matrix,
            tactic_ids: tacticsOf(entry.id),
            summary: entry.description.replace(/\s+/g, " ").slice(0, 200)
        }))
    };
}

/** Returns the full catalog entry for a technique or countermeasure ID. */
export function getCatalogEntry(id: string) {
    const entry = WikiEnums.wiki.find(e => e.id.toLowerCase() === id.toLowerCase());
    if (!entry) {
        throw new Error(`'${id}' is not in the bundled catalogs. Use search_techniques to find valid IDs.`);
    }
    return {
        id: entry.id,
        name: entry.name,
        type: entry.type,
        framework: entry.matrix,
        url: entry.url,
        description: entry.description,
        platforms: entry.platforms,
        tactics: tacticsOf(entry.id).map(t => ({ id: t, name: sourceData.tactics[t]?.name })),
        parent_technique_id: subtechniqueParents.get(entry.id),
        mitigations: entry.mitigations.map(m => ({ id: m.id, name: m.name }))
    };
}

/**
 * Checks a TTP mapping against the bundled catalogs and fills in what the
 * given IDs imply: a subtechnique's parent, and a technique's only tactic.
 */
export function resolveTtp(input: TtpInput): Ttp {
    let technique = input.technique_id || null;
    let subtechnique = input.subtechnique_id || null;
    let tactic = input.tactic_id || null;

    if (tactic && !(tactic in sourceData.tactics)) {
        throw new Error(`Unknown tactic '${tactic}'. Use list_tactics to find valid IDs.`);
    }
    for (const id of [technique, subtechnique]) {
        if (id && !(id in sourceData.techniques)) {
            throw new Error(`Unknown technique '${id}'. Use search_techniques to find valid IDs.`);
        }
    }
    // Accept a subtechnique given as the technique
    if (technique && sourceData.techniques[technique].type === "subtechnique") {
        if (subtechnique && subtechnique !== technique) {
            throw new Error(`'${technique}' is a subtechnique and conflicts with '${subtechnique}'.`);
        }
        subtechnique = technique;
        technique = null;
    }
    if (subtechnique) {
        const parent = subtechniqueParents.get(subtechnique);
        if (!parent) {
            throw new Error(`'${subtechnique}' is not a subtechnique with a known parent.`);
        }
        if (technique && technique !== parent) {
            throw new Error(`'${subtechnique}' belongs to '${parent}', not to '${technique}'.`);
        }
        technique = parent;
    }
    if (technique) {
        const tactics = tacticsOf(technique);
        if (tactic && !tactics.includes(tactic)) {
            throw new Error(
                `Technique '${technique}' does not belong to tactic '${tactic}'. Valid: ${describeTactics(tactics)}.`
            );
        }
        if (!tactic && tactics.length > 1) {
            throw new Error(
                `Technique '${technique}' belongs to several tactics; set tactic_id to one of: ${describeTactics(tactics)}.`
            );
        }
        tactic = tactic ?? tactics[0] ?? null;
    }
    return { tactic, technique, subtechnique };
}

/** Returns the code of the framework that a resolved TTP belongs to. */
export function frameworkOf(ttp: Ttp): string | undefined {
    const object = ttp.technique ? sourceData.techniques[ttp.technique]
        : ttp.tactic ? sourceData.tactics[ttp.tactic] : undefined;
    return object ? getDomainCodeFromLabel(object.label) || undefined : undefined;
}
