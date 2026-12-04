import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import updateApplicationSourceEnums from "./update_stix_source.mjs";

const RULE_PREFIX = "16) ESA Space Shield catalog";

/** LLMs do not know Space Shield IDs, so the generation prompt must list them. */
export function spaceShieldPromptRule(data) {
    const byTactic = Object.keys(data.tactics).sort().map(tactic => {
        const techniques = data.relationships.tacticTechniques
            .filter(rel => rel.tacticId === tactic)
            .map(rel => `${rel.techniqueId} ${data.techniques[rel.techniqueId].name}`)
            .sort();
        return `${tactic}: ${techniques.join(", ")}`;
    });
    return `${RULE_PREFIX} (use only these technique IDs, under the listed tactic; never add SSH. to an ATT&CK ID): ${byTactic.join("; ")}.`;
}

function updatePrompt() {
    const source = readFileSync(new URL("../src/assets/configuration/AttackFlowTemplates/SpaceShield.ts", import.meta.url), "utf8");
    const data = JSON.parse(source.slice(source.indexOf("{"), source.lastIndexOf("}") + 1));
    const path = new URL("../../../config/ai-prompts.json", import.meta.url);
    const prompts = JSON.parse(readFileSync(path, "utf8"));
    const lines = prompts.flow_generation.system_instruction_lines.filter(line => !line.startsWith(RULE_PREFIX));
    prompts.flow_generation.system_instruction_lines = [...lines, spaceShieldPromptRule(data)];
    writeFileSync(path, JSON.stringify(prompts, null, 2) + "\n");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    await updateApplicationSourceEnums("SpaceShield");
    updatePrompt();
}
