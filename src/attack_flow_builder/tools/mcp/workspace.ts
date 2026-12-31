import * as fs from "node:fs";
import * as path from "node:path";

/** The extension of Attack Flow Builder files. */
export const FLOW_EXTENSION = ".afb";

/** The path, under the builder's base URL, at which local flows are served. */
export const MCP_ROUTE = "__mcp/";

/** The event sent to open builder tabs when a local flow changes. */
export const FLOW_UPDATED_EVENT = "attack-flow:mcp-flow-updated";

/**
 * Resolves the folder shared by the MCP server and the local builder.
 * @param builderRoot
 *  The path of `src/attack_flow_builder`.
 */
export function resolveWorkspace(builderRoot: string): string {
    const custom = process.env.ATTACK_FLOW_MCP_WORKSPACE;
    return custom ? path.resolve(custom) : path.resolve(builderRoot, "../../mcp-flows");
}

/**
 * Resolves a flow name to a file in the workspace. Names can't contain path
 * separators, so a flow can never resolve outside of the workspace.
 */
export function resolveFlowPath(workspace: string, name: string, extension = FLOW_EXTENSION): string {
    const base = name.endsWith(FLOW_EXTENSION) ? name.slice(0, -FLOW_EXTENSION.length) : name;
    if (!/^[\p{L}\p{N}_][\p{L}\p{N}_ .()-]{0,99}$/u.test(base) || /[ .]$/.test(base)) {
        throw new Error(
            `Invalid flow name '${name}'. Use letters, numbers, spaces and _ . ( ) - only, without folders.`
        );
    }
    return path.join(workspace, base + extension);
}

/** Writes a file in one step, so readers never observe partial contents. */
export function writeFileAtomic(file: string, contents: string | Uint8Array) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const temp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(temp, contents);
    fs.renameSync(temp, file);
}
