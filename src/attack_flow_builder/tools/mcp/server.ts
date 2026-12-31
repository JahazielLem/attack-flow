import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { version } from "../../package.json";
import { FRAMEWORK_CODES, getCatalogEntry, listTactics, searchCatalog } from "./catalog";
import { describeNodeTypes, FlowWorkspace } from "./flows";
import { FLOW_EXTENSION, MCP_ROUTE, resolveWorkspace } from "./workspace";

// Standard output carries the protocol, so library logging must go to standard error
console.log = console.info = console.debug = console.warn = console.error;

// Both `tools/mcp` and the built `dist-mcp` sit inside `src/attack_flow_builder`
const builderRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const builderUrl = (process.env.ATTACK_FLOW_BUILDER_URL ?? "http://localhost:5173/").replace(/\/*$/, "/");
const flows = new FlowWorkspace(resolveWorkspace(builderRoot), path.join(builderRoot, "src/assets/fonts"));

/** Returns a link that opens a flow in the local builder, if it is running. */
async function builderLink(flow: string) {
    const name = flow.endsWith(FLOW_EXTENSION) ? flow : flow + FLOW_EXTENSION;
    let running = false;
    try {
        running = (await fetch(`${builderUrl}${MCP_ROUTE}health`, { signal: AbortSignal.timeout(5000) })).ok;
    } catch {
        // Not running
    }
    if (!running) {
        return { builder: `Not running at ${builderUrl}. Start it with 'npm run dev' in ${builderRoot}, or open the file with Open Flow.` };
    }
    const source = `${builderUrl}${MCP_ROUTE}flows/${encodeURIComponent(name)}`;
    return { open_in_builder: `${builderUrl}?src=${encodeURIComponent(source)}` };
}

function result(value: unknown) {
    return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

const flow = z.string().describe("The flow's name in the workspace, without folders");
const properties = z.record(z.string(), z.unknown())
    .describe("Property values by name; see describe_node_types. null clears a property");
const ttp = {
    tactic_id: z.string().optional().describe("Optional when the technique has a single tactic"),
    technique_id: z.string().optional(),
    subtechnique_id: z.string().optional().describe("The parent technique is filled in automatically")
};
const flowProperties = z.record(z.string(), z.unknown()).describe(
    "name, description, scope (incident, campaign, threat-actor, malware, emulation-plan, attack-tree, other), " +
    "author {name, identity_class, contact_information} (name is required to export), external_references [{source_name, description, url}]"
);
const nodes = z.array(z.object({
    key: z.string().describe("A short name of your choice, used by edges in this call"),
    type: z.string().describe("For example: action, condition, AND_operator, OR_operator, asset, malware, tool"),
    ...ttp,
    properties: properties.optional()
}));
const edges = z.array(z.object({
    from: z.string().describe("A node key from this call or a node ID"),
    to: z.string().describe("A node key from this call or a node ID"),
    branch: z.enum(["true", "false"]).optional().describe("Required on edges that leave a condition"),
    relationship_type: z.string().optional()
        .describe("Exports the edge as a STIX relationship. Leave out for the normal order of actions")
}));

const server = new McpServer(
    { name: "attack-flow-builder", version },
    {
        instructions:
            "Draws MITRE Attack Flow diagrams for the local Attack Flow Builder. Look up IDs with search_techniques " +
            "instead of recalling them, build the diagram with create_flow or edit_flow, and give the user the " +
            "open_in_builder link. Only add steps that the user's source supports."
    }
);

server.registerTool("list_tactics", {
    description: "List tactic IDs. Frameworks: ENT/MOB/ICS (ATT&CK), ATL (ATLAS), F3, SPA (SPARTA), SSH (ESA Space Shield).",
    inputSchema: { framework: z.enum(FRAMEWORK_CODES).optional() },
    annotations: { readOnlyHint: true }
}, async ({ framework }) => result(listTactics(framework)));

server.registerTool("search_techniques", {
    description: "Search the bundled ATT&CK, ATLAS, F3, SPARTA, Space Shield and D3FEND (D3F) catalogs. Every word must match.",
    inputSchema: {
        query: z.string(),
        framework: z.enum(FRAMEWORK_CODES).optional(),
        tactic_id: z.string().optional(),
        limit: z.number().int().min(1).max(50).default(10)
    },
    annotations: { readOnlyHint: true }
}, async ({ query, framework, tactic_id, limit }) => result(searchCatalog(query, framework, tactic_id, limit)));

server.registerTool("get_technique", {
    description: "Get a technique's full description, tactics and mitigations.",
    inputSchema: { id: z.string() },
    annotations: { readOnlyHint: true }
}, async ({ id }) => result(getCatalogEntry(id)));

server.registerTool("describe_node_types", {
    description: "List the node types, or describe the properties of one type.",
    inputSchema: { type: z.string().optional() },
    annotations: { readOnlyHint: true }
}, async ({ type }) => result(describeNodeTypes(type)));

server.registerTool("list_flows", {
    description: "List the flows in the local workspace.",
    annotations: { readOnlyHint: true }
}, async () => result({ workspace: flows.folder, flows: flows.list() }));

server.registerTool("get_flow", {
    description: "Read a flow's properties, nodes and edges, with the node IDs that edit_flow needs.",
    inputSchema: { flow },
    annotations: { readOnlyHint: true }
}, async ({ flow }) => result(flows.get(flow)));

server.registerTool("create_flow", {
    description: "Create a flow diagram. The builder arranges the nodes automatically.",
    inputSchema: {
        flow,
        flow_properties: flowProperties.optional(),
        nodes,
        edges: edges.default([]),
        overwrite: z.boolean().default(false).describe("Replace an existing flow with the same name")
    },
    annotations: { destructiveHint: true, openWorldHint: false }
}, async ({ flow, flow_properties, nodes, edges, overwrite }) => result({
    ...flows.create(flow, { flow_properties: { name: flow, ...flow_properties }, add_nodes: nodes, add_edges: edges }, overwrite),
    ...await builderLink(flow)
}));

server.registerTool("edit_flow", {
    description:
        "Change a flow. All edits are applied together, or none if one fails. Adding or removing nodes or edges " +
        "discards manual positions and arranges the flow again.",
    inputSchema: {
        flow,
        flow_properties: flowProperties.optional(),
        add_nodes: nodes.optional(),
        add_edges: edges.optional(),
        update_nodes: z.array(z.object({
            id: z.string(), ...ttp, properties: properties.optional()
        })).optional().describe("TTP fields replace the node's whole mapping"),
        remove_nodes: z.array(z.string()).optional().describe("Node IDs. Their edges are removed too"),
        remove_edges: z.array(z.object({ from: z.string(), to: z.string() })).optional()
    },
    annotations: { destructiveHint: true, openWorldHint: false }
}, async ({ flow, ...edits }) => result({ ...flows.edit(flow, edits), ...await builderLink(flow) }));

server.registerTool("validate_flow", {
    description: "Run the builder's validator on a flow.",
    inputSchema: { flow },
    annotations: { readOnlyHint: true }
}, async ({ flow }) => result(flows.validate(flow)));

server.registerTool("export_stix", {
    description: "Export a valid flow to a STIX 2.1 bundle (.json) next to the flow, replacing a previous export.",
    inputSchema: { flow },
    annotations: { destructiveHint: true, openWorldHint: false }
}, async ({ flow }) => result(flows.exportStix(flow)));

server.registerTool("export_image", {
    description: "Export a flow's diagram to a PNG image next to the flow, replacing a previous image.",
    inputSchema: {
        flow,
        transparent_background: z.boolean().default(false)
            .describe("true for a transparent background, false for the builder's dark background and grid")
    },
    annotations: { destructiveHint: true, openWorldHint: false }
}, async ({ flow, transparent_background }) => result(await flows.exportImage(flow, transparent_background)));

await server.connect(new StdioServerTransport());
