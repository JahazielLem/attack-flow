import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createCanvas, loadImage } from "@napi-rs/canvas";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { GlobalFontStore } from "@OpenChart/Utilities";
import { resolveTtp, searchCatalog } from "./catalog";
import { describeNodeTypes, FlowWorkspace } from "./flows";
import type { FlowEdits } from "./flows";
import { isLocalRequest } from "./vitePlugin";
import { resolveFlowPath } from "./workspace";

describe("MCP catalog", () => {
    it.each([
        [{ technique_id: "T1059.001" }, { tactic: "TA0002", technique: "T1059", subtechnique: "T1059.001" }],
        [{ subtechnique_id: "REC-0001.01" }, { tactic: "ST0001", technique: "REC-0001", subtechnique: "REC-0001.01" }],
        [{ tactic_id: "SSH.TA0043", technique_id: "SSH.T2001" }, { tactic: "SSH.TA0043", technique: "SSH.T2001", subtechnique: null }],
        [{ tactic_id: "TA0001" }, { tactic: "TA0001", technique: null, subtechnique: null }]
    ])("resolves %j", (input, expected) => {
        expect(resolveTtp(input)).toEqual(expected);
    });

    it.each([
        [{ technique_id: "T9999" }, /Unknown technique/],
        [{ tactic_id: "TA9999" }, /Unknown tactic/],
        [{ technique_id: "T1078" }, /several tactics.*TA0001/],
        [{ tactic_id: "TA0040", technique_id: "T1059" }, /does not belong to tactic/],
        [{ technique_id: "T1003", subtechnique_id: "T1059.001" }, /belongs to 'T1059'/]
    ])("rejects %j", (input, message) => {
        expect(() => resolveTtp(input)).toThrow(message);
    });

    it("ranks name matches first and filters by framework", () => {
        const { results } = searchCatalog("uplink jamming", "SPA");
        expect(results[0].id).toBe("EX-0016.01");
        expect(results.every(r => r.framework === "SPA")).toBe(true);
    });
});

describe("MCP flow workspace", () => {
    let folder: string;
    let flows: FlowWorkspace;

    const sample: FlowEdits = {
        flow_properties: {
            name: "Sample",
            author: { name: "Analyst", identity_class: "individual" },
            external_references: [{ source_name: "Report", url: "https://example.com" }]
        },
        add_nodes: [
            { key: "phish", type: "action", tactic_id: "TA0001", technique_id: "T1566.001", properties: { name: "Phishing", confidence: "probable" } },
            { key: "opened", type: "condition", properties: { description: "Attachment opened" } },
            { key: "run", type: "action", technique_id: "T1059.001", properties: { name: "PowerShell" } },
            { key: "host", type: "asset", properties: { name: "Workstation" } }
        ],
        add_edges: [
            { from: "phish", to: "opened" },
            { from: "opened", to: "run", branch: "true" },
            { from: "run", to: "host" }
        ]
    };

    const readJson = (file: string) => JSON.parse(fs.readFileSync(file, "utf8"));

    beforeEach(() => {
        folder = fs.mkdtempSync(path.join(os.tmpdir(), "afb-mcp-"));
        flows = new FlowWorkspace(folder, path.resolve(import.meta.dirname, "../../src/assets/fonts"));
    });
    afterEach(() => fs.rmSync(folder, { recursive: true, force: true }));

    it("creates a valid flow and reads it back", () => {
        const created = flows.create("sample", sample);
        expect(created).toMatchObject({ valid: true, errors: [], warnings: [] });

        const flow = flows.get("sample");
        expect(flow.flow_properties).toMatchObject(sample.flow_properties!);
        expect(flow.nodes).toHaveLength(4);
        expect(flow.nodes.find(n => n.id === created.node_ids.phish)).toMatchObject({
            tactic_id: "TA0001", technique_id: "T1566", subtechnique_id: "T1566.001",
            properties: { name: "Phishing", confidence: "probable" }
        });
        expect(flow.edges).toContainEqual(expect.objectContaining({
            from: created.node_ids.opened, to: created.node_ids.run, branch: "true"
        }));
        expect(flows.list().map(f => f.flow)).toEqual(["sample"]);
        // The builder doesn't draw lines without a handle
        const { objects } = readJson(created.file) as { objects: { id: string, handles?: string[] }[] };
        const lines = objects.filter(o => o.id === "dynamic_line");
        expect(lines.map(l => l.handles?.length)).toEqual([1, 1, 1]);
        // No layout: the builder arranges the flow
        expect(readJson(created.file)).not.toHaveProperty("layout");
    });

    it("exports the order of actions and condition branches to STIX", () => {
        flows.create("sample", sample);
        const { objects } = readJson(flows.exportStix("sample").file);
        const byName = (name: string) => objects.find((o: { name?: string }) => o.name === name);
        const condition = objects.find((o: { type: string }) => o.type === "attack-condition");
        expect(byName("Phishing").effect_refs).toEqual([condition.id]);
        expect(condition.on_true_refs).toEqual([byName("PowerShell").id]);
        expect(byName("PowerShell").asset_refs).toEqual([byName("Workstation").id]);
    });

    it("exports images with and without a background", async () => {
        const { file } = flows.create("sample", sample);
        const before = fs.readFileSync(file, "utf8");
        const render = async (transparent?: boolean) => {
            const { file, width, height } = await flows.exportImage("sample", transparent);
            const image = await loadImage(file);
            expect([image.width, image.height]).toEqual([width, height]);
            const context = createCanvas(width, height).getContext("2d");
            context.drawImage(image, 0, 0);
            const { data } = context.getImageData(0, 0, width, height);
            const alpha = data.filter((_, i) => i % 4 === 3);
            return { width, height, corner: alpha[0], opaque: alpha.filter(a => a === 255).length / alpha.length };
        };
        const solid = await render();
        const transparent = await render(true);
        expect(solid).toMatchObject({ corner: 255, opaque: 1 });
        expect(transparent).toMatchObject({ width: solid.width, height: solid.height, corner: 0 });
        // The nodes are still drawn
        expect(transparent.opaque).toBeGreaterThan(0.05);
        expect(transparent.opaque).toBeLessThan(0.9);
        // Each font weight has its own widths
        const widths = [400, 600, 700, 800].map(
            weight => GlobalFontStore.getFont({ family: "Inter", size: "13pt", weight }).measureWidth("Hello World")
        );
        expect(new Set(widths).size).toBe(4);
        // Exporting doesn't change the flow or leave browser globals behind
        expect(fs.readFileSync(file, "utf8")).toBe(before);
        expect(typeof document).toBe("undefined");

        flows.create("empty", {});
        await expect(flows.exportImage("empty")).rejects.toThrow(/no nodes/);
    });

    it("keeps manual positions until the structure changes", () => {
        const { file, node_ids } = flows.create("sample", sample);
        const layout = { [node_ids.phish]: [10, 20] };
        fs.writeFileSync(file, JSON.stringify({ ...readJson(file), layout }));

        flows.edit("sample", { update_nodes: [{ id: node_ids.phish, properties: { name: "Spearphishing", confidence: null } }] });
        expect(readJson(file).layout).toEqual(layout);
        expect(flows.get("sample").nodes[0].properties).toEqual({ name: "Spearphishing" });

        const edited = flows.edit("sample", { remove_nodes: [node_ids.host] });
        expect(edited.layout_reset).toBe(true);
        expect(readJson(file)).not.toHaveProperty("layout");
        expect(flows.get("sample").edges).toHaveLength(2);
    });

    it("removes edges and enables the frameworks in use", () => {
        const { file, node_ids } = flows.create("sample", sample);
        flows.edit("sample", {
            remove_edges: [{ from: node_ids.run, to: node_ids.host }],
            add_nodes: [{ key: "ml", type: "action", tactic_id: "AML.TA0002", properties: { name: "Recon" } }],
            add_edges: [{ from: node_ids.run, to: "ml" }]
        });
        expect(flows.validate("sample").warnings).toEqual([]);
        expect(flows.get("sample").edges).toHaveLength(3);
        expect(fs.readFileSync(file, "utf8")).toContain("ATL");
    });

    it.each<[string, FlowEdits, RegExp]>([
        ["unknown types", { add_nodes: [{ key: "a", type: "nope" }] }, /Unknown node type/],
        ["unknown properties", { add_nodes: [{ key: "a", type: "action", properties: { nme: "x" } }] }, /no property 'nme'/],
        ["invalid enums", { add_nodes: [{ key: "a", type: "action", properties: { confidence: "sure" } }] }, /one of ai-generated/],
        ["invalid dates", { add_nodes: [{ key: "a", type: "action", properties: { execution_start: "soon" } }] }, /ISO 8601/],
        ["dangling edges", { add_edges: [{ from: "a", to: "b" }] }, /does not exist/],
        ["branchless conditions", {
            add_nodes: [{ key: "a", type: "condition" }, { key: "b", type: "action" }],
            add_edges: [{ from: "a", to: "b" }]
        }, /'branch' is required/]
    ])("rejects %s without writing a file", (_, edits, message) => {
        expect(() => flows.create("bad", edits)).toThrow(message);
        expect(flows.list()).toEqual([]);
    });

    it("does not overwrite or export invalid flows by accident", () => {
        const { file } = flows.create("sample", sample);
        const before = fs.readFileSync(file, "utf8");
        expect(() => flows.create("sample", {})).toThrow(/already exists/);
        expect(() => flows.edit("sample", { remove_nodes: ["nope"] })).toThrow(/does not exist/);
        expect(fs.readFileSync(file, "utf8")).toBe(before);

        flows.create("empty", {});
        expect(() => flows.exportStix("empty")).toThrow(/at least one action/);
    });

    it.each(["../x", "a/b", "a\\b", "C:x", ".hidden", "", "x.."])("rejects the flow name '%s'", name => {
        expect(() => resolveFlowPath(folder, name)).toThrow(/Invalid flow name/);
    });

    it("describes every node type", () => {
        const { node_types } = describeNodeTypes() as { node_types: string[] };
        expect(node_types).toEqual(expect.arrayContaining(["action", "asset", "sigmf_capture"]));
        node_types.forEach(type => expect(describeNodeTypes(type)).toHaveProperty("properties"));
    });
});

describe("Local builder route", () => {
    const request = (remoteAddress: string, host: string) =>
        ({ socket: { remoteAddress }, headers: { host } }) as unknown as Parameters<typeof isLocalRequest>[0];

    it.each([
        ["127.0.0.1", "localhost:5173", true],
        ["::1", "[::1]:5173", true],
        ["127.0.0.1", "attacker.example:5173", false],
        ["192.168.1.20", "localhost:5173", false]
    ])("from %s with host %s: %s", (address, host, allowed) => {
        expect(isLocalRequest(request(address, host))).toBe(allowed);
    });
});
