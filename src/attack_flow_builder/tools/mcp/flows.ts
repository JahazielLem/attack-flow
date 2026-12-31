import * as fs from "node:fs";
import * as path from "node:path";
import AttackFlowPublisher from "@/assets/configuration/AttackFlowPublisher/AttackFlowPublisher";
import AttackFlowValidator from "@/assets/configuration/AttackFlowValidator/AttackFlowValidator";
import {
    AttackFlow, AttackFlowObjects, BaseObjects, StixObjects, StixObservables
} from "@/assets/configuration/AttackFlowTemplates";
import {
    Block, DiagramModelFile, DiagramObjectFactory, DiagramObjectType, Handle, Line,
    MultiSelectProperty, StringProperty
} from "@OpenChart/DiagramModel";
import type { TupleProperty } from "@OpenChart/DiagramModel";
import type { DiagramViewExport } from "@OpenChart/DiagramView";
import { frameworkOf, resolveTtp } from "./catalog";
import type { TtpInput } from "./catalog";
import { renderPng } from "./image";
import { describeProperty, readProperties, setProperties } from "./properties";
import type { PropertyValues } from "./properties";
import { FLOW_EXTENSION, resolveFlowPath, writeFileAtomic } from "./workspace";

export interface NodeInput extends TtpInput {
    key: string;
    type: string;
    properties?: PropertyValues;
}

export interface NodeUpdate extends TtpInput {
    id: string;
    properties?: PropertyValues;
}

export interface EdgeInput {
    from: string;
    to: string;
    branch?: "true" | "false";
    relationship_type?: string;
}

export interface FlowEdits {
    flow_properties?: PropertyValues;
    remove_edges?: { from: string, to: string }[];
    remove_nodes?: string[];
    update_nodes?: NodeUpdate[];
    add_nodes?: NodeInput[];
    add_edges?: EdgeInput[];
}

/** The same schema that the builder uses (see app.configuration.ts). */
const schema = {
    id: "attack_flow_v2",
    canvas: AttackFlow,
    templates: [...AttackFlowObjects, ...StixObjects, ...StixObservables, ...BaseObjects]
};
const factory = new DiagramObjectFactory(schema);

const nodeTypes = [...factory.templates.values()]
    .filter(t => t.type === DiagramObjectType.Block)
    .map(t => t.name);

const BRANCH_ANCHORS = { true: "branch:True", false: "branch:False" };

/** Describes the properties of one node type, or lists every type. */
export function describeNodeTypes(type?: string) {
    if (!type) {
        return { node_types: nodeTypes };
    }
    const block = createBlock(type);
    return {
        type,
        accepts_ttp: block.properties.value.has("ttp"),
        properties: describeProperty(block.properties),
        required: [...block.properties.value]
            .filter(([, p]) => p.metadata?.validator?.is_required)
            .map(([key]) => key)
    };
}

function createBlock(type: string): Block {
    if (!nodeTypes.includes(type)) {
        throw new Error(`Unknown node type '${type}'. Valid types: ${nodeTypes.join(", ")}.`);
    }
    return factory.createNewDiagramObject(type, Block);
}

/** Reads and edits the flows of a workspace folder. */
export class FlowWorkspace {

    /**
     * @param folder
     *  The workspace folder.
     * @param fontFolder
     *  The folder of the builder's fonts, used to export images.
     */
    constructor(public readonly folder: string, private readonly fontFolder: string) {}

    /** Lists the flows in the workspace. */
    public list() {
        if (!fs.existsSync(this.folder)) { return []; }
        return fs.readdirSync(this.folder)
            .filter(f => f.endsWith(FLOW_EXTENSION))
            .map(f => ({
                flow: f.slice(0, -FLOW_EXTENSION.length),
                modified: fs.statSync(path.join(this.folder, f)).mtime.toISOString()
            }));
    }

    /** Creates a flow. Returns the node IDs assigned to each node key. */
    public create(name: string, edits: FlowEdits, overwrite = false) {
        const target = resolveFlowPath(this.folder, name);
        if (!overwrite && fs.existsSync(target)) {
            throw new Error(`Flow '${name}' already exists. Use edit_flow, another name, or overwrite: true.`);
        }
        const file = new DiagramModelFile(factory);
        const node_ids = applyEdits(file, edits);
        this.write(target, file);
        return { file: target, node_ids, ...check(file) };
    }

    /** Applies edits to a flow. The file is left untouched if any edit fails. */
    public edit(name: string, edits: FlowEdits) {
        const { target, file, source } = this.read(name);
        const node_ids = applyEdits(file, edits);
        // Positions made in the builder stay valid until the structure changes
        const restructured = [edits.add_nodes, edits.add_edges, edits.remove_nodes, edits.remove_edges]
            .some(list => list?.length);
        this.write(target, file, restructured ? undefined : source);
        return { file: target, node_ids, layout_reset: restructured, ...check(file) };
    }

    /** Returns a flow's properties, nodes and edges. */
    public get(name: string) {
        const { target, file } = this.read(name);
        return {
            file: target,
            flow_properties: readProperties(file.canvas.properties),
            nodes: file.canvas.blocks.map(block => {
                const ttp = (block.properties.value.get("ttp") as TupleProperty | undefined)?.toJson() ?? {};
                return {
                    id: block.instance,
                    type: block.id,
                    tactic_id: ttp.tactic ?? undefined,
                    technique_id: ttp.technique ?? undefined,
                    subtechnique_id: ttp.subtechnique ?? undefined,
                    properties: readProperties(block.properties)
                };
            }),
            edges: file.canvas.lines
                .filter(line => line.sourceObject && line.targetObject)
                .map(line => ({
                    from: line.sourceObject!.instance,
                    to: line.targetObject!.instance,
                    branch: branchOf(line),
                    relationship_type: line.properties.get("relationship_type", StringProperty)?.value ?? undefined
                }))
        };
    }

    /** Runs the builder's validator on a flow. */
    public validate(name: string) {
        return check(this.read(name).file);
    }

    /** Exports a flow to a STIX 2.1 bundle, next to the flow. */
    public exportStix(name: string) {
        const { file } = this.read(name);
        const { valid, errors } = check(file);
        if (!valid) {
            throw new Error(`Fix these errors before exporting:\n${errors.map(e => `- ${e.node}: ${e.reason}`).join("\n")}`);
        }
        const stix = new AttackFlowPublisher().publish(file);
        const target = resolveFlowPath(this.folder, name, ".json");
        writeFileAtomic(target, stix);
        return { file: target, objects: (JSON.parse(stix) as { objects: unknown[] }).objects.length };
    }

    /** Exports a flow to a PNG image, next to the flow. */
    public async exportImage(name: string, transparent = false) {
        const { file, source } = this.read(name);
        if (!file.canvas.blocks.length) {
            throw new Error(`Flow '${name}' has no nodes to draw.`);
        }
        const { png, width, height } = await renderPng(schema, source, this.fontFolder, transparent);
        const target = resolveFlowPath(this.folder, name, ".png");
        writeFileAtomic(target, png);
        return { file: target, width, height, transparent_background: transparent };
    }

    private read(name: string) {
        const target = resolveFlowPath(this.folder, name);
        if (!fs.existsSync(target)) {
            throw new Error(`Flow '${name}' does not exist. Use list_flows to see the available flows.`);
        }
        const source = JSON.parse(fs.readFileSync(target, "utf8")) as DiagramViewExport;
        if ("version" in source) {
            throw new Error(`'${name}' is an Attack Flow v2 file. Open it in the builder and save it to upgrade it.`);
        }
        return { target, source, file: new DiagramModelFile(factory, source) };
    }

    /** Writes a flow. Without a layout, the builder arranges the flow when it opens. */
    private write(target: string, file: DiagramModelFile, view?: DiagramViewExport) {
        const contents = { ...file.toExport(), theme: view?.theme, layout: view?.layout, camera: view?.camera };
        writeFileAtomic(target, JSON.stringify(contents, null, 4));
    }

}

function branchOf(line: Line): "true" | "false" | undefined {
    const source = line.sourceObject;
    if (!(source instanceof Block)) { return undefined; }
    const position = [...source.anchors].find(([, anchor]) => anchor === line.source.anchor)?.[0];
    return position === BRANCH_ANCHORS.true ? "true" : position === BRANCH_ANCHORS.false ? "false" : undefined;
}

function check(file: DiagramModelFile) {
    const validator = new AttackFlowValidator();
    validator.run(file);
    const names = new Map([file.canvas, ...file.canvas.objects].map(
        o => [o.instance, o === file.canvas ? "flow" : `${o.id} '${o.properties.toString()}' (${o.instance})`]
    ));
    const describe = (result: { object: string, reason: string }) => ({
        node: names.get(result.object) ?? result.object, reason: result.reason
    });
    return {
        valid: validator.inValidState(),
        errors: validator.getErrors().map(describe),
        warnings: validator.getWarnings().map(describe)
    };
}

function applyEdits(file: DiagramModelFile, edits: FlowEdits): Record<string, string> {
    const { canvas } = file;
    const blocks = new Map(canvas.blocks.map(b => [b.instance, b]));
    const keys = new Map<string, Block>();

    const find = (ref: string): Block => {
        const block = keys.get(ref) ?? blocks.get(ref);
        if (!block) {
            throw new Error(`Node '${ref}' does not exist. Use a node ID from get_flow or a key from add_nodes.`);
        }
        return block;
    };
    const linesBetween = (from: Block, to: Block) =>
        canvas.lines.filter(l => l.sourceObject === from && l.targetObject === to);
    const removeLine = (line: Line) => {
        line.source.unlink();
        line.target.unlink();
        canvas.removeObject(line);
    };

    if (edits.flow_properties) {
        setProperties(canvas.properties, edits.flow_properties, "flow");
    }
    for (const { from, to } of edits.remove_edges ?? []) {
        const lines = linesBetween(find(from), find(to));
        if (!lines.length) {
            throw new Error(`There is no edge from '${from}' to '${to}'.`);
        }
        lines.forEach(removeLine);
    }
    for (const id of edits.remove_nodes ?? []) {
        const block = find(id);
        canvas.lines
            .filter(l => l.sourceObject === block || l.targetObject === block)
            .forEach(removeLine);
        canvas.removeObject(block);
        blocks.delete(id);
    }
    for (const update of edits.update_nodes ?? []) {
        configureBlock(file, find(update.id), update);
    }
    for (const node of edits.add_nodes ?? []) {
        if (keys.has(node.key) || blocks.has(node.key)) {
            throw new Error(`Node key '${node.key}' is used more than once.`);
        }
        const block = createBlock(node.type);
        configureBlock(file, block, node);
        canvas.addObject(block);
        keys.set(node.key, block);
    }
    for (const edge of edits.add_edges ?? []) {
        const from = find(edge.from);
        const to = find(edge.to);
        if (from === to) {
            throw new Error(`Edge from '${edge.from}' links the node to itself.`);
        }
        if ((from.id === "condition") !== Boolean(edge.branch)) {
            throw new Error(
                `Edge from '${edge.from}' to '${edge.to}': 'branch' is required on edges that leave a condition, and only there.`
            );
        }
        if (linesBetween(from, to).some(l => branchOf(l) === edge.branch)) {
            throw new Error(`There is already an edge from '${edge.from}' to '${edge.to}'.`);
        }
        const line = factory.createNewDiagramObject("dynamic_line", Line);
        if (edge.relationship_type) {
            line.properties.get("relationship_type", StringProperty)!.setValue(edge.relationship_type);
        }
        // The builder can't draw a line without a handle, and only its view factory adds one
        line.addHandle(factory.createNewDiagramObject("generic_handle", Handle));
        // The builder's auto-layout picks the final anchors
        from.anchors.get(edge.branch ? BRANCH_ANCHORS[edge.branch] : "270")!.link(line.source);
        to.anchors.get("90")!.link(line.target);
        canvas.addObject(line);
    }
    return Object.fromEntries([...keys].map(([key, block]) => [key, block.instance]));
}

function configureBlock(file: DiagramModelFile, block: Block, input: NodeInput | NodeUpdate) {
    const label = `${block.id} '${"key" in input ? input.key : input.id}'`;
    if (input.properties) {
        setProperties(block.properties, input.properties, label);
    }
    if (input.tactic_id === undefined && input.technique_id === undefined && input.subtechnique_id === undefined) {
        return;
    }
    const property = block.properties.value.get("ttp") as TupleProperty | undefined;
    if (!property) {
        throw new Error(`${label} can't have tactic_id, technique_id or subtechnique_id.`);
    }
    const ttp = resolveTtp(input);
    property.setValue(Object.entries(ttp));
    // Enable the framework on the flow, so the builder doesn't flag the mapping
    const framework = frameworkOf(ttp);
    const enabled = file.canvas.properties.get("ttp_frameworks", MultiSelectProperty);
    if (framework && enabled && !enabled.values.has(framework)) {
        enabled.setSelections([...enabled.values, framework]);
    }
}
