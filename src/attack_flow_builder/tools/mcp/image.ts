import * as path from "node:path";
import { createCanvas, DOMMatrix, GlobalFonts } from "@napi-rs/canvas";
import type { Canvas } from "@napi-rs/canvas";
import { CatppuccinTheme } from "@/assets/configuration/AttackFlowThemes/CatppuccinTheme";
import { DiagramImage, DiagramObjectViewFactory, DiagramViewFile, TreeContourLayoutEngine } from "@OpenChart/DiagramView";
import type { DiagramViewExport } from "@OpenChart/DiagramView";
import type { DiagramSchemaConfiguration } from "@OpenChart/DiagramModel";
import { ThemeLoader } from "@OpenChart/ThemeLoader";
import { Font, GlobalFontStore } from "@OpenChart/Utilities";
import type { FontDescriptor, TextMeasurements } from "@OpenChart/Utilities";

/** The fonts that the builder's themes use. */
const FONTS = [
    // The variable font, Inter-roman.var.woff2, ignores the weight in this canvas version
    ["Inter", "Inter-Regular.woff2"],
    ["Inter", "Inter-SemiBold.woff2"],
    ["Inter", "Inter-Bold.woff2"],
    ["Inter", "Inter-ExtraBold.woff2"],
    ["JetBrains Mono", "JetBrainsMono-SemiBold-Latin.woff2"]
];

/** The builder's default image padding (see public/settings). */
const PADDING = 30;

/** Measures text in Node, where the builder's own fonts measure everything as 0. */
class CanvasFont extends Font {

    private readonly context = createCanvas(1, 1).getContext("2d");

    constructor(descriptor: FontDescriptor) {
        super(descriptor);
        this.context.font = this.css;
    }

    public measureWidth(text: string): number {
        return this.context.measureText(text).width;
    }

    public measure(text: string): TextMeasurements {
        const m = this.context.measureText(text);
        return {
            width: m.width,
            ascent: m.actualBoundingBoxAscent,
            descent: m.actualBoundingBoxDescent,
            baseline: m.alphabeticBaseline
        };
    }

    public getCharWidth(char: string): number {
        return this.measureWidth(char);
    }

}

let factory: Promise<DiagramObjectViewFactory> | undefined;

async function loadFactory(schema: DiagramSchemaConfiguration, fontFolder: string) {
    for (const [family, file] of FONTS) {
        if (!GlobalFonts.registerFromPath(path.join(fontFolder, file), family)) {
            throw new Error(`Unable to load the font '${path.join(fontFolder, file)}'.`);
        }
    }
    GlobalFontStore.getFont = descriptor => new CanvasFont(descriptor);
    return new DiagramObjectViewFactory(schema, await ThemeLoader.load(CatppuccinTheme));
}

/**
 * Runs a function with the few browser globals that the builder's renderer
 * needs. The function must be synchronous, so no other code observes them.
 */
function withCanvasGlobals<T>(run: () => T): T {
    const globals = { document: { createElement: () => createCanvas(1, 1) }, DOMMatrix };
    const previous = Object.keys(globals).map(key => [key, Object.getOwnPropertyDescriptor(globalThis, key)] as const);
    Object.assign(globalThis, globals);
    try {
        return run();
    } finally {
        for (const [key, descriptor] of previous) {
            if (descriptor) {
                Object.defineProperty(globalThis, key, descriptor);
            } else {
                Reflect.deleteProperty(globalThis, key);
            }
        }
    }
}

/**
 * Renders a flow to a PNG, as the builder's "Save as Image" does.
 * @param transparent
 *  Leaves out the theme's background and grid.
 */
export async function renderPng(
    schema: DiagramSchemaConfiguration, flow: DiagramViewExport, fontFolder: string, transparent: boolean
) {
    const viewFactory = await (factory ??= loadFactory(schema, fontFolder));
    const canvas = withCanvasGlobals(() => {
        const file = new DiagramViewFile(viewFactory, flow);
        // The builder arranges flows without a layout in the same way
        if (!Object.keys(flow.layout ?? {}).length) {
            file.runLayout(new TreeContourLayoutEngine());
        }
        return new DiagramImage(file.canvas, PADDING, true, false, !transparent).capture() as unknown as Canvas;
    });
    return { png: await canvas.encode("png"), width: canvas.width, height: canvas.height };
}
