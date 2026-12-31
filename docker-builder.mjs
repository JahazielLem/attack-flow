import express from "express";
import { lstatSync } from "node:fs";
import { FLOW_EXTENSION, MCP_ROUTE, resolveFlowPath, resolveWorkspace } from "./workspace.ts";

const app = express();
const workspace = resolveWorkspace(process.cwd());
app.disable("x-powered-by");

// Docker forwards loopback traffic through its bridge. Compose binds only to
// loopback on the host, and this check prevents DNS rebinding.
app.use("/" + MCP_ROUTE, (req, res, next) => {
    res.set("Cache-Control", "no-store");
    if (!["localhost", "127.0.0.1"].includes(req.hostname)) return res.sendStatus(403);
    if (req.method !== "GET") return res.sendStatus(405);
    next();
});
app.get("/" + MCP_ROUTE + "health", (_, res) => res.json({ ok: true }));
app.get("/" + MCP_ROUTE + "flows/:file", (req, res) => {
    try {
        const name = req.params.file;
        const file = resolveFlowPath(workspace, name);
        if (!name.endsWith(FLOW_EXTENSION) || !lstatSync(file).isFile()) return res.sendStatus(404);
        res.set("X-Flow-Watch", "etag").type("json").sendFile(file, { cacheControl: false });
    } catch {
        res.sendStatus(404);
    }
});
app.use(express.static("dist"));
app.listen(8080, "0.0.0.0");
