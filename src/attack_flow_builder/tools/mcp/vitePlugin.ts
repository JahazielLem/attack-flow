import * as fs from "node:fs";
import * as path from "node:path";
import type { IncomingMessage } from "node:http";
import type { Plugin } from "vite";
import { FLOW_EXTENSION, FLOW_UPDATED_EVENT, MCP_ROUTE, resolveFlowPath, resolveWorkspace } from "./workspace";

/**
 * Tests if a request comes from this machine. Checking the Host header as well
 * stops web pages from reaching the route through DNS rebinding.
 */
export function isLocalRequest(req: Pick<IncomingMessage, "headers" | "socket">): boolean {
    const address = req.socket.remoteAddress ?? "";
    const host = (req.headers.host ?? "").replace(/:\d+$/, "");
    return ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(address)
        && ["localhost", "127.0.0.1", "[::1]"].includes(host);
}

/**
 * Serves the MCP server's flows to the builder and tells open tabs when one
 * changes. Applies to `npm run dev` only: hosted builds don't include it.
 */
export function localMcpFlows(builderRoot: string): Plugin {
    return {
        name: "attack-flow-local-mcp",
        apply: "serve",
        configureServer(server) {
            // Vitest also runs a Vite server, but has no use for the workspace
            if (process.env.VITEST) { return; }

            const workspace = resolveWorkspace(builderRoot);
            const route = `${server.config.base}${MCP_ROUTE}`;

            server.middlewares.use((req, res, next) => {
                const url = (req.url ?? "").split("?")[0];
                if (!url.startsWith(route)) { return next(); }
                const respond = (status: number, body: string) => {
                    res.statusCode = status;
                    res.setHeader("Content-Type", status === 200 ? "application/json" : "text/plain");
                    res.setHeader("Cache-Control", "no-store");
                    res.end(body);
                };
                if (!isLocalRequest(req)) { return respond(403, "Local requests only"); }
                if (req.method !== "GET") { return respond(405, "Method not allowed"); }
                const resource = url.slice(route.length);
                if (resource === "health") { return respond(200, "{\"ok\":true}"); }
                try {
                    const name = decodeURIComponent(resource.replace(/^flows\//, ""));
                    respond(200, fs.readFileSync(resolveFlowPath(workspace, name), "utf8"));
                } catch {
                    respond(404, "Flow not found");
                }
            });

            fs.mkdirSync(workspace, { recursive: true });
            server.watcher.add(workspace);
            const notify = (file: string) => {
                if (path.dirname(path.resolve(file)) === workspace && file.endsWith(FLOW_EXTENSION)) {
                    server.ws.send(FLOW_UPDATED_EVENT, { file: path.basename(file) });
                }
            };
            server.watcher.on("add", notify);
            server.watcher.on("change", notify);
        }
    };
}
