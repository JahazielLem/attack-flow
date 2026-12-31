# Local MCP server

The MCP server lets an AI assistant draw and edit Attack Flow diagrams on your machine.
It works with any client that supports [MCP](https://modelcontextprotocol.io/) over stdio,
such as Claude Code, Claude Desktop, Cursor or VS Code.

The local Compose container and the Vite development server can open MCP flows.
The hosted builder and standalone Nginx image do not include this integration.

> [!WARNING]
> The server makes no calls to external services, but your assistant sends the conversation,
> including any report you give it, to its model provider.

## Docker Compose

From the repository root, run `docker compose up -d --build`. Open
http://127.0.0.1:8080/ and start your MCP client from the same directory.
Claude Code reads the repository's `.mcp.json`. Approve `attack-flow` when prompted.
Each client launches its own stdio process inside the running builder container.
No host Node.js installation or separate MCP port is required.

For clients running elsewhere, use this configuration with your absolute path.

```json
{
  "mcpServers": {
    "attack-flow": {
      "command": "docker",
      "args": ["compose", "-f", "/absolute/path/to/attack-flow/docker-compose.yml", "exec", "-T", "attack-flow", "node", "dist-mcp/server.mjs"]
    }
  }
}
```

Files under `/flows` persist in the repository's `mcp-flows/` directory.
Keep the port bound to loopback. The builder can read named flows without authentication.
Open the returned link once. Docker checks that flow every two seconds using
conditional HTTP requests. Unchanged diagrams return HTTP 304 without a body.
The tab retries after connection failures and stops watching if you switch files.
Run `docker compose down` to stop the container.

To verify the running container from the repository root, use
`python tests/check_docker_mcp.py`. This optional check starts a client using
`.mcp.json`, creates and edits a temporary flow, verifies the builder link,
checks PNG and STIX exports, and removes its files.

## Native Node.js setup

Requires Node.js 24.

```bash
cd src/attack_flow_builder
npm ci
npm run build-mcp   # creates dist-mcp/server.mjs; repeat after updating the repository
npm run dev         # optional: shows the diagrams at http://localhost:5173
```

For native execution, replace the Docker command in your client's configuration with the absolute server path.

```json
{
  "mcpServers": {
    "attack-flow": {
      "command": "node",
      "args": ["/absolute/path/to/attack-flow/src/attack_flow_builder/dist-mcp/server.mjs"]
    }
  }
}
```

On Windows, write the path as `C:/path/to/attack-flow/...` or escape each backslash.

## Use

Ask in plain language, for example:

> Read report.md and create an attack flow called "ground-station". Map it to SPARTA, then export it to STIX.

If the builder is running, the assistant returns a link that opens the flow. Both Docker
and Vite refresh the diagram after edits and ask first if you have changes in the tab.
Declining keeps your local edits. In Docker the same revision will not prompt again. Without the
builder, open the `.afb` file later with **Open Flow**.

Edits that you make in the browser are not sent to the assistant. To continue from them, save
the flow over the file in the workspace.

## Tools

| Tool | Purpose |
| --- | --- |
| `list_tactics` | List tactic IDs by framework |
| `search_techniques`, `get_technique` | Look up ATT&CK, ATLAS, F3, SPARTA, Space Shield and D3FEND entries |
| `describe_node_types` | List node types and their properties |
| `list_flows`, `get_flow` | Read the flows in the workspace |
| `create_flow`, `edit_flow` | Draw and change flows |
| `validate_flow` | Run the builder's validator |
| `export_stix` | Export a STIX 2.1 bundle next to the flow |
| `export_image` | Export a PNG image next to the flow. Set `transparent_background` to leave out the background and grid |

Unknown technique IDs, techniques paired with the wrong tactic, and unknown properties are
rejected. This does not check that a mapping is right for the incident: review every step.

Adding or removing nodes or edges arranges the diagram again and discards manual positions.
Other edits keep them.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `ATTACK_FLOW_MCP_WORKSPACE` | `mcp-flows/` in the repository (ignored by Git) | Folder for flows. Set it for both the MCP server and `npm run dev` |
| `ATTACK_FLOW_BUILDER_URL` | `http://localhost:5173/` | Address of the local builder. Set it if Vite picks another port |

The server only reads and writes files inside the workspace. The builder route is read-only
and only answers requests from the same machine.
