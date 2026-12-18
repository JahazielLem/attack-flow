# Local MCP server

The MCP server lets an AI assistant draw and edit Attack Flow diagrams on your machine.
It works with any client that supports [MCP](https://modelcontextprotocol.io/) over stdio,
such as Claude Code, Claude Desktop, Cursor or VS Code.

It is a local feature. The hosted builder does not include it: the server is a separate
program, and the route that connects it to the builder only exists under `npm run dev`.

> [!WARNING]
> The server makes no calls to external services, but your assistant sends the conversation,
> including any report you give it, to its model provider.

## Set up

Requires Node.js 24.

```bash
cd src/attack_flow_builder
npm ci
npm run build-mcp   # creates dist-mcp/server.mjs; repeat after updating the repository
npm run dev         # optional: shows the diagrams at http://localhost:5173
```

**Claude Code** reads the `.mcp.json` in this repository. Start `claude` from the repository
root and approve the `attack-flow` server.

**Other clients** need the absolute path of the server:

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

If the builder is running, the assistant returns a link that opens the flow. The tab reloads
when the assistant edits the flow, and asks first if you have changes in it. Without the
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
