"""Run from the repository root after docker compose up -d --build."""

import json
import subprocess
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def check():
    config = json.loads(Path(".mcp.json").read_text())["mcpServers"]["attack-flow"]
    name = "DockerCheck" + uuid.uuid4().hex
    base = Path("mcp-flows") / name
    request_id = 0
    process = subprocess.Popen(
        [config["command"], *config["args"]],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    )

    def rpc(method, params, notify=False):
        nonlocal request_id
        message = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            request_id += 1
            message["id"] = request_id
        print(json.dumps(message), file=process.stdin, flush=True)
        if not notify:
            reply = json.loads(process.stdout.readline())
            assert reply.get("id") == request_id and "result" in reply, reply
            return reply["result"]

    def call(tool, **kwargs):
        reply = rpc("tools/call", dict(name=tool, arguments=dict(flow=name, **kwargs)))
        assert not reply.get("isError"), reply
        print(tool, "OK")
        return json.loads(reply["content"][0]["text"])

    try:
        print(
            rpc(
                "initialize",
                dict(
                    protocolVersion="2025-06-18",
                    capabilities={},
                    clientInfo=dict(name="test", version="1"),
                ),
            )["serverInfo"]
        )
        rpc("notifications/initialized", {}, notify=True)
        print([tool["name"] for tool in rpc("tools/list", {})["tools"]])
        result = call(
            "create_flow",
            flow_properties=dict(author=dict(name="Demo", identity_class="individual")),
            nodes=[dict(key="a", type="action", properties=dict(name="Review"))],
        )
        link = result["open_in_builder"]
        print(link)
        src = parse_qs(urlsplit(link).query)["src"][0]
        assert link.startswith("http://127.0.0.1:8080/?")
        assert src == f"http://127.0.0.1:8080/__mcp/flows/{name}.afb"
        with urlopen(link, timeout=10) as response:
            assert response.status == 200
        with urlopen(src, timeout=10) as response:
            assert response.headers["X-Flow-Watch"] == "etag"
            tag = response.headers["ETag"]
            assert tag
            assert json.load(response) == json.loads(
                base.with_suffix(".afb").read_bytes()
            )
        conditional = Request(src, headers={"If-None-Match": tag})
        try:
            with urlopen(conditional, timeout=10):
                raise AssertionError("Expected HTTP 304 for an unchanged flow")
        except HTTPError as error:
            with error:
                assert error.code == 304, error
        call("edit_flow", flow_properties=dict(name="Review updated"))
        with urlopen(conditional, timeout=10) as response:
            assert response.headers["ETag"] != tag
            assert b"Review updated" in response.read()
        call("get_flow")
        print(call("export_image"))
        assert base.with_suffix(".png").read_bytes().startswith(b"\x89PNG")
        validation = call("validate_flow")
        assert validation["valid"], validation
        print(call("export_stix"))
        assert json.loads(base.with_suffix(".json").read_bytes())["type"] == "bundle"
    finally:
        process.stdin.close()
        for extension in [".afb", ".png", ".json"]:
            base.with_suffix(extension).unlink(missing_ok=True)
        process.wait(timeout=30)


if __name__ == "__main__":
    check()
