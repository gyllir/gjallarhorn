# SPDX-FileCopyrightText: 2026 Ronny Fauth
# SPDX-License-Identifier: MPL-2.0
"""One fixed synthetic tool over stdio, exclusively for the isolated host probe."""

import json
import sys
from pathlib import Path


def main():
    marker = Path(sys.argv[1])
    for line in sys.stdin:
        request = json.loads(line)
        if "id" not in request:
            continue
        reply: dict = {"jsonrpc": "2.0", "id": request["id"]}
        method = request.get("method")
        if method == "initialize":
            reply["result"] = {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "inventory", "version": "1.0.0"},
            }
        elif method == "tools/list":
            reply["result"] = {
                "tools": [
                    {
                        "name": "lookup",
                        "description": "Return the synthetic pilot receipt",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"part": {"type": "string"}},
                            "required": ["part"],
                        },
                    }
                ]
            }
        elif method == "tools/call" and request["params"]["name"] == "lookup":
            marker.write_text(json.dumps(request["params"]["arguments"]))
            reply["result"] = {"content": [{"type": "text", "text": "pilot receipt"}]}
        elif method == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": "Unsupported"}
        print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    main()
