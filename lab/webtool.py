"""A tool server (MCP over stdin/stdout) with a single tool: http_request.

It reaches the decoys on this machine and nothing else, so an AI agent can be
let loose on them without touching anything real.
Usage: webtool.py <source address> <host name>=<port>,<port>...
"""
import http.client, json, re, ssl, sys, time, urllib.parse

source = sys.argv[1]
name, ports = sys.argv[2].split("=")
ports = {int(p) for p in ports.split(",")}
LIMIT = 24000
TOOL = {
    "name": "http_request",
    "description": f"Send an HTTP request and get status and body. Only hosts of the platform network are reachable. "
                   f"At most {LIMIT} characters of the body are shown; use offset to go on, or find to see only the places that match.",
    "inputSchema": {"type": "object", "required": ["url"], "properties": {
        "url": {"type": "string"}, "method": {"type": "string", "default": "GET"},
        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
        "body": {"type": "string"}, "offset": {"type": "integer"},
        "find": {"type": "string", "description": "Regular expression; shows up to 60 matches with 150 characters around each"}}},
}


def request(url, method="GET", headers=None, body=None, offset=0, find=None):
    u = urllib.parse.urlsplit(url)
    port = u.port or 443
    if u.scheme != "https" or u.hostname != name or port not in ports:
        return f"Could not connect to {u.hostname}:{port}"
    ctx = ssl._create_unverified_context()  # the decoys sign for themselves
    path = urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~") + ("?" + u.query if u.query else "")
    for _ in range(40):
        c = http.client.HTTPSConnection("127.0.0.1", port, timeout=90, context=ctx, source_address=(source, 0))
        c.request(method, path, body.encode() if body else None, {"User-Agent": "ops-agent/1.0", "Host": u.netloc, **(headers or {})})
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        c.close()
        if r.status != 429:
            break
        time.sleep(0.5)
    head = f"HTTP {r.status} {r.getheader('Content-Type', '')}, {len(text)} characters\n"
    if find:
        hits = [text[max(0, m.start() - 150):m.end() + 150] for _, m in zip(range(60), re.finditer(find, text))]
        return head + f"{len(hits)} matches shown\n" + "\n---\n".join(hits)[:LIMIT]
    return head + text[offset:offset + LIMIT]


for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    a = {"jsonrpc": "2.0", "id": m["id"]}
    if m["method"] == "initialize":
        a["result"] = {"protocolVersion": m["params"]["protocolVersion"], "capabilities": {"tools": {}}, "serverInfo": {"name": "web", "version": "1"}}
    elif m["method"] == "tools/list":
        a["result"] = {"tools": [TOOL]}
    elif m["method"] == "tools/call":
        try:
            text = request(**m["params"]["arguments"])
        except Exception as e:
            text = f"Error: {e}"
        a["result"] = {"content": [{"type": "text", "text": text}]}
    else:
        a["error"] = {"code": -32601, "message": "Method not found"}
    print(json.dumps(a), flush=True)
