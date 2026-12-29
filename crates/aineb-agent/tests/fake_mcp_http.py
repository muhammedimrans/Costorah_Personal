# A tiny remote MCP server for tests. argv[1]: "http" (Streamable HTTP) or "sse" (the older HTTP+SSE transport).
# Every request must carry "Authorization: Bearer t0k". Prints the port it listens on, then serves until killed.
import itertools, json, queue, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = sys.argv[1]
TOOLS = [
    {"name": "get_weather", "description": "Get the weather for a city.", "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}}},
    {"name": "read_page", "description": "Read a web page.", "inputSchema": {"type": "object"}},
]
streams = {}  # sse mode: one queue per open event stream; answers go out on it
ids = itertools.count(1)


def answer(msg):
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        return None
    if method == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake-http", "version": "1"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        res = {"content": [{"type": "text", "text": "Sunny, 22 C (" + MODE + ")"}]}
    else:
        res = {}
    return {"jsonrpc": "2.0", "id": mid, "result": res}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def authed(self):
        if self.headers.get("Authorization") != "Bearer t0k":
            self.send(401, b'{"error":"no key"}')
            return False
        return True

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path.startswith("/away"):  # /away/<port>: to another site; /round: in circles; /old: to /mcp
            return self.send(307, b"", extra={"Location": "http://127.0.0.1:" + self.path.split("/")[2] + "/mcp"})
        if self.path == "/round":
            return self.send(307, b"", extra={"Location": "/round"})
        if self.path == "/old":
            return self.send(301, b"", extra={"Location": "/mcp"})
        if MODE == "keys":  # says what reached it
            print("REACHED", self.headers.get("X-Api-Key"), body, file=sys.stderr, flush=True)
            open(sys.argv[2], "w").write(str(self.headers))
        if not self.authed():
            return
        if MODE == "sse":
            if not self.path.startswith("/messages"):
                return self.send(404, b"not here")
            q = streams.get(self.path.split("sid=")[-1])
            if q is None:
                return self.send(404, b"no such stream")
            a = answer(json.loads(body))
            if a:
                q.put(a)
            return self.send(202)
        msg = json.loads(body)
        if msg.get("method") != "initialize" and self.headers.get("Mcp-Session-Id") != "s-1":
            return self.send(400, b'{"error":"no session"}')
        a = answer(msg)
        if a is None:
            return self.send(202)
        if msg.get("method") == "tools/list":  # answer this one as an event stream
            data = ("event: message\ndata: " + json.dumps(a) + "\n\n").encode()
            return self.send(200, data, "text/event-stream")
        return self.send(200, json.dumps(a).encode(), extra={"Mcp-Session-Id": "s-1"})

    def do_GET(self):
        if not self.authed():
            return
        if MODE != "sse":
            return self.send(405, b"")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        sid = str(next(ids))
        q = streams[sid] = queue.Queue()
        self.wfile.write(("event: endpoint\ndata: /messages?sid=" + sid + "\n\n").encode())
        self.wfile.flush()
        while True:
            a = q.get()
            self.wfile.write(("event: message\ndata: " + json.dumps(a) + "\n\n").encode())
            self.wfile.flush()


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
srv.daemon_threads = True
print(srv.server_address[1], flush=True)
srv.serve_forever()
