# listener.py
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs, unquote_plus
import time

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        print(f"[{now}] PATH={parsed.path} QUERY={parsed.query}")
        with open('leaks.txt','a') as f:
            f.write(f"[{now}] PATH={parsed.path} QUERY={parsed.query}\n")
        # respond with tiny gif
        self.send_response(200)
        self.send_header('Content-Type','image/gif')
        self.end_headers()
        self.wfile.write(b'GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00')

HTTPServer(('', 8000), Handler).serve_forever()
