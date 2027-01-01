"""A web server that sets a cookie at `/set`, and returns the cookies of each request as its page."""

from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        """Answer with the cookies that the browser sent."""
        self.send_response(200)
        if self.path == "/set":
            self.send_header("Set-Cookie", "probe=synthetic; Max-Age=99999")

        self.end_headers()
        self.wfile.write(f"cookies: {self.headers.get('Cookie')}\n".encode())


HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
