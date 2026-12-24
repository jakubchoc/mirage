"""A tiny shop with one simulated hole — the lab target for the second-look check.

No database and no real data: `/api/orders` only behaves like a query that pastes its
`id` in (an unbalanced quote answers with database error text, a balanced one with every
order). Binds 127.0.0.1. Run: python shop.py"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

PORT = 18099
ORDERS = {"1": "order 1: 2x coffee (alice)", "2": "order 2: 1x laptop (bob, card ****4242)"}
reached = []          # every path that actually arrived at the app


class Shop(BaseHTTPRequestHandler):
    def do_GET(self):
        reached.append(self.path)
        parts = urlsplit(self.path)
        # like many real routers: ignores case, a trailing slash and %-encoding
        route = unquote(parts.path).lower().rstrip("/") or "/"
        status, kind = 200, "text/plain"
        if route == "/":
            kind = "text/html"                    # links, so a crawler finds what a person would
            body = ('<html><body><h1>Shop</h1><a href="/products">Products</a> '
                    '<a href="/search?q=coffee">Search</a> <a href="/api/orders?id=1">My order</a>'
                    '<script src="/static/app.js"></script></body></html>')
        elif route == "/products":
            body = "products: coffee, laptop"
        elif route == "/static/app.js":
            body = "console.log('shop')"
        elif route == "/search":                  # repeats what it was asked — as many search pages do
            body = "no results for " + parse_qs(parts.query).get("q", [""])[0]
        elif route == "/api/orders":
            wanted = parse_qs(parts.query).get("id", [""])[0]
            if wanted.count("'") % 2:              # THE HOLE: the id is pasted into a query...
                status = 500                      # ...so an unbalanced quote breaks it, loudly
                body = ("Traceback (most recent call last):\n  File \"/srv/shop/orders.py\", line 31, in get\n"
                        "sqlite3.OperationalError: unrecognized token: \"'\"")
            elif "'" in wanted:                   # ...and a balanced one returns everybody's orders
                body = " | ".join(ORDERS.values())
            else:
                body = ORDERS.get(wanted, "no such order")
        else:
            status, body = 404, "not found"
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def serve():
    ThreadingHTTPServer(("127.0.0.1", PORT), Shop).serve_forever()


if __name__ == "__main__":
    print(f"shop on http://127.0.0.1:{PORT}")
    serve()
