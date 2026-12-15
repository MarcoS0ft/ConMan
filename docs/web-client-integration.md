# Integrate the ConMan browser client

The release includes a web client archive and a matching gateway RPM. Serve the
contents of conman-web/ at the HTTPS origin configured as external_origin in
the gateway. The archive's BUILD-ID must match the build_id in
/usr/lib/conman-gateway/release/private/public-manifest.json. Deploy both
artifacts from the same release output.

The browser sends API requests and its WebSocket connection to the same origin
under `/api/v1/`. Route those requests to the gateway and serve all other paths
from the extracted archive. Preserve the original Host and Origin headers,
allow WebSocket upgrades, and keep gateway port 39080 private on loopback.

Example Caddy configuration:

    connections.example.com {
        @gateway path /api/v1/*
        handle @gateway {
            reverse_proxy 127.0.0.1:39080
        }

        handle {
            root * /srv/conman-web
            header Cache-Control no-cache
            header X-Content-Type-Options nosniff
            header Referrer-Policy no-referrer
            header X-Frame-Options DENY
            header Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' wss://connections.example.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            encode gzip
            file_server
        }
    }

Extract the archive so /srv/conman-web/index.html and
/srv/conman-web/assets/ exist, then set the Caddy root to /srv/conman-web.
The HTTPS certificate must be trusted by the browser. external_origin must
exactly match the public scheme, hostname, and optional port, without a path or
trailing slash. If you change the hostname or port, update the `wss://` address
in the content security policy to match.

Another HTTPS server can host the client if it serves the exact asset paths,
returns application/wasm for .wasm, applies the content security policy above,
and proxies /api/v1/, including WebSockets, to the gateway while preserving
Host and Origin. The archive includes the ConMan project licenses and the
bundled font notices.
