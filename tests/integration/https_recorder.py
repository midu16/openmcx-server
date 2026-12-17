#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Records the HTTPS requests of a lab: a relay that takes a server's name and forwards to the real one.

usage: https_recorder.py insert <compose.json> <server>...    before the lab starts: <server> becomes the relay, the real
                                                              server is <server>-real
       https_recorder.py serve <server> <log file> [<port>...]   in the relay's container (port 8443, and the given ones)

Each line of artifacts/https-<server>.jsonl is one exchange: time, client address, port, TLS version and cipher, method,
path, headers, body, status, response headers and body (base64 bodies). The http-proxy relay also relays its listener for
trusted entities (port 9443, TS 24.482 annex A.2.2.3). It has the lab's tokens and passwords: test values,
kept in the lab's folder only.

While the file artifacts/alter-state-<server> exists, the relay changes the state of every redirection (Location) it
returns, as a forged authentication response would have it (TS 33.180 table B.4.2.3-1); while artifacts/spoil-key-<server> exists, it changes the last octet of
every key message of a GKTP document (its signature, TS 33.180 annex E.1.2); while artifacts/spoil-id-token-<server> exists, the
first character of the signature of every ID token it returns (TS 24.482 clause 6.2.1 step 1 of the Token Response). The log
has the changed answer.

Specifications: none; used for TS 33.180 annexes B and D (kms_idms_client_conformance.py).
"""

import base64
import http.client
import json
import re
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOP = {'connection', 'keep-alive', 'transfer-encoding', 'te', 'upgrade', 'host', 'content-length'}
# The ports a relay serves besides 8443: the HTTP proxy's listener for trusted entities.
PORTS = {'http-proxy': ['9443']}


# ------------------------------------------------------------------------------
def insert(compose_path, servers):
    """Puts the relays into the compose file."""
    path = Path(compose_path).resolve()
    compose = json.loads(path.read_text())
    services = compose['services']
    for name in servers:
        real = services.pop(name)
        services[name + '-real'] = real
        # Its health check asks for its name, which is the relay's now.
        real['extra_hosts'] = {name: '127.0.0.1'}
        tls = path.parent / 'generated/tls'
        services[name] = dict(
            image=services['client-a']['image'], entrypoint=['python3', '/recorder.py', 'serve', name, f'/artifacts/https-{name}.jsonl', *PORTS.get(name, [])],
            networks={n: None for n in real.get('networks', {'mcx': None})}, init=True,
            depends_on={name + '-real': dict(condition='service_healthy')},
            healthcheck=dict(test=['CMD', 'python3', '-c', 'import socket; socket.create_connection(("127.0.0.1", 8443), 2)'], interval='2s', timeout='3s', retries=30),
            volumes=[f'{Path(__file__).resolve()}:/recorder.py:ro', f'{path.parent}/artifacts:/artifacts', f'{tls}/{name}.crt:/tls.crt:ro', f'{tls}/{name}.key:/tls.key:ro'],
        )  # fmt: skip
    path.write_text(json.dumps(compose, indent=1))


# ------------------------------------------------------------------------------
def serve(name, log, *ports):
    """Relays https://<name>:8443 (and the other ports) to the same port of <name>-real and writes the log."""
    lock = threading.Lock()
    outside = ssl.create_default_context()
    outside.check_hostname, outside.verify_mode = False, ssl.CERT_NONE

    class Relay(BaseHTTPRequestHandler):
        """One client connection."""

        protocol_version = 'HTTP/1.1'

        # ------------------------------------------------------------------------------
        def relay(self):
            """Forwards one request and records the exchange."""
            if 'chunked' in self.headers.get('Transfer-Encoding', ''):
                body = b''
                while size := int(self.rfile.readline().split(b';')[0], 16):
                    body += self.rfile.read(size)
                    self.rfile.readline()
                self.rfile.readline()
            else:
                body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
            port = self.server.server_address[1]
            link = http.client.HTTPSConnection(f'{name}-real', port, context=outside, timeout=60)
            link.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            link.putheader('Host', self.headers.get('Host', f'{name}:8443'))
            for key, value in self.headers.items():
                if key.lower() not in HOP:
                    link.putheader(key, value)
            link.putheader('Content-Length', str(len(body)))
            link.endheaders(body)
            answer = link.getresponse()
            content = answer.read()
            fields = answer.getheaders()
            if (Path(log).parent / f'alter-state-{name}').exists():
                fields = [(k, v.replace('state=', 'state=forged', 1) if k.lower() == 'location' else v) for k, v in fields]
            if (Path(log).parent / f'spoil-key-{name}').exists() and '/gktp' in self.path:
                content = re.sub(rb'([0-9A-Fa-f]{400,})', lambda m: m[0][:-2] + (b'00' if m[0][-2:] != b'00' else b'01'), content)
            if (Path(log).parent / f'spoil-id-token-{name}').exists() and b'"id_token"' in content:
                # The ID token's signature with its first character changed (a forged token, OpenID Connect Core 1.0 3.1.3.7).
                content = re.sub(rb'("id_token":"[^".]+\.[^".]+\.)(.)', lambda m: m[1] + (b'A' if m[2] != b'A' else b'B'), content)
            entry = dict(time=time.time(), client=self.client_address[0], port=port, tls=self.connection.version(), cipher=self.connection.cipher()[0],
                         method=self.command, path=self.path, headers=[[k.lower(), v] for k, v in self.headers.items()],
                         body=base64.b64encode(body).decode(), status=answer.status, answer_headers=[[k.lower(), v] for k, v in fields],
                         answer=base64.b64encode(content).decode())  # fmt: skip
            with lock, open(log, 'a') as out:
                out.write(json.dumps(entry) + '\n')
            self.send_response(answer.status)
            for key, value in fields:
                if key.lower() not in HOP:
                    self.send_header(key, value)
            if answer.status not in (204, 304):
                self.send_header('Content-Length', str(len(content)))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(content)
            link.close()

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_PROPFIND = relay

        def log_message(self, *_):
            """No access log."""

    inside = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    inside.load_cert_chain('/tls.crt', '/tls.key')
    servers = []
    for port in (8443, *map(int, ports)):
        server = ThreadingHTTPServer(('0.0.0.0', port), Relay)
        server.socket = inside.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        servers.append(server)
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    servers[0].serve_forever()


if __name__ == '__main__':
    if sys.argv[1] == 'insert':
        insert(sys.argv[2], sys.argv[3:])
    else:
        serve(*sys.argv[2:])
