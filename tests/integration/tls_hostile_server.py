#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""An HTTPS server that shows one certificate after another, to see which of them a client accepts.

usage: tls_hostile_server.py <directory> <port> <connections per certificate>

The directory holds <name>.pem (certificate, chain and key) per case and order.txt, their names in order. Every accepted
connection is served with the certificate in turn; a JSON line per connection on stdout says whether the client sent
application data, which it does only after it has accepted the certificate. Nothing is answered. "done" is the last line.
"""

import json
import socket
import ssl
import sys
from pathlib import Path


# ------------------------------------------------------------------------------
def main():
    """Serve the cases in turn."""
    directory, port, times = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    listener = socket.create_server(('0.0.0.0', port))
    for name in (directory / 'order.txt').read_text().split():
        for _ in range(times):
            connection, _ = listener.accept()
            connection.settimeout(5)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.set_ciphers('DEFAULT@SECLEVEL=0')
            context.load_cert_chain(directory / f'{name}.pem')
            data, error = b'', ''
            try:
                with context.wrap_socket(connection, server_side=True) as tls:
                    data = tls.recv(4096)
            except (ssl.SSLError, OSError) as failure:
                error = str(failure)
            print(json.dumps(dict(case=name, accepted=bool(data), error=error)), flush=True)
    print('"done"', flush=True)


if __name__ == '__main__':
    main()
