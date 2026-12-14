#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The HTTP-1 client of the Android app against TS 33.180 clause 6.1, as tls_conformance.py does for the Linux client.

usage: tls_conformance_android.py --lab <lab directory> --project <project> --serial <adb serial> --address <address of the app>
           --bundle <provisioning directory> --capture <pcap> --verdicts <results>/secc-<yyyymmdd-hhmmss>

A debug build of the app is installed on the device, which is on the lab's network. --bundle is the directory put into
files/provisioning (bundle.json with "endpoints", ca.crt, client.crt, client.key); --capture holds ClientHellos of the app
to the lab's servers. Per certificate the app is stopped, set up anew with the address of --server (the IdMS, which has a trust
of its own in the app, or the HTTP proxy) replaced by that of tls_hostile_server.py, and started. The app's data of the lab is of no further use afterwards.
Android sends a server name indication only for a host name with a dot (RFC 6066 section 3: "fully qualified"): for that check,
capture the app with a bundle that names the servers by such a name (idms.mcx.test; the lab's certificates carry it).

Specifications: TS 33.180 V19.4.0, TS 33.210 V19.3.0, TS 33.310 V19.5.0 (Rel-19).
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from tls_conformance import CASES, CERTIFICATES, judge_hellos, make_certificates  # noqa: E402
from tls_profile_check import TOOLS  # noqa: E402
from verdicts import Verdicts  # noqa: E402

PACKAGE = 'org.openmcx.client'
WAIT_SECONDS = 25
ATTEMPTS = 3


# ------------------------------------------------------------------------------
def main():
    """Judge the app and write its verdicts."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--lab', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--serial', required=True)
    parser.add_argument('--address', required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--capture', type=Path, required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    parser.add_argument('--server', choices=('idms', 'http-proxy'), default='idms')
    parser.add_argument('--restart-sip-core', action='store_true',
                        help='before each start: the app registers before it signs in, and the emulator\'s card answers only the S-CSCF\'s first challenge')
    args = parser.parse_args()
    out = Verdicts(args.verdicts, args.verdicts.name, 'openmcs-client (Android)', 'Client')
    judge_hellos(out, args.capture, args.address)

    def run(*command, check=True):
        return subprocess.run(list(map(str, command)), check=check, capture_output=True, text=True).stdout

    def shell(text):
        return run('adb', '-s', args.serial, 'shell', text, check=False)

    work = Path(tempfile.mkdtemp(prefix='hostile-', dir=args.lab))
    crl = work / 'crl'
    crl.mkdir()
    certificates = work / 'certificates'
    certificates.mkdir()
    tls = args.lab / 'generated/tls'
    cases = make_certificates(certificates, tls, crl, args.server)
    # The CRL the good certificates name: of the lab's CA, with nothing of theirs in it.
    shutil.copyfile(crl / 'hostile.crl', crl / 'lab.crl')
    for path in (work, crl, certificates):
        path.chmod(0o755)
    (crl / 'lab.crl').chmod(0o644)
    network = run('docker', 'inspect', '-f', '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}}{{end}}', f'{args.project}-idms-1').strip()
    names = {'crl': f'{args.project}-crl-server', 'hostile': f'{args.project}-hostile'}

    def start(name, *command):
        run('docker', 'rm', '-f', name, check=False)
        run('docker', 'run', '-d', '--name', name, '--network', network, '-v', f'{work}:/w:ro', '-v', f'{HERE}/tls_hostile_server.py:/server.py:ro',
            TOOLS, 'python3', *command)  # fmt: skip
        return run('docker', 'inspect', '-f', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}', name).strip()

    def attempt(bundle, hostile_name):
        """The connections the app makes to the hostile server after a start with [bundle]."""
        shell(f'am force-stop {PACKAGE}; rm -rf /data/local/tmp/mcx')
        run('adb', '-s', args.serial, 'push', bundle, '/data/local/tmp/mcx')
        shell(f'chmod -R a+rX /data/local/tmp/mcx; run-as {PACKAGE} sh -c "rm -rf files/provisioning; cp -r /data/local/tmp/mcx files/provisioning"')
        if args.restart_sip_core:
            core = f'{args.project}-sip-core-1'
            run('docker', 'restart', core)
            while run('docker', 'inspect', '-f', '{{.State.Health.Status}}', core).strip() != 'healthy':
                time.sleep(1)
            # An unanswered challenge of the app's last run restarts the emulator's radio: until it has been up for 14 s.
            radio, since = None, time.monotonic()
            while time.monotonic() < since + 14:
                time.sleep(1)
                if (now := shell('pidof android.hardware.radio-service.ranchu').strip()) != radio or not now:
                    radio, since = now, time.monotonic()
        shell(f'rm -rf /data/local/tmp/mcx; am start -W -n {PACKAGE}/.app.MainActivity')
        deadline = time.monotonic() + WAIT_SECONDS
        while time.monotonic() < deadline:
            time.sleep(1)
            lines = run('docker', 'logs', hostile_name, check=False).splitlines()
            if tries := [json.loads(line) for line in lines if line.startswith('{')]:
                return tries
        return []

    try:
        crl_address = start(names['crl'], '-u', '-m', 'http.server', '8080', '--directory', '/w/crl')
        for short, (what, accept) in cases.items():
            (certificates / 'order.txt').write_text(short)
            hostile = start(names['hostile'], '/server.py', '/w/certificates', '8443', '1000')
            bundle = work / 'bundle'
            shutil.rmtree(bundle, ignore_errors=True)
            shutil.copytree(args.bundle, bundle)
            settings = json.loads((bundle / 'bundle.json').read_text())
            settings['endpoints'] |= {f'{args.server}:8443': f'{hostile}:8443', 'crl:8080': f'{crl_address}:8080'}
            (bundle / 'bundle.json').write_text(json.dumps(settings))
            for _ in range(ATTEMPTS):
                tries = attempt(bundle, names['hostile'])
                if tries:
                    break
            accepted = [t['accepted'] for t in tries]
            errors = '; '.join(sorted({t['error'][:90] for t in tries if t['error']}))
            out.check('SEC.T4', f'certificate of {args.server}', f'{args.server}, {what}: {"accepted" if accept else "refused"}', CERTIFICATES,
                      all(a == accept for a in accepted) if tries else 'unchecked', 'accepted' if accept else 'refused',
                      f'accepted {sum(accepted)} of {len(accepted)} times', errors)  # fmt: skip
            print(short, accepted, errors, flush=True)
    finally:
        shell(f'am force-stop {PACKAGE}')
        for name in names.values():
            run('docker', 'rm', '-f', name, check=False)
        shutil.rmtree(work, ignore_errors=True)
    print(out.write(CASES), out.directory)
    return any(c['result'] == 'fail' for s in out.cases.values() for cs in s.values() for c in cs)


if __name__ == '__main__':
    sys.exit(main())
