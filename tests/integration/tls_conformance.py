#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The HTTP-1 interface of a running lab against TS 33.180 clause 6.1: TLS profile and certificate profile.

usage: tls_conformance.py --compose <compose.json> --project <project> --verdicts <results>/sec-<yyyymmdd-hhmmss>

It changes the lab, which is of no further use afterwards.
  - Servers (IdMS, KMS, HTTP proxy, and the GMS and CMS behind it): which handshakes of TS 33.210 clause 6.2 they take and
    refuse, and the certificates they show against TS 33.310 clauses 6.1.1, 6.1.3a and 6.1.4a.
  - Linux client: its ClientHellos against TS 33.210 clause 6.2; then a server in the place of the IdMS shows it one
    certificate after another (tls_hostile_server.py), good ones and ones outside the profile: "TLS entities shall check
    compliance of certificates with the NDS/AF profiles and shall only accept compliant certificates" (clause 6.1).
Verdicts of the servers go to <verdicts>, those of the client to the same with the prefix "secc-".

Specifications: TS 33.180 V19.4.0, TS 33.210 V19.3.0, TS 33.310 V19.5.0 (Rel-19); RFC 5280, RFC 5246, RFC 8446.
"""

import argparse
import datetime
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mikey_conformance import names  # noqa: E402
from tls_profile_check import GROUPS, SCSV, TLS12, TLS13, TOOLS, containers, in_namespace  # noqa: E402
from verdicts import Verdicts  # noqa: E402

CASES = {'SEC.T1': 'TLS profile of the HTTP-1 servers', 'SEC.T2': 'Certificates of the HTTP-1 servers',
         'SEC.T3': 'TLS profile of the HTTP-1 client', 'SEC.T4': 'Certificates the HTTP-1 client accepts'}  # fmt: skip
PROFILE, CERTIFICATES = names('6.1.2/p1'), names('6.1.1/p2')
SERVERS = ['idms', 'kms', 'http-proxy', 'gms', 'cms']
WEAK = ':@SECLEVEL=0'
# name, s_client options, whether the handshake shall succeed (the lab's certificates are RSA ones)
HANDSHAKES = [
    ('TLS 1.2, ECDHE-RSA-AES128-GCM-SHA256', ['-tls1_2', '-cipher', 'ECDHE-RSA-AES128-GCM-SHA256'], True),
    ('TLS 1.2, ECDHE-RSA-AES256-GCM-SHA384', ['-tls1_2', '-cipher', 'ECDHE-RSA-AES256-GCM-SHA384'], True),
    ('TLS 1.3, TLS_AES_128_GCM_SHA256', ['-tls1_3', '-ciphersuites', 'TLS_AES_128_GCM_SHA256'], True),
    ('TLS 1.2 with P-256 only', ['-tls1_2', '-groups', 'P-256'], True),
    ('TLS 1.2 with P-384 only', ['-tls1_2', '-groups', 'P-384'], True),
    ('TLS 1.3 with P-256 only', ['-tls1_3', '-groups', 'P-256'], True),
    ('TLS 1.2 with rsa_pss_rsae_sha256 only', ['-tls1_2', '-sigalgs', 'rsa_pss_rsae_sha256'], True),
    ('TLS 1.0', ['-tls1', '-cipher', 'ALL' + WEAK], False),
    ('TLS 1.1', ['-tls1_1', '-cipher', 'ALL' + WEAK], False),
    ('TLS 1.2 with RSA key exchange', ['-tls1_2', '-cipher', 'kRSA' + WEAK], False),
    ('TLS 1.2 with CBC', ['-tls1_2', '-cipher', 'ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA' + WEAK], False),
    ('TLS 1.2 with DHE', ['-tls1_2', '-cipher', 'DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384' + WEAK], False),
    ('TLS 1.2 with a P-224 group only', ['-tls1_2', '-groups', 'P-224', '-cipher', 'ECDHE' + WEAK], False),
    ('TLS 1.2 with SHA-1 signatures only', ['-tls1_2', '-sigalgs', 'RSA+SHA1', '-cipher', 'ECDHE' + WEAK], False),
    ('TLS 1.3 with ffdhe2048 only', ['-tls1_3', '-groups', 'ffdhe2048'], False),
]  # fmt: skip


# ------------------------------------------------------------------------------
def s_client(cid, target, options, name):
    """The output of one openssl s_client handshake from a container's network namespace."""
    command = ['timeout', '6', 'openssl', 's_client', '-connect', target, '-servername', name, '-showcerts', *options]
    return in_namespace(cid, command, timeout=40).stdout


# ------------------------------------------------------------------------------
def weak_server_takes(tls, network):
    """The HANDSHAKES that a server with everything allowed takes: without it a refusal could be s_client's own."""
    name = 'tls-conformance-control'
    command = 'openssl dhparam -dsaparam -out /tmp/dh.pem 2048 2>/dev/null; exec openssl s_server -accept 8443 -quiet -cert /tls/idms.crt ' \
              '-key /tls/idms.key -dhparam /tmp/dh.pem -cipher ALL:@SECLEVEL=0 -groups P-256:P-384:P-224:ffdhe2048 -min_protocol TLSv1'
    subprocess.run(['docker', 'run', '-d', '--name', name, '--user', '0', '--network', network, '-v', f'{tls}:/tls:ro', TOOLS, 'sh', '-c', command],
                   check=True, capture_output=True)  # fmt: skip
    try:
        time.sleep(6)
        cid = subprocess.run(['docker', 'inspect', '-f', '{{.Id}}', name], capture_output=True, text=True, check=True).stdout.strip()
        return {case for case, options, _ in HANDSHAKES if shaken(s_client(cid, '127.0.0.1:8443', options, 'idms'))}
    finally:
        subprocess.run(['docker', 'rm', '-f', name], capture_output=True)


# ------------------------------------------------------------------------------
def shaken(text):
    """Whether s_client's output shows a completed handshake."""
    return 'New, TLSv1' in text and 'Cipher is (NONE)' not in text


# ------------------------------------------------------------------------------
def judge_servers(out, found, control):
    """The handshakes and certificates of the servers."""
    for service in (s for s in SERVERS if s in found):
        cid, address = found[service]
        target = f'{address}:8443'
        for name, options, wanted in HANDSHAKES:
            text = s_client(cid, target, options, service)
            done = shaken(text)
            out.check('SEC.T1', service, f'{service}: {name}', PROFILE, done == wanted if name in control else 'unchecked',
                      'accepted' if wanted else 'refused', 'accepted' if done else 'refused',
                      '' if name in control else 'not even the control server takes this handshake')
        text = s_client(cid, target, ['-tls1_2'], service)
        for name, sign in (('extended master secret (RFC 7627)', 'Extended master secret: yes'),
                           ('secure renegotiation (RFC 5746)', 'Secure Renegotiation IS supported'),
                           ('no compression', 'Compression: NONE')):
            out.check('SEC.T1', service, f'{service}: {name}', PROFILE, sign in text, sign, sign if sign in text else 'absent')
        shown = [x509.load_pem_x509_certificate(('-----BEGIN CERTIFICATE-----' + part.split('-----END')[0] + '-----END CERTIFICATE-----').encode())
                 for part in text.split('-----BEGIN CERTIFICATE-----')[1:]]
        yield service, shown


# ------------------------------------------------------------------------------
def extension(certificate, kind):
    """An extension of a certificate, or None."""
    try:
        return certificate.extensions.get_extension_for_class(kind)
    except x509.ExtensionNotFound:
        return None


# ------------------------------------------------------------------------------
def judge_certificate(out, service, certificate, ca):
    """TS 33.310 clauses 6.1.1 and 6.1.3a for a server's certificate, 6.1.1 and 6.1.4a for its CA's."""
    def check(name, good, want, got='', result=None, note=''):
        out.check('SEC.T2', service, f'{service}: {name}', CERTIFICATES, result or bool(good), want, got or good, note)

    for label, c in (('certificate', certificate), ('CA certificate', ca)):
        key = c.public_key()
        check(f'{label}: version 3', c.version == x509.Version.v3, 'v3', c.version)
        check(f'{label}: hash SHA-256 or better', c.signature_hash_algorithm.name in ('sha256', 'sha384', 'sha512'), 'sha256', c.signature_hash_algorithm.name)
        if isinstance(key, rsa.RSAPublicKey):
            check(f'{label}: RSA key of at least 2048 bits, exponent of at least 65537', key.key_size >= 2048 and key.public_numbers().e >= 65537, 2048, key.key_size)
        else:
            check(f'{label}: elliptic curve of at least 256 bits', key.key_size >= 256, 256, key.key_size)
        oids = {a.oid for a in c.subject}
        form = {NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME} <= oids or {NameOID.COMMON_NAME, NameOID.DOMAIN_COMPONENT} <= oids
        check(f'{label}: subject name O, CN or cn, dc', form, 'O=..., CN=... or cn=..., dc=...', c.subject.rfc4514_string(), None if form else 'remark',
              'the test certificates of the lab; in a deployment they are the operator\'s')
        optional = [e.oid._name for e in c.extensions if e.critical and not isinstance(e.value, (x509.KeyUsage, x509.BasicConstraints))]
        check(f'{label}: no other extension is critical', not optional, 'none', optional or 'none')
    strength = {1024: 80, 2048: 112, 3072: 128, 4096: 140}
    bits = lambda k: strength.get(k.key_size, 0) if isinstance(k, rsa.RSAPublicKey) else k.key_size // 2  # noqa: E731
    check('the CA\'s key is at least as strong', bits(ca.public_key()) >= bits(certificate.public_key()), bits(certificate.public_key()), bits(ca.public_key()))
    check('issuer name is the subject name of the CA certificate', certificate.issuer == ca.subject, ca.subject.rfc4514_string(), certificate.issuer.rfc4514_string())
    usage, purposes, point = extension(certificate, x509.KeyUsage), extension(certificate, x509.ExtendedKeyUsage), extension(certificate, x509.CRLDistributionPoints)
    check('key usage critical with digitalSignature', usage and usage.critical and usage.value.digital_signature, 'critical, digitalSignature')
    check('extended key usage, when present, has serverAuth', not purposes or EKU.SERVER_AUTH in purposes.value, 'serverAuth')
    check('CRL distribution point, not critical', point and not point.critical, 'present')
    usage, basic = extension(ca, x509.KeyUsage), extension(ca, x509.BasicConstraints)
    check('CA: key usage critical with keyCertSign and cRLSign', usage and usage.critical and usage.value.key_cert_sign and usage.value.crl_sign, 'both')
    check('CA: basic constraints critical, CA, path length 0', basic and basic.critical and basic.value.ca and basic.value.path_length == 0, 'CA, 0')


# ------------------------------------------------------------------------------
def judge_hellos(out, pcap, client):
    """The client's ClientHellos."""
    names = ['ip.src', 'tls.handshake.ciphersuite', 'tls.handshake.extensions_supported_group', 'tls.handshake.extensions.supported_version',
             'tls.handshake.sig_hash_alg', 'tls.handshake.comp_method', 'tls.handshake.extension.type', 'tls.extension.psk_ke_mode',
             'tls.handshake.extensions_server_name']  # fmt: skip
    run = subprocess.run(['tshark', '-r', str(pcap), '-Y', f'tls.handshake.type == 1 && ip.src == {client}', '-T', 'fields', '-E', 'separator=|',
                          *[x for n in names for x in ('-e', n)]], capture_output=True, text=True)  # fmt: skip
    hellos = []
    for line in run.stdout.splitlines():
        fields = line.split('|')
        number = lambda i: {int(v, 0) for v in fields[i].split(',') if v}  # noqa: B023, E731
        hellos.append(dict(suites=number(1), groups=number(2), versions=number(3), signatures=number(4), compression=number(5),
                           extensions=number(6), psk=number(7), name=fields[8]))  # fmt: skip
    print(len(hellos), 'ClientHellos of the client:', dict(Counter(h['name'] for h in hellos)))

    def every(name, test, want, show):
        bad = [show(h) for h in hellos if not test(h)]
        out.check('SEC.T3', 'ClientHello', name, PROFILE, not bad if hellos else 'unchecked', want, bad[0] if bad else f'{len(hellos)} ClientHellos')

    hexes = lambda values: sorted(map(hex, values))  # noqa: E731
    every('TLS 1.2 and TLS 1.3 only', lambda h: h['versions'] == {0x0303, 0x0304}, '0x303, 0x304', lambda h: hexes(h['versions']))
    every('the mandatory ECDHE AES-128-GCM suites, for ECDSA and RSA', lambda h: {0xC02B, 0xC02F} <= h['suites'], 'both', lambda h: hexes(h['suites']))
    every('TLS_AES_128_GCM_SHA256', lambda h: 0x1301 in h['suites'], 'offered', lambda h: hexes(h['suites']))
    every('no suite without AEAD and forward secrecy, no integrity-only or PSK suite', lambda h: h['suites'] <= TLS12 | TLS13 | SCSV, 'none',
          lambda h: hexes(h['suites'] - TLS12 - TLS13 - SCSV))
    every('P-256 offered', lambda h: 0x17 in h['groups'], 'offered', lambda h: hexes(h['groups']))
    every('no finite field group, no curve below 256 bits', lambda h: h['groups'] <= GROUPS, 'none', lambda h: hexes(h['groups'] - GROUPS))
    every('ecdsa, rsa_pss_rsae and rsa_pkcs1 with SHA-256', lambda h: {0x0403, 0x0804, 0x0401} <= h['signatures'], 'all three', lambda h: hexes(h['signatures']))
    weak = lambda h: {s for s in h['signatures'] if s >> 8 in (1, 2)}  # noqa: E731
    every('no MD5 or SHA-1 signature', lambda h: not weak(h), 'none', lambda h: hexes(weak(h)))
    every('null compression only', lambda h: h['compression'] == {0}, '0', lambda h: h['compression'])
    every('server name indication', lambda h: h['name'], 'present', lambda h: 'absent')
    every('extended master secret', lambda h: 23 in h['extensions'], 'present', lambda h: sorted(h['extensions']))
    every('secure renegotiation', lambda h: 0xFF01 in h['extensions'] or 0xFF in h['suites'], 'present', lambda h: sorted(h['extensions']))
    every('no truncated HMAC', lambda h: 4 not in h['extensions'], 'absent', lambda h: 'present')
    every('no psk_ke key exchange mode', lambda h: 0 not in h['psk'], 'absent', lambda h: h['psk'])


# ------------------------------------------------------------------------------
def with_sha1(directory, tls):
    """Signs sha1.pem, as write() made it, again with SHA-1."""
    path = directory / 'sha1.pem'
    key = path.read_text()[path.read_text().index('-----BEGIN PRIVATE KEY') :]
    run = lambda *a: subprocess.run(['openssl', *map(str, a)], check=True, capture_output=True)  # noqa: E731
    out = directory / 'sha1.new'
    request = directory / 'sha1.csr'
    run('x509', '-x509toreq', '-copy_extensions', 'copyall', '-in', path, '-signkey', path, '-out', request)
    run('x509', '-req', '-copy_extensions', 'copyall', '-in', request, '-CA', tls / 'ca.crt', '-CAkey', tls / 'ca.key', '-set_serial', '4711',
        '-sha1', '-days', '30', '-out', out)  # fmt: skip
    request.unlink()
    assert x509.load_pem_x509_certificate(out.read_bytes()).signature_hash_algorithm.name == 'sha1'
    path.write_text(out.read_text() + key)
    out.unlink()


# ------------------------------------------------------------------------------
def make_certificates(directory, tls, crl_point, server='idms'):
    """The certificates shown to the client, <name>.pem each: name -> (what it is, whether the client shall accept it)."""
    ca_key = serialization.load_pem_private_key((tls / 'ca.key').read_bytes(), None)
    ca = x509.load_pem_x509_certificate((tls / 'ca.crt').read_bytes())
    key = rsa.generate_private_key(65537, 2048)
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    day = datetime.timedelta(days=1)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'OpenMCS lab'), x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    point = lambda file: x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(f'http://crl:8080/{file}')], None, None, None)])  # noqa: E731
    usage = lambda signature, sign=False: x509.KeyUsage(signature, False, not signature, False, False, sign, sign, False, False)  # noqa: E731

    def write(case, k=key, issuer=ca, issuer_key=ca_key, host=server, serial=None, until=30 * day, crl='lab.crl', signature=True,
              purpose=EKU.SERVER_AUTH, digest=None, extra=None, chain=()):  # fmt: skip
        builder = (x509.CertificateBuilder().subject_name(name(host)).issuer_name(issuer.subject).public_key(k.public_key())
                   .serial_number(serial or x509.random_serial_number()).not_valid_before(now - 10 * day).not_valid_after(now + until)
                   .add_extension(usage(signature), True).add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
                   .add_extension(x509.ExtendedKeyUsage([purpose]), False))  # fmt: skip
        if crl:
            builder = builder.add_extension(point(crl), False)
        if extra:
            builder = builder.add_extension(*extra)
        certificate = builder.sign(issuer_key, digest or hashes.SHA256())
        pem = b''.join(c.public_bytes(serialization.Encoding.PEM) for c in (certificate, *chain))
        pem += k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        (directory / f'{case}.pem').write_bytes(pem)
        return certificate

    other_key = rsa.generate_private_key(65537, 3072)
    other = (x509.CertificateBuilder().subject_name(ca.subject).issuer_name(ca.subject).public_key(other_key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - day).not_valid_after(now + 30 * day)
             .add_extension(usage(False, True), True).add_extension(x509.BasicConstraints(True, 0), True).sign(other_key, hashes.SHA256()))  # fmt: skip
    revoked_serial = x509.random_serial_number()
    crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now - day).next_update(now + 20 * day)
           .add_extension(x509.CRLNumber(7), False)
           .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(revoked_serial).revocation_date(now - day).build())
           .sign(ca_key, hashes.SHA256()))  # fmt: skip
    (crl_point / 'hostile.crl').write_bytes(crl.public_bytes(serialization.Encoding.DER))
    (crl_point / 'hostile.crl').chmod(0o644)
    cases = {}

    def case(short, what, accept, **how):
        try:
            made = write(short, **how)
        except Exception as error:  # noqa: BLE001 - a certificate this library refuses to make is reported as not tried
            print('not made:', short, error)
            return None
        cases[short] = (what, accept)
        return made

    case('good', 'a certificate in the profile, RSA 2048', True)
    case('good-ecdsa', 'a certificate in the profile, P-256', True, k=ec.generate_private_key(ec.SECP256R1()))
    case('good-p384', 'a certificate in the profile, P-384', True, k=ec.generate_private_key(ec.SECP384R1()))
    case('unknown-ca', 'signed by another CA of the same name', False, issuer=other, issuer_key=other_key)
    case('wrong-name', 'for another server', False, host='kms')
    case('expired', 'expired', False, until=-day)
    case('revoked', 'revoked in the CRL of its distribution point', False, serial=revoked_serial, crl='hostile.crl')
    case('crl-missing', 'whose CRL cannot be had', False, crl='missing.crl')
    case('no-crl-point', 'without a CRL distribution point (6.1.3a: mandatory)', False, crl=None)
    case('no-signature-usage', 'whose key usage lacks digitalSignature (6.1.3a: mandatory)', False, signature=False)
    case('client-purpose', 'whose extended key usage is clientAuth only (6.1.3a)', False, purpose=EKU.CLIENT_AUTH)
    # This library signs nothing with SHA-1: openssl does.
    case('sha1', 'signed with SHA-1 (6.1.1: not supported)', False)
    with_sha1(directory, tls)
    case('rsa1024', 'with an RSA key of 1024 bits (6.1.1: not supported)', False, k=rsa.generate_private_key(65537, 1024))
    case('exponent3', 'with the RSA exponent 3 (6.1.1: at least 65537)', False, k=rsa.generate_private_key(3, 2048))
    case('p224', 'with a P-224 key (6.1.1: not supported)', False, k=ec.generate_private_key(ec.SECP224R1()))
    unknown = x509.UnrecognizedExtension(x509.ObjectIdentifier('1.3.6.1.4.1.99999.1'), b'\x05\x00')
    case('critical-unknown', 'with an unknown critical extension (6.1.1)', False, extra=(unknown, True))
    entity_key = rsa.generate_private_key(65537, 2048)
    entity = write('entity', k=entity_key)
    (directory / 'entity.pem').unlink()
    case('not-a-ca', 'signed by a server certificate, not a CA', False, issuer=entity, issuer_key=entity_key, chain=(entity,))
    case('good-again', 'the good one again', True)
    (directory / 'order.txt').write_text(' '.join(cases))
    for path in directory.iterdir():
        path.chmod(0o644)
    return cases


# ------------------------------------------------------------------------------
def main():
    """Judge the lab and write the verdicts of both sides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--project', required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    run = args.verdicts.name.split('-', 1)[1]
    outs = {
        'server': Verdicts(args.verdicts.parent / f'sec-{run}', f'sec-{run}', 'openmcs-server'),
        'client': Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client'),
    }
    lab = args.compose.resolve().parent
    tls = lab / 'generated/tls'
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    found = containers(args.project)
    ca = x509.load_pem_x509_certificate((tls / 'ca.crt').read_bytes())
    network = subprocess.run(['docker', 'inspect', '-f', '{{range $n, $_ := .NetworkSettings.Networks}}{{$n}}{{end}}', found['client-a'][0]],
                             capture_output=True, text=True, check=True).stdout.strip()  # fmt: skip
    control = weak_server_takes(tls, network)
    for service, shown in judge_servers(outs['server'], found, control):
        judge_certificate(outs['server'], service, shown[0], ca)

    # The client, restarted under a capture.
    config = lab / 'generated/client-a.json'
    settings = json.loads(config.read_text())
    settings['oauth']['sign_in_retry_ms'] = 1000
    config.write_text(json.dumps(settings, indent=2) + '\n')  # in place: the container mounts this file
    cid, address = found['client-a']
    subprocess.run(cli + ['stop', 'client-a'], check=True, capture_output=True)
    pcap = lab / 'tls-client.pcap'
    helpers = []
    try:
        for service in ('idms', 'kms', 'http-proxy'):
            name = f'{args.project}-hello-{service}'
            helpers.append(name)
            out = open(lab / f'tls-client-{service}.pcap', 'wb')  # noqa: SIM115 - closed with the process
            subprocess.Popen(['docker', 'run', '--rm', '--name', name, '--network', f'container:{found[service][0]}', '--cap-drop', 'ALL',
                              '--cap-add', 'NET_RAW', TOOLS, 'tcpdump', '-Z', 'root', '-i', 'eth0', '-U', '-s', '0', '-w', '-', 'tcp port 8443'],
                             stdout=out, stderr=subprocess.DEVNULL, start_new_session=True)  # fmt: skip
        time.sleep(4)
        subprocess.run(cli + ['start', 'client-a'], check=True, capture_output=True)
        time.sleep(25)
    finally:
        for name in helpers:
            subprocess.run(['docker', 'stop', '-t', '2', name], capture_output=True)
    subprocess.run(['mergecap', '-F', 'pcap', '-w', str(pcap), *[str(lab / f'tls-client-{s}.pcap') for s in ('idms', 'kms', 'http-proxy')]], check=True)
    address = containers(args.project)['client-a'][1]
    judge_hellos(outs['client'], pcap, address)

    # The same client before a server in the place of the IdMS.
    directory = lab / 'hostile'
    directory.mkdir(exist_ok=True)
    cases = make_certificates(directory, tls, lab / 'generated/crl-point')
    hostile = f'{args.project}-hostile-idms'
    subprocess.run(cli + ['stop', 'client-a', 'idms'], check=True, capture_output=True)
    subprocess.run(['docker', 'run', '-d', '--name', hostile, '--network', network, '--network-alias', 'idms', '-v', f'{directory}:/certificates:ro',
                    '-v', f'{HERE / "tls_hostile_server.py"}:/server.py:ro', TOOLS, 'python3', '/server.py', '/certificates', '8443', '2'],
                   check=True, capture_output=True)  # fmt: skip
    try:
        subprocess.run(['docker', 'start', cid], check=True, capture_output=True)
        deadline = time.monotonic() + 30 + 8 * 2 * len(cases)
        while time.monotonic() < deadline:
            lines = subprocess.run(['docker', 'logs', hostile], capture_output=True, text=True).stdout.splitlines()
            if '"done"' in lines:
                break
            time.sleep(1)
    finally:
        subprocess.run(['docker', 'rm', '-f', hostile], capture_output=True)
    seen = {}
    for entry in map(json.loads, lines):
        if entry != 'done':
            seen.setdefault(entry['case'], []).append(entry)
    for short, (what, accept) in cases.items():
        tries = seen.get(short, [])
        accepted = [t['accepted'] for t in tries]
        errors = sorted({t['error'][:90] for t in tries if t['error']})
        result = 'unchecked' if not tries else all(a == accept for a in accepted)
        outs['client'].check('SEC.T4', 'server certificate', f'{what}: {"accepted" if accept else "refused"}', CERTIFICATES, result,
                             'accepted' if accept else 'refused', f'accepted {sum(accepted)} of {len(accepted)} times', '; '.join(errors))  # fmt: skip
    for side, out in outs.items():
        print(side, out.write(CASES), out.directory)
    return any(c['result'] == 'fail' for out in outs.values() for s in out.cases.values() for cs in s.values() for c in cs)


if __name__ == '__main__':
    sys.exit(main())
