#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Speech formats, codec modes and packet times of another vendor's client in a private call (TS 26.179 clause 4.1).

The lab is generated with --private-call --codec-formats: client-b's own speech is configured for mode 8 (23.85 kbit/s)
with discontinuous transmission (media.dtx). codec_probe.py, run in client-a's container, calls client-b as client-a.
The scenario checks that
  - CF-01: an offer without a speech format the server can use is refused with 488 (RFC 3261 section 21.4.26);
  - CF-02: of a list of formats the answer names the AMR-WB one alone, octet-aligned as offered, with the offered
    "mode-set" (RFC 3264 section 6.1, RFC 4867 section 8.3.1);
  - CF-03: client-b's speech comes in that format, 40 ms in a packet as asked, in no mode above the mode-set's 2, its
    pauses as SID frames and gaps (TS 26.193);
  - CF-04: client-b decodes the same speech sent back octet-aligned with 40 ms in a packet: every frame, the pauses as
    comfort noise (TS 26.192), the frames of the packet lost concealed (TS 26.191), its timing and its sound kept.

Specifications: TS 26.179 V19.0.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19), RFC 4867, RFC 3264.
"""

import argparse
import array
import json
import math
import subprocess
import time
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
ROLES = ['client-a', 'client-b']
FRAME = 320  # samples in 20 ms of 16 kHz speech
SID = 9


# ------------------------------------------------------------------------------
def levels(path):
    """The RMS level of each 20 ms of a 16-bit mono WAV file."""
    with wave.open(str(path)) as source:
        samples = array.array('h', source.readframes(source.getnframes()))
    return [
        math.sqrt(sum(value * value for value in samples[at : at + FRAME]) / FRAME)
        for at in range(0, len(samples) - FRAME + 1, FRAME)
    ]


# ------------------------------------------------------------------------------
def correlation(one, other):
    """The highest correlation coefficient of two level curves shifted against each other by up to 5 frames."""
    best = 0.0
    for shift in range(-5, 6):
        pairs = list(zip(one[max(0, shift) :], other[max(0, -shift) :]))
        means = [sum(column) / len(pairs) for column in zip(*pairs)]
        product = sum((a - means[0]) * (b - means[1]) for a, b in pairs)
        spread = math.prod(math.sqrt(sum((pair[side] - means[side]) ** 2 for pair in pairs)) for side in (0, 1))
        best = max(best, product / spread if spread else 0.0)
    return best


# ------------------------------------------------------------------------------
def main():
    """Run the scenario against the lab of --compose; print the result and write
    integration/codec-formats-results.json."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--project', default='openmcx-codec-formats')
    args = parser.parse_args()
    if args.project == 'openmcx':
        parser.error('this scenario requires a separate test project')
    cli = [str(ROOT / '.cache/deps/docker-compose-linux-x86_64'), '-p', args.project, '-f', str(args.compose.resolve())]
    compose = json.loads(args.compose.read_text())
    services = compose.get('services', {})
    tls = '--disable-tls' not in ' '.join(str(part) for part in services.get('client-a', {}).get('command', []))
    generated = args.compose.resolve().parent / 'generated'
    ids = {role: json.loads((generated / f'{role}.json').read_text())['mcptt']['user_id'] for role in ROLES}
    checks, observations = [], {}
    result = dict(scenario='codec-formats', passed=False, checks=checks, observations=observations)

    # ------------------------------------------------------------------------------
    def status(role):
        """The status.json of a lab role, or {} while it has none."""
        try:
            return json.loads((args.artifacts / role / 'status.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------------------------
    def command(role, text):
        """Send a command to a role's running mcx-client."""
        run = subprocess.run(
            cli + ['exec', '-T', role, 'mcx-client', '--config', f'/config/{role}.json', '--command', text],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if run.returncode:
            raise RuntimeError(f'{role} {text}: {run.stderr.strip() or run.stdout.strip()}')

    # ------------------------------------------------------------------------------
    def wait(label, predicate, timeout=30):
        """Record label once predicate() holds; fail on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                checks.append(label)
                print(label, flush=True)
                return
            time.sleep(0.2)
        raise AssertionError(label + ' timed out: ' + json.dumps({role: status(role) for role in ROLES})[:3000])

    # ------------------------------------------------------------------------------
    def check(label, condition, detail=''):
        """Record label when condition holds; fail otherwise."""
        if not condition:
            raise AssertionError(f'{label}: {json.dumps(detail)[:2000]}')
        checks.append(label)
        print(label, flush=True)

    try:
        wait(
            'client-a and client-b authorised and affiliated',
            lambda: all(status(role).get('authorized') and status(role).get('affiliated') for role in ROLES),
            90,
        )
        command('client-b', 'answer-mode auto')
        for name in ('sip_negative.py', 'nomux_probe.py', 'codec_probe.py'):
            subprocess.run(cli + ['cp', str(HERE / name), f'client-a:/tmp/{name}'], check=True, capture_output=True)
        probe = subprocess.Popen(
            cli
            + [
                'exec',
                '-T',
                'client-a',
                'python3',
                '/tmp/codec_probe.py',
                '--config',
                '/config/client-a.json',
                '--target',
                ids['client-b'],
            ]
            + ([] if tls else ['--disable-tls']),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = probe.stdout.readline()
        if line.strip() == 'READY':
            wait('client-b answered the call', lambda: status('client-b').get('call_state') == 'active')
            command('client-b', 'ptt /artifacts/speech/alpha.wav')
            line = ''
        output, errors = probe.communicate(timeout=90)
        lines = (line + output).strip().splitlines()
        if probe.returncode or not lines:
            raise RuntimeError(f'codec_probe.py: {errors.strip()[-2000:]}')
        outcomes = json.loads(lines[-1])
        received = outcomes.pop('received', [])
        observations['probe'] = outcomes

        check('CF-01 EVS and AMR-WB with CRCs only: 488', outcomes['refused'] == 488, outcomes)
        answer = outcomes['answer']
        check('CF-02 the offer with AMR-WB second in its list: 200 (OK)', answer['status'] == 200, answer)
        audio = '\n'.join(answer['audio'])
        check(
            'CF-02 the answer names the AMR-WB format alone, with its mode-set',
            audio.split('\n')[0].split()[3:] == ['97']
            and 'a=rtpmap:97 AMR-WB/16000' in audio
            and 'octet-align=1' in audio
            and 'mode-set=0,1,2' in audio,
            answer,
        )

        observations['received'] = {
            'packets': len(received),
            'lengths': sorted({len(packet['types']) for packet in received}),
            'types': sorted({kind for packet in received for kind in packet['types']}),
            'payload_types': sorted({packet['payload_type'] for packet in received}),
        }
        seen = observations['received']
        check('CF-03 client-b\'s speech has payload type 97', seen['payload_types'] == [97], seen)
        check(
            'CF-03 its packets are of 40 ms at most, those of speech 40 ms',
            all(len(packet['types']) == 2 for packet in received[:-1] if min(packet['types']) < SID)
            and max(seen['lengths']) == 2,
            seen,
        )
        check(
            'CF-03 its mode is the mode-set\'s 2 (8 configured)',
            [kind for kind in seen['types'] if kind < SID] == [2],
            seen,
        )
        gaps = sum(
            1
            for one, two in zip(received, received[1:])
            if two['timestamp'] - one['timestamp'] > FRAME * len(one['types'])
        )
        observations['received']['gaps'] = gaps
        check('CF-03 its pauses are SID frames and gaps', SID in seen['types'] and gaps > 0, seen)

        check('CF-04 the probe has the floor', outcomes.get('granted') and 'error' not in outcomes, outcomes)
        check('CF-04 BYE: 200 (OK)', outcomes.get('bye') == 200, outcomes)
        wait('client-b is idle again', lambda: status('client-b').get('call_state') == 'idle')
        after, sent = status('client-b'), outcomes['sent']
        observations['client-b'] = {
            name: after.get(name)
            for name in (
                'received_packets',
                'rtp_concealed_frames',
                'rtp_pause_frames',
                'rtp_late_dropped',
                'last_error',
            )
        }
        check(
            'CF-04 client-b received every packet sent', after.get('received_packets') == sent['packets'], observations
        )
        check(
            'CF-04 the lost frames are concealed',
            after.get('rtp_concealed_frames') == sent['lost_frames'],
            observations,
        )
        check('CF-04 the pauses are filled', after.get('rtp_pause_frames', 0) > 0, observations)
        spoken, heard = (
            levels(path) for path in (args.artifacts / 'speech/alpha.wav', args.artifacts / 'client-b/received.wav')
        )
        observations['heard'] = {'frames': len(heard), 'correlation': round(correlation(spoken, heard), 3)}
        check('CF-04 the speech keeps its timing', len(heard) == sent['frames'], observations)
        check('CF-04 the speech is what client-b said', observations['heard']['correlation'] > 0.9, observations)
        result['passed'] = True
    except Exception as error:  # noqa: BLE001 - the result records any failure
        result['error'] = str(error)
    out = args.artifacts / 'integration' / 'codec-formats-results.json'
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(dict(scenario=result['scenario'], passed=result['passed'], error=result.get('error', ''))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
