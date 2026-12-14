#!/usr/bin/env python3
#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""The protected media and floor control of lab captures against TS 33.180 clauses 7 and 9.4, every packet decrypted.

usage: call_conformance.py --captures <directory> --kms-state <directory> --verdicts <results>/sec-<yyyymmdd-hhmmss>

Each capture is <captures>/<lab>/**/*.pcap, and <kms-state>/<lab>.json its KMS's kms-authority.json. Every SRTP and SRTCP
packet between the endpoints of a call that negotiated protection must open with the key that its MKI names, derived by
key_holder.py, which shares no code with the servers or the client. Packets the clients send are judged in <verdicts>
with the prefix "secc-" in place of "sec-", those of the servers in <verdicts>.

Specifications: TS 33.180 V19.4.0 (Rel-19), RFC 3711, RFC 3830, RFC 4771, RFC 7714.
"""

import argparse
import json
import multiprocessing
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import key_holder  # noqa: E402
import protected_calls  # noqa: E402
from mikey_conformance import names  # noqa: E402
from verdicts import Verdicts  # noqa: E402

CASES = {'SEC.C1': 'Private call media (PCK)', 'SEC.C2': 'Group call media (GMK)', 'SEC.C3': 'Floor and transmission control (CSK)',
         'SEC.C4': 'Protection by type of call', 'SEC.C5': 'SSRCs', 'SEC.C6': 'The group whose GMK protects a call'}  # fmt: skip
PCK, GMK, CSK, SPK = 1, 0, 2, 3
# type of call -> (session types, indication, media key, media rows, control rows, rows of the signalling's identities)
KINDS = {
    'first-to-answer': (('first-to-answer',), '', PCK, '7.2.4.4/p1', '', ''),
    'ambient listening': (('ambient-listening',), '', PCK, '7.2.5/p6', '7.2.5/p7', '7.2.5/p5'),
    'ambient viewing': (('ambient-viewing',), '', PCK, '7.2.6/p6', '7.2.6/p7', '7.2.6/p5'),
    'video pull, one to one': (('one-to-one video pull', 'one-to-one-video-pull'), '', PCK, '7.2.7.1/p4', '7.2.7.1/p5', '7.2.7.1/p3'),
    'video pull, one from server': (('one-from-server video pull', 'one-from-server-video-pull'), '', PCK, '7.2.7.2/p6', '7.2.7.2/p7', '7.2.7.2/p5'),
    'video push, one to one': (('one-to-one video push', 'one-to-one-video-push'), '', PCK, '7.2.8.1/p4', '7.2.8.1/p5', '7.2.8.1/p3'),
    'video push, one to server': (('one-to-server video push', 'one-to-server-video-push'), '', PCK, '7.2.8.2/p6', '7.2.8.2/p7', '7.2.8.2/p5'),
    'broadcast group call': (('prearranged', 'chat'), 'broadcast-ind', GMK, '7.3.4/p2 7.3.4/p2#2', '7.3.4/p4', '7.3.4/p3'),
    'emergency group call with an alert': (('prearranged', 'chat'), 'alert-ind', GMK, '7.3.8/p4', '7.3.8/p5', '7.3.8/p6'),
    'emergency group call': (('prearranged', 'chat'), 'emergency-ind', GMK, '7.3.6/p4', '7.3.6/p5', '7.3.6/p6'),
    'imminent peril group call': (('prearranged', 'chat'), 'imminentperil-ind', GMK, '7.3.7/p4', '7.3.7/p5', '7.3.7/p6'),
}  # fmt: skip


# Calls with the MCVideo server as the far end: a clear one counts against them, as no lab with protection wants it clear.
SERVER_VIDEO = {t for kind in ('video pull, one from server', 'video push, one to server') for t in KINDS[kind][0]}


# type of priority call -> rows of a call on the group that the user's profile designates for it
DESIGNATED = {
    'emergency group call': ('emergency-ind', '7.3.6/p3', '7.3.6/p3#2'),
    'imminent peril group call': ('imminentperil-ind', '7.3.7/p3', '7.3.7/p3#2'),
    'emergency group call with an alert': ('alert-ind', '7.3.8/p3', '7.3.8/p3'),
}


# ------------------------------------------------------------------------------
def configured(lab):
    """The lab's groups, id -> entry, and the groups that its users' profiles designate for priority calls."""
    path = Path(lab) / 'generated/site.json'
    site = json.loads(path.read_text()) if path.exists() else {}
    named = {v for u in site.get('users', []) for k, v in (u.get('group_call') or {}).items() if k in ('emergency_group', 'imminent_group')}
    return {g['id']: g for g in site.get('groups', [])}, named


# ------------------------------------------------------------------------------
def invited(call, opened, groups, regroups):
    """What a user invited to a call on a regroup had of its preconfigured group at the INVITE, None for other calls."""
    if not call['from_server'] or call['group'] not in regroups:
        return None
    group, kind = regroups[call['group']]
    has = any(group in named(h) and h['uri']['IDRr'] == call['user'] and h['time'] < call['start'] for held in opened.keys.values() for h in held)
    return dict(kind=kind, user=call['user'], member=call['user'] in groups.get(group, {}).get('members', []), gmk=has)


# ------------------------------------------------------------------------------
def named(held):
    """The MC Group IDs in the key parameters of a key message (annex E.6.3)."""
    groups = (held.get('parameters') or {}).get('groups') or []
    return [g.decode() if isinstance(g, bytes) else g for g in groups]


# ------------------------------------------------------------------------------
def summary(job):
    """One capture's packets, reduced to what the checks need."""
    path, state, lab = job
    kms = key_holder.Kms(state)
    opened = protected_calls.Opened(path, kms, shared=protected_calls.lab_keys(path, lab, kms), lab=lab)
    users = {}
    for packet in opened.packets:  # a client's address shows in the CSK that it sends with
        call = packet['call']
        if packet['rtcp'] and packet['key'] and call:
            uri = packet['key']['uri']
            client = next((u for u in (uri['IDRi'], uri['IDRr']) if u and not re.match(r'sip:mc(ptt|video|data)@', u)), None)
            server = [m['address'] for m in (call['offer'] if call['from_server'] else call['answer'])]
            users[packet['target'] if packet['source'] in server else packet['source']] = client
    rows, calls = [], []
    groups, designated = configured(lab)
    keys = protected_calls.protection_keys([h for held in opened.keys.values() for h in held], Path(lab))
    regroups = protected_calls.regroups(opened.sip, keys)
    for call in opened.calls:
        call['group'], call['user'] = protected_calls.parties(call['invite'], keys)
        body = call['invite'].split('\r\n\r\n', 1)[-1]
        calls.append(dict(server_key=server_key(call, opened) if call['type'] in SERVER_VIDEO else None, type=call['type'], flags=call['flags'], service=call['service'], lab=path.parts[-4:], from_server=call['from_server'],
                          group_type=groups.get(call['group'], {}).get('type', ''), invited=invited(call, opened, groups, regroups),
                          encrypted='EncryptedData' in body or 'type="Encrypted"' in body,
                          clear=re.findall(r'<mc\w+URI>\s*(sips?:[^<]+)<', body)))  # fmt: skip
    for packet in opened.packets:
        call, held = packet['call'], packet['key']
        if not call:
            continue
        unprotected = 'SAVP' not in ''.join(m['protocol'] for m in call['offer'])
        if unprotected and call['type'] not in SERVER_VIDEO:
            continue
        if not unprotected and opened.unknown_key(packet):  # a GMK comes over HTTPS, and a capture may start after the key messages
            calls.append(dict(skipped='rtcp' if packet['rtcp'] else 'rtp', lab=lab.name))
            continue
        offerer = packet['source'] in [m['address'] for m in call['offer']]
        rows.append(dict(
            file=path.name, call=call['id'], type=call['type'], flags=protected_calls.flags_at(call, packet['time']), unprotected=unprotected, service=call['service'], rtcp=packet['rtcp'],
            from_server=offerer == call['from_server'] or bool(held) and held['csb_id'] >> 28 == SPK, offerer=offerer, source=packet['source'], user=users.get(packet['source']),
            ssrc=packet['data'][8:12] if not packet['rtcp'] else packet['data'][4:8], sequence=packet['data'][2:4], roc=packet.get('roc'),
            opened=packet['plain'] is not None, clear=packet['rtcp'] and packet['data'][8:11] in (b'MCP', b'MCV'),
            announced=[m['ssrc'] for m in call['offer' if offerer else 'answer'] if m['ssrc']],
            default=held['message']['cs'] == 0 and not held['message']['sp'] if held and 'message' in held else None,
            cs_id=packet['cs_id'], mki=packet['mki'].hex(), tag=held['csb_id'] >> 28 if held else None, csb_id=packet.get('csb_id'),
            key=held['key'].hex() if held else None, early=held['time'] > packet['time'] if held else None,
            guk=gukid(held, users.get(packet['source'])) if held and held['csb_id'] >> 28 == 0 else None,
            group=regroups.get(call['group'], (call['group'], ''))[0], group_type=groups.get(call['group'], {}).get('type', ''),
            regroup=regroups.get(call['group'], ('', ''))[1], designated=call['group'] in designated, groups=named(held) if held else [], templates=[g for g, entry in groups.items() if entry.get('preconfigured_use_only')],
            digest=hash(packet['data'])))  # fmt: skip
    return path, rows, calls


# ------------------------------------------------------------------------------
def server_key(call, opened):
    """The identity that the key of a call with the MCVideo server is encrypted to, or 'no key'."""
    sent = [raw for raw, _ in protected_calls.key_messages(call['invite'])]
    return next((h['uri']['IDRr'] for held in opened.keys.values() for h in held if h.get('raw') in sent), 'no key')


# ------------------------------------------------------------------------------
def gukid(held, user):
    """The GUK-ID of a user for the GMK (annex F.1.3)."""
    return held['k_id'] ^ key_holder.number(key_holder.kdf(held['key'], 0x50, user.encode())) & 0x0FFFFFFF if user else None


# ------------------------------------------------------------------------------
def judge(out, side, rows):
    """The checks of the packets that one side sends."""

    # ------------------------------------------------------------------------------
    def every(case, name, ref, chosen, test, show, note=''):
        bad = [(r['file'], show(r)) for r in chosen if not test(r)]
        if chosen and ref:
            out.check(case, side, name, names(ref) if '/' in ref else ref, not bad, f'all of {len(chosen)} packets', bad[:3] or f'{len(chosen)} packets, e.g. {show(chosen[0])}', note)

    private, group = ([r for r in rows if not r['rtcp'] and r['tag'] == t] for t in (PCK, GMK))
    between = [r for r in rows if r['rtcp'] and r['tag'] == SPK]
    control = [r for r in rows if r['rtcp'] and r['tag'] != SPK]
    shut = [r for r in rows if not r['opened'] and not r['unprotected']]
    out.check('SEC.C3', side, 'no packet of a protected call is clear or opens with no key', 'TS 33.180 7.5.1', not shut, 'none',
              Counter((r['file'], r['type'], 'clear' if r['clear'] else 'shut') for r in shut).most_common(4) or 'none')
    video = lambda r: 2 if r['service'] == 'mcvideo' else 0  # noqa: E731
    for case, chosen, derivation, crypto in (
        ('SEC.C1', private, '7.4.1/p1 7.4.1/p1#2 7.4.1/p1#3 7.4.1/p1#4', 'E.3.2/p2'),
        ('SEC.C2', group, '7.4.2/p2 7.4.2/p2#2 7.4.2/p2#3 7.4.2/p2#4', 'E.2.2/p2'),
    ):  # fmt: skip
        every(case, 'SRTP opens under the key, its ID as CSB ID and the RAND of its key message (PRF-HMAC-SHA-256)', derivation, chosen, lambda r: r['opened'], lambda r: r['mki'])
        every(case, 'SRTP with AEAD_AES_128_GCM, the AES-CM PRF and the key derivation rate 0',
              '7.5.1/p1 7.5.1/p1#2 7.5.1/p13 7.5.1/p13#2 7.5.1/p13#3', chosen, lambda r: r['opened'], lambda r: r['mki'])
        every(case, 'RFC 3711 packets with an MKI that names the key', '7.5.2/p3+2/1) 7.5.2/p3+2/1)#2', chosen, lambda r: r['mki'], lambda r: r['mki'])
        every(case, 'the key was distributed before the first packet', '7.5.2/p3/0)', chosen, lambda r: not r['early'], lambda r: r['early'])
        if case == 'SEC.C1':
            every(case, "the CS-ID is that of the call's initiator or receiver (0 and 1, 2 and 3 for MCVideo)", crypto, chosen,
                  lambda r: r['cs_id'] == video(r) + (not r['offerer']), lambda r: (r['service'], r['type'], 'offerer' if r['offerer'] else 'answerer', r['cs_id']))
        else:
            every(case, "the CS-ID is '4', '5' for MCVideo", crypto, chosen, lambda r: r['cs_id'] == (5 if video(r) else 4), lambda r: (r['service'], r['cs_id']))
            every(case, 'the ROC is sent in 4 octets (RCCm3)', '7.5.1/p16', chosen, lambda r: r['opened'] and r['roc'] is not None, lambda r: r['roc'])
            known = [r for r in chosen if r['user'] and not r['from_server']]
            every(case, "the MKI has the transmitting user's GUK-ID", 'TS 33.180 7.4.2', known, lambda r: r['csb_id'] == r['guk'], lambda r: (r['user'], r['mki']))
    for name, chosen, ref in (('GMK', group, 'E.2.1/p2'), ('PCK', private, 'E.3.1/p2'), ('CSK', control, 'E.4.1/p3')):
        every('SEC.C2' if name == 'GMK' else 'SEC.C1' if name == 'PCK' else 'SEC.C3', f"the {name}'s message has no crypto session and no SP payload, and the packet opens under the default profile",
              ref + ' E.1.2/p3/-1#2', chosen, lambda r: r['default'] and r['opened'], lambda r: (r['mki'], 'CS# 0' if r['default'] else 'not the default'))
    every('SEC.C3', 'SRTCP opens under the CSK, the CSK-ID as CSB ID and the RAND of its key message (PRF-HMAC-SHA-256)',
          '9.4.2/p1 9.4.2/p1#2 9.4.6/p1 9.4.6/p1#2 9.4.6/p1#4 9.4.6/p1#5', control, lambda r: r['opened'] and r['tag'] == CSK, lambda r: r['mki'])
    every('SEC.C3', "the CS-ID is '6', '8' for MCVideo", '9.4.6/p1#3 E.4.2/p2', control, lambda r: r['cs_id'] == (8 if video(r) else 6), lambda r: (r['service'], r['cs_id']))
    every('SEC.C3', 'the MKI is the 32-bit CSK-ID', '9.4.6/p2 9.4.7/p3+2/1)#2', control, lambda r: len(r['mki']) == 8 and int(r['mki'], 16) == r['csb_id'], lambda r: r['mki'])
    every('SEC.C3', 'SRTCP with AEAD_AES_128_GCM, the AES-CM PRF and the key derivation rate 0',
          '9.4.7/p3+2/1) 9.4.8/p11 9.4.8/p11#2 9.4.8/p12 9.4.8/p12#2 E.4.2/p2#2', control, lambda r: r['opened'], lambda r: r['mki'])
    every('SEC.C3', 'the CSK was shared before the first packet', '9.4.7/p3/0)', control, lambda r: r['early'] is False, lambda r: r['early'])
    every('SEC.C3', 'the CSK protects no SRTP', 'E.4.1/p1', rows, lambda r: r['rtcp'] == (r['tag'] in (CSK, SPK)), lambda r: (r['rtcp'], r['tag']))
    every('SEC.C3', 'between servers the SRTCP opens under the configured SPK, the SPK-ID as CSB ID and MKI, and the SPK-RAND',
          '9.4.5/p1 5.5/p2', between, lambda r: r['opened'] and int(r['mki'], 16) == r['csb_id'], lambda r: r['mki'])
    every('SEC.C3', "between servers the CS-ID is '6', '8' for MCVideo", '9.4.6/p1#3', between, lambda r: r['cs_id'] == (8 if video(r) else 6), lambda r: (r['service'], r['cs_id']))
    for kind, (types, flag, tag, media, controls, _) in KINDS.items():
        chosen = [r for r in rows if r['type'] in types and (flag in r['flags'] if flag else True)]
        every('SEC.C4', f'{kind}: media under the {"PCK" if tag else "GMK"}', media, [r for r in chosen if not r['rtcp']], lambda r: r['opened'] and r['tag'] == tag, lambda r: r['mki'])  # noqa: B023
        every('SEC.C4', f'{kind}: control under the CSK', controls, [r for r in chosen if r['rtcp'] and r['tag'] != SPK], lambda r: r['opened'] and r['tag'] == CSK, lambda r: r['mki'])
    # The GMK of a group call is that of its group, of the preconfigured group for a regroup (clauses 7.3.11 and 7.3.12).
    own, show = (lambda r: r['opened'] and r['group'] in r['groups']), (lambda r: (r['group'], r['groups'], r['mki']))
    located = [r for r in group if r['group'] and r['type'] != 'adhoc']
    every('SEC.C6', 'the media of an ad hoc group, which has no GMK of its own, is under the GMK of a group configured for this use', 'TS 33.180 7.4.2',
          [r for r in group if r['type'] == 'adhoc'], lambda r: r['opened'] and bool(r['groups']) and set(r['groups']) <= set(r['templates']), show)
    every('SEC.C6', 'the media of a group is under a GMK whose key parameters name that group', 'E.6.3/p10', located, own, show)
    broadcast = [r for r in rows if r['group_type'] == 'group-broadcast']
    every('SEC.C6', "a group-broadcast group call: media under that group's GMK", '7.3.5/p2 7.3.5/p2#2', [r for r in broadcast if not r['rtcp']], own, show)
    every('SEC.C6', 'a group-broadcast group call: control under the CSK', '7.3.5/p4', [r for r in broadcast if r['rtcp'] and r['tag'] != SPK],
          lambda r: r['opened'] and r['tag'] == CSK, lambda r: r['mki'])
    for kind, ref in (('group', '7.3.11/p2'), ('user', '7.3.12/p2')):
        every('SEC.C6', f"a {kind} regroup: media under the preconfigured group's GMK", ref, [r for r in rows if r['regroup'] == kind and not r['rtcp']], own, show)  # noqa: B023
    usual = {(r['file'], r['mki'][:8]) for r in group if not r['designated']}
    for kind, (flag, context, secured) in DESIGNATED.items():
        chosen = [r for r in rows if r['designated'] and flag in r['flags'] and not (kind == 'emergency group call' and 'alert-ind' in r['flags'])]
        streams = [r for r in chosen if not r['rtcp']]
        every('SEC.C6', f"{kind} on the designated group: a security context of its own, under that group's GMK", context, streams,
              lambda r: own(r) and (r['file'], r['mki'][:8]) not in usual, show)
        every('SEC.C6', f'{kind} on the designated group: all media and control protected', secured, chosen, lambda r: r['opened'], lambda r: r['mki'])
    # Clauses 7.3.6 to 7.3.8: an upgrade of a call should not change its security context.
    contexts = {}
    for r in group:
        contexts.setdefault((r['file'], r['call']), []).append((tuple(r['flags']), r['mki'][:8], r['cs_id']))
    changed = {k: v for k, v in contexts.items() if len({f for f, _, _ in v}) > 1}
    if changed:
        bad = [(k[0], sorted({m for _, m, _ in v})) for k, v in changed.items() if len({(m, c) for _, m, c in v}) > 1]
        out.check('SEC.C4', side, 'a call keeps its GMK when its priority changes', 'TS 33.180 7.3.6; TS 33.180 7.3.7; TS 33.180 7.3.8', not bad, 'one GMK in each call', bad[:3] or f'{len(changed)} calls')
    # A nonce of GCM is the SSRC, the ROC and the sequence number: two packets of one key with the same one break it.
    for name, chosen in (('SRTP', private + group), ('SRTCP', [])):
        first, twice = {}, []
        for r in chosen:
            nonce = (r['key'], r['csb_id'], r['cs_id'], r['ssrc'], r['roc'], r['sequence'])
            if first.setdefault(nonce, r['digest']) != r['digest']:
                twice.append((r['file'], r['user'], r['ssrc'].hex(), r['roc']))
        if chosen:
            out.check('SEC.C5', side, f'no two different {name} packets have one key, SSRC and packet index', names('7.5.1/p15'), not twice, 'none', Counter(twice).most_common(3) or f'{len(first)} different')


# ------------------------------------------------------------------------------
def judge_ssrcs(out, rows):
    """SEC.C5: the SSRCs of the clients' own streams."""
    sessions = {}
    for r in rows:
        if not r['rtcp'] and not r['from_server']:
            sessions.setdefault((r['file'], r['source'], r['user'], r['ssrc'].hex()), set()).add(r['call'])
    again = {k: len(v) for k, v in sessions.items() if len(v) > 1}
    out.check('SEC.C5', 'client', 'a client has another random SSRC in each session', names('7.5.1/p14 7.5.1/p14#2'), not again, 'one session per SSRC',
              list(again.items())[:3] or f'{len(sessions)} SSRCs')  # fmt: skip


# ------------------------------------------------------------------------------
def judge_server_keys(out, calls):
    """SEC.C4: the PCK that a client sends in a video push or pull call with the server."""
    for kind, ref in (('video pull, one from server', '7.2.7.2/p3'), ('video push, one to server', '7.2.8.2/p3')):
        chosen = [c['server_key'] for c in calls if c['type'] in KINDS[kind][0]]
        if chosen:
            out.check('SEC.C4', 'client', f"{kind}: the PCK is encrypted to the MCVideo server's identity", names(ref),
                      all(re.match(r'sip:mcvideo@', key) for key in chosen), 'the MCVideo PSI', dict(Counter(chosen)))  # fmt: skip


# ------------------------------------------------------------------------------
def judge_identities(out, side, calls):
    """SEC.C4: the identities in the INVITEs of the labs with XML protection, by type of call."""
    for kind, (types, flag, _, _, _, ref) in KINDS.items():
        chosen = [c for c in calls if c['type'] in types and (flag in c['flags'] if flag else True) and c['encrypted']]
        if chosen and ref:
            bad = [(c['lab'][0], c['clear'][:2]) for c in chosen if c['clear']]
            out.check('SEC.C4', side, f'{kind}: no clear identity in the INVITE when XML protection is on', names(ref), not bad, 'none', bad[:3] or f'{len(chosen)} INVITEs')
    chosen = [c for c in calls if c['group_type'] == 'group-broadcast' and c['encrypted']]
    if chosen:
        bad = [(c['lab'][0], c['clear'][:2]) for c in chosen if c['clear']]
        out.check('SEC.C6', side, 'a group-broadcast group call: no clear identity in the INVITE when XML protection is on', names('7.3.5/p3'), not bad, 'none', bad[:3] or f'{len(chosen)} INVITEs')
    for kind, ref in (('group', '7.3.11/p1'), ('user', '7.3.12/p1')):
        chosen = [c['invited'] for c in calls if c['invited'] and c['invited']['kind'] == kind]
        if chosen:
            bad = [c for c in chosen if not (c['member'] and c['gmk'])]
            out.check('SEC.C6', side, f'a {kind} regroup: every invited user is a member of the preconfigured group and has its GMK at the INVITE', names(ref), not bad, 'all', bad[:3] or f'{len(chosen)} INVITEs')


# ------------------------------------------------------------------------------
def main():
    """Judge the captures and write the verdicts of both sides."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--captures', type=Path, required=True)
    parser.add_argument('--kms-state', type=Path, required=True)
    parser.add_argument('--verdicts', type=Path, required=True)
    args = parser.parse_args()
    jobs = []
    for path in sorted(args.captures.rglob('*.pcap')):
        state = args.kms_state / (path.relative_to(args.captures).parts[0] + '.json')
        if state.exists():
            jobs.append((path, state, args.captures / path.relative_to(args.captures).parts[0]))
    rows, calls = [], []
    with multiprocessing.Pool(8) as pool:
        for path, some, dialogs in pool.imap_unordered(summary, jobs):
            rows += [r | dict(file=path.relative_to(args.captures).parts[0] + '/' + r['file']) for r in some]
            calls += dialogs
    for key, count in sorted(Counter((r['service'], r['type'], ','.join(r['flags']), 'rtcp' if r['rtcp'] else 'rtp', r['tag'], r['opened']) for r in rows).items(), key=str):
        print(count, *key)
    print('not judged, their keys are in no capture:', dict(Counter((c['lab'], c['skipped']) for c in calls if 'skipped' in c)) or 'none')
    calls = [c for c in calls if 'skipped' not in c]
    run = args.verdicts.name.split('-', 1)[1]
    outs = {
        'server': Verdicts(args.verdicts.parent / f'sec-{run}', f'sec-{run}', 'openmcs-server'),
        'client': Verdicts(args.verdicts.parent / f'secc-{run}', f'secc-{run}', 'openmcs-client (Linux)', 'Client'),
    }
    for side, out in outs.items():
        judge(out, side, [r for r in rows if r['from_server'] == (side == 'server')])
        judge_identities(out, side, [c for c in calls if c['from_server'] == (side == 'server')])
    judge_ssrcs(outs['client'], rows)
    judge_server_keys(outs['client'], [c for c in calls if not c['from_server']])
    for side, out in outs.items():
        print(side, out.write(CASES), out.directory)
    return any(c['result'] == 'fail' for out in outs.values() for s in out.cases.values() for _, cs in s.items() for c in cs)


if __name__ == '__main__':
    sys.exit(main())
