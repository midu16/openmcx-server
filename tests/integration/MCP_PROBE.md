# Active MCPTT server probe

Checks of TS 24.379 V19.7.0 and TS 24.380 V19.2.0 server requirements that need a stimulus no client test makes:
refusals, warnings, malformed or unusual requests, rare call variants, crafted floor control and its timers. It is the
MCVideo probe (MCV_PROBE.md) made service-neutral: the same crafted UA, case API and lab tool, with the service
`mcptt`. Read MCV_PROBE.md for everything not repeated here (the step builders, `Run`, `t.check`, the rules for
deviations).

| File | What |
|---|---|
| `mcp_conformance.py` | driver: `mcv_conformance.main` with the MCPTT settings (`MCPTT`: families, `MP.` ids, `mcpsrv-probe-` runs, DUT `OpenMCX MCPTT server`) |
| `mcv_probe.py` | case API, shared with MCVideo; `use_service('mcptt')` (the driver calls it) switches the builders, `Lab`, captures and the UA job |
| `mcv_sip.py` | the crafted UA, shared; job/UA key `"service": "mcptt"` (set by `t.run` from the lab) |
| `mcp_fc.py` | TS 24.380 clause 8 codec (MCPT floor control, MCPC pre-established session call control, MCMC): `encode`, `decode`, `TYPES`, `FIELDS`, `indicator()` (vendored from the suite's mcvc/fcmsg.py) |
| `mcv_lab.py` | lab preparation; `prepare <lab> --service mcptt` (`mcptt_prepare`, `mcptt_probe_users`, `PTT_GROUPS`) |
| `mcv_keys.py` | key material on the protected lab; follows `Lab.service` (mcptt-server.json, the MCPTT ID, the MCPTT server's operator commands) |
| `mcp_cases_<family>.py` | the cases of a family: `session`, `group`, `chat`, `calls`, `mgmt`, `emadhoc`, `floor` (variant labs: `split`, `nc`, `pre`, `prot`) |

Each family edits **only its own** `mcp_cases_<family>.py` (the driver skips a family whose file does not exist yet).
Changes to the shared files (`mcv_probe.py`, `mcv_sip.py`, `mcp_fc.py`, `mcv_lab.py`, the drivers) are reported as
shared changes and must keep the MCVideo cases unchanged (rerun the MCVideo probe, "Regression" below).

## The lab

```
/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh up <holder>     # res lab-acquire <holder>; prepares lab-mcpp/ if missing; up --wait
/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh status
/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh compose logs --no-log-prefix --since 2m mcptt-server
/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh down <holder>   # down -v, removes the capture containers, res lab-release <holder>
/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh reprepare       # delete and prepare lab-mcpp/ again (lab down first)
/home/ab/openmcx/worktrees/mcp-checks/lab-mcpp.sh <variant> up <holder>   # --split | --temporary-merge | --pre-established | --protected
```

Compose project `mcpp`, images `mcpchecks2` (`MCPP_IMAGES`), directory `worktrees/mcp-checks/lab-mcpp`, server
worktree `MCPP_SERVER` (default `worktrees/mcp-checks/fam-probe/server`, whose tests/integration prepares the lab).
Prepared with `tools/prepare-prearranged-test.py --debug-sip --log-level debug --private-call --private-services
--broadcast --regroup --chat --adhoc --functional-alias --group-management --floor-queue --priority --location
--remote-affiliation`, then the suite's `tools/lab-provision.py --service mcptt`, then `mcv_lab.py` adds the probe
users and groups. Up takes about 1-2 minutes. One lab slot for everybody (res): bring the lab up only for a run and
take it down right after.

Variants (each its own directory and project, prepared by the same script with the flag; `env` prints the driver's
`--compose`/`--project`):

| Flag | Directory / project | What |
|---|---|---|
| (none) | lab-mcpp / mcpp | the base lab: clear SIP, media and floor control |
| `--split` | lab-mcpp-split / mcpps | `--split`: mcptt-server controls; mcptt-part-1 serves client-a, client-c, probe-a, probe-n, mcptt-part-2 bob, client-d, probe-b, probe-c (`mcptt_split`); no `--location` |
| `--temporary-merge` | lab-mcpp-nc / mcppn | a second controlling server mcptt-south (group south): the non-controlling function; north probe-a, south probe-b, -c, -n |
| `--pre-established` | lab-mcpp-pre / mcppe | pre-established sessions allowed (TS 24.379 clause 8, TS 24.380 9.3) |
| `--protected` | lab-mcpp-prot / mcppp | `--protected --xml-protection --key-parameters-iei 0x79`; the crafted UA holds no MCPTT keys yet (see Open) |

The SIP core keeps its clear TCP 5060 listener (`--debug-sip`) for the crafted UA; the server's own leg to the core is
TLS 5061, so `t.sip_capture()` holds the UA-side legs (as on the MCVideo lab).

### Users and groups

| User | MCPTT ID | Rights | Port (SIP listen) | Media base |
|---|---|---|---|---|
| probe-a | sip:probe-a.mcptt@mcx.test | `MCPTT_FULL`: private call (any target, auto/manual, force auto answer, first-to-answer, emergency, alerts, ambient listening, call-back, remote init, transfer, manual forwarding), ad hoc (incl. emergency, imminent peril, alerts), group emergency / imminent peril / alerts and their cancellation, remote init, regroup, functional aliases, group management, location, remote floor trigger, affiliate others, remote group selection of the other probes; broadcast initiator | 5071 | 20000 |
| probe-b | sip:probe-b.mcptt@mcx.test | same | 5072 | 21000 |
| probe-c | sip:probe-c.mcptt@mcx.test | same | 5073 | 22000 |
| probe-n | sip:probe-n.mcptt@mcx.test | `MCPTT_NONE`: no private call (not callable), no ad hoc call, no priority calls | 5074 | 23000 |

They are members of every MCPTT group of the lab (in the groups' priority lists and the functional aliases), plus the
probe groups (`PTT_GROUPS`):

- `ptt-field`: prearranged, the four probes only (**nobody affiliated** at start: use it for calls between probes);
  floor priority caps probe-a 90, probe-b 50, probe-c 10, probe-n 10; probe-a is floor pre-emptive (75, 99 levels).
- `ptt-chat`: chat group (copy of operations-chat: max 3 participants, 20 s inactivity), the probes only.
- `ptt-closed`: alice and bob only (the probes are not members).

The lab's groups `operations*` have the real clients affiliated (floor queue depth 2, floor priority caps of the real
clients). The real clients client-a..d (alice, bob, client-c, client-d) stay up; `t.client(role, command)` drives
them. **Restarting `mcptt-server` drops every authorisation** (restart the clients too; mark such a case `slow=True`).

## Running

```
cd /home/ab/openmcx/worktrees/mcp-checks/fam-probe/server
R=/home/ab/openmcx/worktrees/mcp-checks/fam-probe/suite/results
python3 tests/integration/mcp_conformance.py --list
python3 tests/integration/mcp_conformance.py --compose ../../lab-mcpp/compose.json --project mcpp \
    --verdicts $R/mcpsrv-probe-$(date +%Y%m%d-%H%M%S) [--family floor] [--case MP.floor.2] [--slow]
```

The verdicts directory must be named `mcpsrv-probe-<yyyymmdd-hhmmss>` (the dashboard's suite "openmcs-server MCPTT
item checks" reads `mcpsrv-(probe-)?<ts>` runs). Try cases in a scratch directory (any path ending in
`mcpsrv-probe-<ts>`); only the final run goes to `results/`. Captures: `lab-mcpp/artifacts/mcpp-sip.pcap` (SIP core,
TCP 5060) and `mcpp-media.pcap` (UDP at mcptt-server).

## Writing an MCPTT case

```python
from mcv_probe import MCPTT_INFO, S, case, mc_warnings, part, ref, tc_field, xml_text

V = '24.379@19.7.0:'
F = '24.380@19.2.0:'

@case('MP.calls.7', 'Private call INVITE of a user without <allow-private-call>: 403 with warning 107')
def _(t):
    r = t.run(uas={'N': 'probe-n'}, steps=[S.private_call('inv', t.lab.mcptt_id('probe-b'), ua='N')])
    status, warned = r.status('inv'), mc_warnings(r.final('inv'))
    t.check('private call INVITE', 'refused with 403 and warning 107', ref(V + '11.1.1.3.1.1/p1/10)'),
            status == 403 and any(code == 107 for code, _ in warned), '403, 107', f'{status} {warned}')
```

What changes against an MCVideo case:

- **Ids** `MP.<family>.<n>`; refs `ref('24.379@19.7.0:<clause>/p<n>/<item>')` → `TS 24.379 <clause> p<n> <item>`,
  `ref('24.380@19.2.0:...')` → `TS 24.380 ...`.
- **Builders** (`S`) build the MCPTT form: `S.info(...)` is an application/vnd.3gpp.mcptt-info+xml `<mcpttinfo>`
  (`<mcptt-Params>`, `<mcptt-request-uri>`/`<mcpttURI>`, `<mcptt-client-id>`/`<mcpttString>`); `S.invite`,
  `S.request`, `S.message`, `S.publish`, `S.refer` go to the MCPTT PSI `sip:mcptt@mcx.test` by default. The wrapped
  elements of annex F.1: `S.flag('emergency-ind', True)` (`<mcpttBoolean>`), `S.uri('mcptt-calling-user-id', id)`,
  `S.string(tag, text)` (they follow the service, so they work for MCVideo too). Content types: `MCPTT_INFO`,
  `MCPTT_LOCATION_INFO`, `LISTS`, `PIDF`; `info_type()` is the run's.
- **Identities**: `t.lab.mcptt_id('probe-b')` (`t.lab.user_id` is the lab service's ID); placeholders `{{mcptt_id}}`,
  `{{user_id}}`, `{{psi}}`. `t.lab.resource_priority('emergency')` gives the service configuration's
  Resource-Priority value (`mcpttp.15`; the `mcpttq` namespace is not configured in the lab).
- **The crafted UA** signs in, REGISTERs with `+g.3gpp.mcptt;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt"`,
  authorises with a poc-settings PUBLISH carrying `<mcptt-access-token>` and `<mcptt-client-id>`, affiliates with
  `urn:3gpp:ns:mcpttPresInfo:1.0`; P-Preferred-Service and Accept-Contact name the MCPTT ICSI and `+g.3gpp.mcptt`.
- **SDP**: `m=audio <base> RTP/AVP 96` (AMR-WB, a=rtcp, a=ssrc) and `m=application <base+4> udp MCPTT` with
  `a=fmtp:MCPTT mc_floor_ssrc=<own>;mc_queueing`; no video section (`sdp={'video': True}` adds one, a bad offer).
  `sdp={'fmtp': '...'}` gives the whole fmtp (`mc_priority=5;mc_implicit_request;mc_granted;mc_queueing`,
  `mc_no_floor_ctrl`, `{{tc_ssrc}}` = the own SSRC; `fmtp: None` no fmtp line, i.e. no multiplexing). Answer rule
  default: the offer's mc_queueing / mc_priority kept, `mc_floor_ssrc=<own>` only when the offer had one (TS 24.380
  clause 14.3.8), not the offerer's mc_implicit_request / mc_granted / mc_ssrc.

### Floor control (`mcp_fc.py`)

`S.floor(name, dialog, msg, fields=(), ack=False)` sends a TS 24.380 message to the server's floor control port of the
dialog (its `m=application ... MCPTT`); `S.floor_wait(name, dialog, msg, timeout=5, since='step'|'dialog')` waits for
one (they are `S.tc` / `S.tc_wait` with the MCPTT codec). Messages: `mcp_fc.TYPES['MCPT']` (Floor Request, Floor
Granted, Floor Taken, Floor Deny, Floor Release, Floor Idle, Floor Revoke, Floor Queue Position Request, Floor Queue
Position Info, Floor Ack, Unicast Media Flow Control, Queued Floor Requests, Floor Release Multi Talker, Floor Revoke
Request) and `['MCPC']` (Connect, Disconnect, Acknowledge of a pre-established session). Fields: `mcp_fc.FIELDS`
(8.2.3: Floor Priority, Duration, Reject Cause `{'cause': 4, 'phrase': ''}`, Queue Info `{'position', 'priority'}`,
Granted Party's Identity, User ID, Message Sequence Number, Source, Track Info (`{'hex': ...}`), Message Type, Floor
Indicator (`mcp_fc.indicator('normal', 'emergency')` or a 16-bit string), Audio SSRC of Granted Participant, List of
Granted Users, ...). `ack=True` sets the first subtype bit (a Floor Ack asked for).

```python
steps = [
    S.group_call('call', g),
    S.expect('b-inv', 'INVITE', ua='B'),
    S.floor('req', 'call', 'Floor Request', [('Floor Priority', 5)]),
    S.floor_wait('granted', 'call', 'Floor Granted', timeout=3),
    S.floor_wait('b-taken', 'b-inv', 'Floor Taken', ua='B', since='dialog'),
    S.rtp('call', kind='audio', count=10, ssrc='granted'),     # the Audio SSRC of Granted Participant
    S.floor('ack', 'call', 'Floor Ack', [('Source', 0), ('Message Type', 1)]),
    S.floor('rel', 'call', 'Floor Release', ack=True),
    S.floor_wait('idle', 'call', 'Floor Idle'),
]
```

Reading: `r.tc_of(step)` (the entry: `msg`, `app`, `subtype`, `ssrc`, `ack_requested`, `fields [[name, value, hex]]`,
`t`), `tc_field(entry, 'Duration')`, `r.tc(ua='B', msg='Floor Taken')`; the capture at the server
`t.floor_capture()` (= `t.tc_capture()`: `[{time, direction, peer, msg: mcp_fc.FcMsg}]`, `msg.get(...)`,
`msg.indicator('queueing')`). **Timers** (T1 End of RTP media, T2 Stop talking = Duration, T3, T7 Floor Idle, T20
Floor Granted re-send, ...): send nothing and measure the time between entries (`entry['t']`, e.g. two Floor Granted
retransmissions or the Floor Revoke after the last RTP); a case that waits for a long timer is `slow=True` and runs
only with `--slow` (T2 is the lab's talk time, `max_talk_ms` 30 s).

SSRCs (TS 24.380 clause 4.3.3.1): the UA sends floor messages with the server's `mc_floor_ssrc` of its SDP
(multiplexing: the UA offered or answered one), else with its own SSRC (`fmtp` without mc_floor_ssrc); `ssrc=` on
the step overrides it. The server drops a message whose SSRC is not the expected one, silently.

## Regression of the MCVideo probe

The shared files keep the MCVideo default (service `mcvideo`, no MCVideo case changed). After a change to them,
run the MCVideo default families once on the MCVideo probe lab and compare per case with the newest pushed run:

```
/home/ab/openmcx/worktrees/mcp-checks/lab-mcvp.sh up <holder>     # project mcvp, lab-mcvp (with the extra users)
python3 tests/integration/mcv_conformance.py --compose ../../lab-mcvp/compose.json --project mcvp --slow \
    --verdicts <scratch>/mcvsrv-probe-<ts>                          # scratch: never results/ for a regression
/home/ab/openmcx/worktrees/mcp-checks/lab-mcvp.sh down <holder>
```

## Open

- The protected variant is prepared by the script and comes up, but the crafted UA has no MCPTT keys: on it
  MP.session.1 passes and the calls are refused with 488 (the server wants RTP/SAVP, the UA offers RTP/AVP). The UA
  would need the GMK (GMS key download) before affiliation to a protected group, a PCK for private calls, SRTP and
  floor control under the CSK (SRTCP). mcv_keys.py already follows the lab's service for the CSK upload and the XML
  content keys; GMK/PCK/SRTP are not built.
- The UA does not answer a Floor Ack request by itself (the server then retransmits, e.g. Floor Idle once more after
  1 s): a case that wants no retransmission sends `S.floor(..., 'Floor Ack', [('Source', 0), ('Message Type', n)])` (n: the acknowledged message's subtype, Floor Granted 1, Floor Idle 5).
- The ext users and groups of the MCVideo lab (rights combinations, limits, group document elements) have no MCPTT
  counterpart yet: a family that needs one adds it to `mcv_lab.py` (`PTT_GROUPS`, or an MCPTT `EXT_USERS` set).
