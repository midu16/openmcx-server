# Active MCVideo server probe

Checks of TS 24.281 V19.6.0 and TS 24.581 V19.2.0 server requirements that need a stimulus no client test makes:
refusals, warnings, malformed or unusual requests, rare call variants. A crafted UA (stdlib Python, run in the lab's
`probe` container) sends and answers SIP and transmission control; the case judges what came back, plus the captures
at the SIP core and at the MCVideo server.

| File | What |
|---|---|
| `mcv_conformance.py` | driver: captures, runs the cases, writes one `verdict.json` per case |
| `mcv_probe.py` | case API: `@case`, `ref`, step builders `S`, `Run` (outcome), parse helpers, `Lab`, `Context` (`t`) |
| `mcv_sip.py` | the crafted UA (job of steps → JSON log); its docstring is the full step reference |
| `mcv_tc.py` | TS 24.581 RTCP APP codec (MCV0..MCV5): `encode`, `decode`, `TYPES`, `FIELDS` |
| `mcv_lab.py` | lab preparation (`prepare <lab dir>`), adds the probe users |
| `mcv_cases_<family>.py` | the cases of a family: `session`, `group`, `calls`, `adhoc`, `mgmt`, `tc` (`nc`, `xs`: variant labs) |

The files are service-neutral since the MCPTT server checks (`mcv_probe.use_service`, job key `"service"`,
`mcv_lab.py --service mcptt`, codec `mcp_fc.py`): the MCVideo cases run as before (service `mcvideo` is the default);
the MCPTT probe (`mcp_conformance.py`, `mcp_cases_<family>.py`) is described in MCP_PROBE.md.

Each family edits **only its own** `mcv_cases_<family>.py`. Changes to the shared files (`mcv_probe.py`,
`mcv_sip.py`, `mcv_tc.py`, `mcv_lab.py`, the driver) are reported as shared changes; keep them backwards compatible.

## The lab

The MCVideo round's lab-mcvp.sh (worktrees/mcv-checks) is gone; `/home/ab/openmcx/worktrees/mcp-checks/lab-mcvp.sh`
recreates it (same commands, project mcvp, images `MCVP_IMAGES`, default mcpchecks2; lab dir
worktrees/mcp-checks/lab-mcvp prepared by `mcv_lab.py prepare`, which also adds the extra users and groups).

```
/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp.sh up <holder>    # res lab-acquire <holder>; prepares lab-mcvp/ if missing; up --wait
/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp.sh status
/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp.sh compose logs --no-log-prefix --since 2m mcvideo-server
/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp.sh down <holder>  # down -v, removes the capture containers, res lab-release <holder>
/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp.sh reprepare      # delete and prepare lab-mcvp/ again (lab down first)
```

Compose project `mcvp`, images `mcvchecks`, directory `/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp`. Prepared
with `tools/prepare-prearranged-test.py --mcvideo --debug-sip --log-level debug --private-call --group-management
--location --remote-affiliation --functional-alias --regroup --adhoc --priority` (+ `--directory`), then the suite's
`tools/lab-provision.py`, then `mcv_lab.py` adds the probe users. Up takes about 1-2 minutes.

**One lab slot for everybody.** Bring the lab up only for a run and take it down right after (`down` releases the
slot). If the lab is already up under another holder, do not take it down: wait, or ask the caller. Two probe runs
at the same time on one lab collide (same probe users, same ports): run one at a time.

No `--protected`: SIP bodies, media and transmission control are in the clear. Rows that need protection (key
download with CSK, `<mcvideo-info>` XML encryption, SRTCP, SSRC of a protected transmission control) are routed
`todo` with reason "needs a --protected lab": a second lab later (`--protected --xml-protection`, the crafted UA then
needs the KMS keys of its user; not built).

### Protected variant (lab-mcvp-prot, project mcvpp)

A second lab for the rows that need protection: `mcv_lab.py prepare <lab> --project mcvpp --protected` adds
`--protected --xml-protection --key-parameters-iei 0x79` (as the phase-1 lab mcvx). Run it with
`MCVP_SERVER=<worktree> MCVP_LAB=/home/ab/openmcx/worktrees/mcv-checks/lab-mcvp-prot MCVP_PROJECT=mcvpp lab-mcvp.sh up
<holder>` (prepare it first: lab-mcvp.sh prepares without `--protected`) and the driver's `--project mcvpp`.

Key material (`mcv_keys.py`, on the host, from the lab KMS's authority in the kms container's `/data`; no code of
the servers or the client): `mcv_keys.csk_for(t.lab, 'probe-a')` makes a CSK, its CSK-ID and the CSK upload
I_MESSAGE (MIKEY-SAKKE: SAKKE to the server's PSI, ECCSI by the user's KMS key set, Key Parameters type CSK); the UA
spec `csk=<that>.upload` adds it as `application/mikey` to the authorisation PUBLISH (token and client ID stay in the
clear). `Csk.encrypted_data(content)` encrypts an element's content under the CSK (TS 33.180 annex F.1.4 XPK,
AES-128-GCM), `Csk.open_xml(body)` opens the server's. `mcv_keys.server_command(t.lab, 'csk-download <id>')` runs an
operator command. SDP option `profile='RTP/SAVP'` offers protected media. Cases of this lab (MV.session.101-103,
MV.adhoc.101) record one `na` check on the clear lab. Not done: MIKEY-SAKKE PCKs for private calls, GMKs from the
GMS, SRTP/SRTCP and protected transmission control.

### Users

| User | MCVideo ID | Rights | Port (SIP listen) | Media base |
|---|---|---|---|---|
| probe-a | sip:probe-a.mcvideo@mcx.test | all MCVideo rights (private, emergency, ambient, push/pull, ad hoc, regroup, remote transmit, location configure/request, functional aliases, affiliate others) | 5071 | 20000 |
| probe-b | sip:probe-b.mcvideo@mcx.test | same | 5072 | 21000 |
| probe-c | sip:probe-c.mcvideo@mcx.test | same | 5073 | 22000 |
| probe-n | sip:probe-n.mcvideo@mcx.test | none (no rights at all) | 5074 | 23000 |

They are members of every MCVideo group except `video-closed`, and in the priority lists. The real clients
(client-a..d: alice, bob, carol, dave) stay up and stay authorised; `t.client(role, command)` drives them
(`mcx-client --command`). Probe users have no client container (one binding per MC service ID: a second client of
alice would be refused 486), so cases are not disturbed by the real clients and vice versa.

Groups (all `@mcx.test`): `operations` (priority policy), `video-field` (**nobody affiliated** at start: use it for
calls between probes only), `video-chat` (chat), `video-regroup` (preconfigured use only), `video-closed` (probes are
not members). Ad hoc max participants 3; private calls max 1 per user; talk time 15 s; floor queueing on.

Extra users and groups (`mcv_lab.py` EXT_USERS / EXT_GROUPS, written by `prepare` or `mcv_lab.py ext <lab>`; the
helpers of their cases are in `mcv_ext.py`, whose docstring lists them): probe-e, -x, -y, -l, -m, -v, -d, -i (slots
4-11: SIP 5075-5082, media 24000-31000) with one right combination each (no alert rights, no cancellation rights, N2 3
/ N6 1, manual commencement only, no private call, dedicated groups, implicit affiliations with N2 2, ...), and groups
video-ext* with one group document element each (required member and TNG1, TNG3, max participants, initiate/join/conference rules, disabled,
regrouped, receive-only and user priorities, minimum number to start, ...). The four probe users are members of
them too. The private call timer of the lab is 20 s (MV.calls.17). Pass `slot` (`mcv_ext.U`) for an extra user.

**Restarting `mcvideo-server` drops every authorisation** (the real clients then need a restart too). Avoid it; if a
case needs it, mark it `slow=True` and restart the clients after it.

## Running

```
cd /home/ab/openmcx/worktrees/mcv-checks/probe/server
R=/home/ab/openmcx/worktrees/mcv-checks/openmcx-conformance-tests/results
python3 tests/integration/mcv_conformance.py --list
python3 tests/integration/mcv_conformance.py --compose ../../lab-mcvp/compose.json --project mcvp \
    --verdicts $R/mcvsrv-probe-$(date +%Y%m%d-%H%M%S) [--family tc] [--case MV.tc.2] [--slow]
```

The verdicts directory must be named `mcvsrv-probe-<yyyymmdd-hhmmss>`. For trying a case while writing it, use a
scratch directory (any path ending in `mcvsrv-probe-<ts>`, e.g. in your scratchpad); only the final run goes to
`results/` (never delete results you did not create). Each case dir has `verdict.json` (with `seconds`),
`ua-<n>.json` (every SIP message and TC packet, timestamps; tokens redacted) and `ua-<n>.txt` (one line per message).

**The `nc` family (two MCVideo servers).** `mcv_cases_nc.py` needs a lab prepared with `--mcvideo-temporary-merge`
(`mcv_lab.py prepare <lab> --project <p> --mcvideo-temporary-merge`, or `MCVP_TEMPORARY_MERGE=1`): mcvideo-server
controls north (probe-a) and the temporary groups, mcvideo-south controls south (probe-b, probe-c, probe-n), the
non-controlling function of south in a temporary group session. Capture also covers mcvideo-south: its media (udp)
and its SIP (tcp 5060; server-to-server SIP does not pass sip-core): `Probe.extra_sip_messages('mcvideo-south')`,
`Context.tc_capture('mcvideo-south')`. It runs only when asked (`--family nc` or `--case MV.nc.<n>`); about 4.5
minutes (the talk time and a merge/split take most).

**The `xs` family (crafted peer functions).** `mcv_cases_xs.py` needs a lab prepared with `--cross-server`
(`mcv_lab.py prepare <lab> --project <p> --cross-server`, or `MCVP_CROSS_SERVER=1`; `mcv_lab.py xs <lab>` on a prepared
lab): mcvideo-server gets two configured peers on the probe container's address, `probe-ctl` (PSI
`sip:mcvideo-xs@<domain>`, SIP 5090: crafted UA slot 19) and `probe-ctl2` (`sip:mcvideo-xs2@<domain>`, 5089: slot 18),
the controlling functions of the copies of video-ext `video-remote`, `video-remotechat` (chat) and `video-remote2`, and
the participating functions of probe-y and probe-x (`participating_servers`). The case's UA for a peer signs in,
registers and authorises nothing (`token`/`register`/`authorize` false) and sends its own requests straight to
mcvideo-server ("direct": "mcvideo-server:5060", mcv_sip.py), so they come from a peer's address; only probe-ctl sends
(the server takes any request from the probe container's address as probe-ctl's). It runs only when asked
(`--family xs`), about 80 s; MV.xs.15 stops and starts the lab's gms container.

**The `ncg` family (non-controlling function in group calls, TS 24.281 9.2.1.5.x, 9.2.3.5.x).** `mcv_cases_ncg.py`
uses the same lab (lab-j, MV.ncg.1-7, 9 and 10, about 4 minutes) and a variant whose south group has a call policy
(`--south-policy '<json>'` or `MCVP_SOUTH_POLICY`: keys of the group's MCVideo `call_policy`, user names mapped to
MCVideo IDs, plus `"priority_policy_from": "<group>"` to copy a group's priority policy) for MV.ncg.6, 8 and 101-103;
the module docstring gives the policy. Each case is `na` on the other lab. Only when asked (`--family ncg`).

**The `peerctl` family (a scripted controlling function, TS 24.281 wave 8).** `mcv_cases_peerctl.py` runs on two
labs (its `LABS`): `pctl`, prepared `--split --peer-controller` (mcv_lab.py `peer_controller`: mcvideo-part-2, the
participating function of probe-b and probe-c, takes the crafted UA C in slot 15, SIP 5086, PSI
`sip:mcvideo-pctl@<domain>`, as its controlling function; MV.peerctl.1-2: a Warning and an mcvideo-info body in its
180, P-Answer-State in its 200 to an ad hoc INVITE, a Warning in its 200 to an ad hoc re-INVITE), and `xs`
(`--cross-server`; MV.peerctl.3-4: X requires 100rel in its INVITE to probe-a's participating function, X as probe-y's
participating function answers the non-controlling function with a reliable 183). UA spec key `prack_delay` (mcv_sip.py)
sends the PRACK of a reliable provisional response later. Run each lab's cases with `--case`; only when asked.

Run time: about 1.5-3 s per SIP-only case (sign-in, REGISTER, authorise, steps, log-off), 4-10 s with group calls
and transmission control. The 9 template cases take 30 s. A family of ~30 cases: 1-3 minutes.

Debugging: `ua-<n>.txt`, the server's JSON events (`lab-mcvp.sh compose logs --since 1m mcvideo-server | grep
'^{"event'`), the run's pcaps in `lab-mcvp/artifacts/mcvp-sip.pcap` and `mcvp-media.pcap`.

## Writing a case

```python
from mcv_probe import S, case, mc_warnings, ref, part, xml_text, VIDEO_INFO, LISTS

V = '24.281@19.6.0:'

@case('MV.calls.7', 'Private call INVITE without a resource list: 403 with warning 145')
def _(t):
    r = t.run(uas={'A': 'probe-a', 'B': 'probe-b'}, steps=[
        S.invite('no-list', S.info('private'), headers={'Answer-Mode': 'Auto'}),
    ])
    status, warned = r.status('no-list'), mc_warnings(r.final('no-list'))
    t.check('private call INVITE without a list', 'refused with 403 and warning 145',
            ref(V + '10.2.2.4.2/p3/2)'), status == 403 and any(code == 145 for code, _ in warned),
            '403, 145 unable to determine called party', f'{status} {warned}')
```

- **Id** `MV.<family>.<n>` (family from the id; the dashboard's test id is the directory name). Title: what the
  server must do. `slow=True` for cases over ~30 s (long timers); they run only with `--slow`.
- **`t.run(uas, steps, teardown=True, settle=1.0)`**: `uas` maps a UA name to a user (`'probe-a'`) or a dict
  `{'user': 'probe-a', 'affiliate': [group URIs], 'authorize': True, 'register': True, 'answer_mode':
  'automatic'}`. Before the steps every UA signs in, REGISTERs, authorises (PUBLISH poc-settings) and affiliates
  (PUBLISH presence) as the real client does; after them BYE, log-off and de-register. Several `t.run` per case are
  fine (`ua-1`, `ua-2`, ...).
- **`t.check(step, name, ref, result, expected, actual, note)`**: `result` True/False or `'pass' 'fail' 'remark'
  'unchecked' 'na'`. Checks are grouped by `step`. Case verdict: Fail if any check fails, else Pass if any passes
  (an `unchecked` check does not fail the case: say why in `note`). A failed check does not stop the case.
- **`ref(...)`** turns row ids into the BRIEF2 notation: `ref('24.281@19.6.0:9.2.1.4.2/p2/6)b)')` →
  `TS 24.281 9.2.1.4.2 p2 6)b)`; several ids → joined with `; `. One check per item (header present AND value right
  can be one check of one item). Plain text refs (`'TS 24.281 10.2.2.4.1'`) for plumbing checks without a row.
- A deviation is a **failing check** that stays (do not weaken it to make it pass; the gap goes to evidence with
  file:line). Put what the server does in `actual`, the reason in `note`.

### Step builders (`S`, all return the step dicts of `mcv_sip.py`; any key can be added with `**kw`)

| Builder | Sends |
|---|---|
| `S.info(session_type, request_uri, client_id='{{client_id}}', extra='', **elements)` | mcvideo-info XML (`emergency_ind='true'` → `<emergency-ind>true</emergency-ind>`; `extra` raw XML in `<mcvideo-Params>`) |
| `S.lists([uris])` | resource-lists XML |
| `S.invite(name, info, lists=None, ua='A', uri=PSI, sdp=None, extra_parts=())` | INVITE with SDP offer + parts |
| `S.group_call(name, group, session_type='prearranged')`, `S.private_call(name, target, automatic=True)`, `S.adhoc_call(name, [invitees])` | the three call INVITEs as the client sends them |
| `S.reinvite(name, dialog, sdp=None)`, `S.bye(name, dialog)`, `S.info_request(name, dialog, parts)` | in-dialog requests (`dialog` = name of an INVITE step or of an `expect` step) |
| `S.message(name, parts)`, `S.publish(name, event, parts)`, `S.subscribe(name, event, uri)`, `S.refer(name, refer_to, dialog=None)`, `S.request(name, method, ...)` | other requests |
| `S.cancel(of)`, `S.expect(name, method, ua='B', timeout=10, match=None)`, `S.rules(ua, *rules)` | CANCEL; wait for an incoming request; how to answer incoming requests |
| `S.tc(name, dialog, msg, fields)`, `S.tc_wait(name, dialog, msg, timeout=5, since='step'\|'dialog')`, `S.rtp(dialog, kind, count)`, `S.wait(s)` | transmission control, dummy RTP, pause |

Common request keys (`**kw`): `headers={'Accept-Contact': [...], 'P-Preferred-Identity': None}` (a value `None`
omits the header; a list repeats it), `omit=['Supported']`, `parts=[[type, text]]` or `body=` + `content_type=`,
`sdp={'fmtp': 'mc_queueing', 'omit_media': ['audio'], 'raw': '<whole SDP>', 'extra': 'a=...\r\n',
'video_direction': 'recvonly', 'profile': 'RTP/SAVP'}`, `wait='final'|'provisional'|'none'`, `timeout=`, `ack=False`, `request_uri=`,
`to=`, `from` (via `**{'from': ...}`; kamailio adds P-Asserted-Identity from the digest user). Placeholders in
any text: `{{token}} {{client_id}} {{mcvideo_id}} {{mcptt_id}} {{identity}} {{ip}} {{port}} {{psi}}`,
`{{ua:B:mcvideo_id}}`. Answer rules: `dict(method='INVITE', status=486, warning='399 probe-b "busy"', delay=2,
provisional=[180], headers={...}, parts=[...], match=regex, count=1)`; `status=None` never answers. The default
answers: INVITE 200 with an SDP answer (keeping the offer's MCVideo fmtp with its own `mc_transmission_ssrc`), all
else 200. The full step reference is the docstring of `mcv_sip.py`.

Transmission control: `S.tc('req', 'call', 'Transmission Request', [('Transmission Priority', 1)])`. Names of
messages and fields: `mcv_tc.TYPES`, `mcv_tc.FIELDS`. The SSRC sent is the server's `mc_transmission_ssrc` (the
server drops other SSRCs silently). `dialog` = an INVITE step of that UA, or an `expect` step for a terminating UA.

### Reading the outcome (`Run`)

`r.status(step)`, `r.final(step)`, `r.responses(step)`, `r.sent(step)`, `r.received(expect_step)`,
`r.incoming(ua='B', method='NOTIFY')`, `r.in_dialog(step)`, `r.answer(request)`, `r.tc(ua='A', msg=...)`,
`r.tc_of(tc_step)`, `r.ua('A')` (identities: `mcvideo_id`, `client_id`, `ip`, ...), `r.errors` (crafted UA
exceptions; printed by the driver). A message dict: `line method uri status headers{lower-case name: [values]} body
raw call_id cseq time ua dir`. Helpers: `header(m, 'Warning')`, `headers(m, name)`, `warnings(m)` →
`[(code, agent, text)]`, `mc_warnings(m)` → `[(code, text)]` of the `399` MC warnings, `part(m, VIDEO_INFO)`,
`parts(m)`, `xml_text(text, 'session-type')`, `xml_attr(text, tag, attr)`, `xml_all`, `sdp(m)`, `sdp_fmtp(text)`,
`sdp_media(text)`, `tc_field(entry, 'Reject Cause')`, `tc_fields(entry)`. Lab: `t.lab.mcvideo_id('probe-b')`,
`t.lab.groups`, `t.lab.users`, `t.lab.domain`; captures: `t.sip_capture()` (both legs at the SIP core, also the
server's requests to real clients), `t.tc_capture()` (UDP at the MCVideo server since the case began).

## Server behaviour worth knowing (as found)

- The server answers the participating function's checks first: a group call for a group that does not exist is
  refused **403 / 120 not affiliated**, not 404 / 163 (MV.group.1 fails on it).
- A group call needs two participants to start: alone, the originator gets 480. When the second leaves, the call is
  released (BYE to the last one), so the lone-participant TC state (cause #3) is not reached that way (MV.tc.1).
- A location-info body must be valid (`<minimumIntervalLength>`, `<TriggeringCriteria>`) or the MESSAGE is a 400
  before any 24.281 check.
- After authorisation the server sends each UA a MESSAGE (answered 200 by default).
- The MCVideo server's SIP requests reach a probe on its own TCP port (kamailio opens a new connection to the
  Contact); Record-Route `<sip:sip-core;transport=tcp;lr=on>`.

## Evidence

`/home/ab/openmcx/worktrees/mcv-checks/probe/evidence.csv` (`req_id,route,evidence,reason`); route `probe`: evidence
`MV.<family>.<n> <check name>`, `gap`: reason with the server's file:line. See BRIEF2.md for the other routes.

## Dashboard

`conformance-dashboard/cdash/tests.py` matches the run directories of service `mcvsrv` with `mcvsrv-\d{8}-\d{6}`:
`mcvsrv-probe-<ts>` is **not** picked up yet. Fix (dashboard side): `runs = "mcvsrv-(probe-)?\\d{8}-\\d{6}"` for
the `mcvsrv` service in `config/tests.toml`, or a second service with prefix `mcvsrv-probe-`.
