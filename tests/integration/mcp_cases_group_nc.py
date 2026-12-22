#
# OpenMCS Licence Information : AGPL-3.0-or-later
#

"""Active MCPTT server probe, family group, the non-controlling function's cases (imported by mcp_cases_group.py):

- MP.group.200-299 the group call procedures of the non-controlling MCPTT function of a constituent group of a
  temporary group (TS 24.379 clauses 10.1.1.5.x), the controlling function's INVITE to it (clauses 10.1.1.4.1.2,
  10.1.1.4.2 step 14 f)) and the relay of the conference event package between the two functions (clauses 10.1.3.4.x,
  10.1.3.5.x); the group.csv rows of route nc. Lab: lab-mcpp.sh --temporary-merge (lab-mcpp-nc, project mcppn):
  mcptt-server controls north (alice, bob, probe-a) and the temporary groups and is the participating function of
  every user; mcptt-south controls south (client-c, client-d, probe-b, probe-c, probe-n; call policy with the
  <on-network-required> member client-c, TNG1 8 s, "proceed"). A temporary group of north and south is formed by
  client-a (XCAP temporary-create, as temporary_group_merge_scenario.py does) and deleted at the end of the case. The
  SIP between the two servers does not pass the SIP core: it is read from the capture at mcptt-south
  (t.sip_capture('mcptt-south')).

Ports of the MCVideo cases MV.ncg.1-12, MV.ncg.101 (mcv_cases_ncg.py) and of the subscription checks of MV.nc.1 and
MV.nc.8 (mcv_cases_nc.py), the SIP part: the floor control of TS 24.380 (clauses 6.3, 6.5) is the floor family's,
the rows that only ask for the media plane interaction are left out. The real clients of south (client-c, client-d)
leave south for a case that wants only the probes to answer (ProbesOnly; client-c is then not invited, so that
mcptt-south awaits no required member), and come back after it. MCVideo's lab-j-pol cases MV.ncg.102 (a required
member's refusal with warning 196) and MV.ncg.103 (the conference state and initiation rules of south's group
document) have no MCPTT lab: the nc lab's south has no such rules and its required member is a real client.
Each case records one 'na' check on another lab.

Specifications: TS 24.379 V19.7.0 (Rel-19), TS 24.380 V19.2.0 (Rel-19).
"""

import json
import re
import threading
import time

import mcp_ext as X
from mcv_probe import MCPTT_INFO, SDP, S, case, header, headers, mc_warnings, part, sdp_fmtp, sdp_media, warnings, \
    xml_all, xml_root

R = X.R
NORTH_SERVER, SOUTH_SERVER = 'mcptt-server', 'mcptt-south'
PSI = 'sip:mcptt@mcx.test'
ICSI = 'urn:urn-7:3gpp-service.ims.icsi.mcptt'
ICSI_TAG = 'urn%3Aurn-7%3A3gpp-service.ims.icsi.mcptt'
ICSI_AC, PTT_AC = X.ICSI_AC, X.PTT_AC
FLOOR_MIME = 'application/vnd.3gpp.mcptt-floor-request+xml'
FLOOR_PACKAGE = 'g.3gpp.mcptt-floor-request'
CONF = 'application/conference-info+xml'
USERS = {'A': 'probe-a', 'B': 'probe-b', 'C': 'probe-c', 'N': 'probe-n'}


# ------------------------------------------------------------------------------
# The two-server lab (helpers of mcp_cases_session_nc.py and mcv_cases_ncg.py)
def nc_lab(t):
    """True on the temporary-merge lab; else one 'na' check."""
    if 'mcptt-south' in json.loads(t.lab.compose_file.read_text()).get('services', {}):
        return True
    t.check('lab', 'the temporary-merge lab (mcptt-south)', 'TS 24.379 10.1.1.5', 'na', 'nc lab', 'another lab',
            'run with --case on the temporary-merge lab')
    return False


def gid(t, name):
    return f'sip:operations-{name}@{t.lab.domain}'


def psi(t, service):
    return json.loads((t.lab.directory / 'generated' / f'{service}.json').read_text())['mcptt']['service_uri']


def status(t, service):
    try:
        return json.loads((t.lab.directory / 'artifacts' / service / 'status.json').read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def until(predicate, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.2)
    return False


def xcap(t, text):
    """An XCAP command of client-a (temporary-create / temporary-delete) and its answer (status.json xcap_last)."""
    before = (status(t, 'client-a').get('xcap_last') or {}).get('seq', 0)
    error = t.client('client-a', text)
    if error:
        raise RuntimeError(f'client-a {text}: {error}')
    found = {}
    until(lambda: found.update((status(t, 'client-a').get('xcap_last') or {})) or found.get('seq', 0) > before, 30)
    return found


def formed(t, tgi):
    held = (status(t, NORTH_SERVER).get('regroups') or {}).get(tgi) or {}
    south = (status(t, SOUTH_SERVER).get('regroups') or {}).get(tgi) or {}
    return bool(held.get('controlling') and held.get('temporary') and south.get('temporary')
                and not south.get('controlling')
                and (status(t, SOUTH_SERVER).get('regrouped_groups') or {}).get(gid(t, 'south')) == tgi)


def call_on(t, service, group):
    value = status(t, service).get('sessions') or []
    calls = list(value.values()) if isinstance(value, dict) else value
    return next((c for c in calls if isinstance(c, dict) and c.get('group_id') == group), {})


def quiet_south(t, timeout=90):
    """Wait until a call of south left by an earlier case has ended and no group is regrouped."""
    until(lambda: not call_on(t, SOUTH_SERVER, gid(t, 'south'))
          and not (status(t, SOUTH_SERVER).get('regrouped_groups') or {}), timeout)


class Temporary:
    """A temporary group of north and south for the case (formed by client-a, deleted at the end, as MCVideo's
    mcv_cases_nc.Temporary)."""

    def __init__(self, t, name='temp-new'):
        self.t, self.name, self.tgi = t, name, gid(t, name)

    def __enter__(self):
        if formed(self.t, self.tgi):  # left by an earlier case
            self.__exit__()
        answer = xcap(self.t, f'temporary-create {self.name} {self.tgi} {gid(self.t, "north")},{gid(self.t, "south")}')
        if answer.get('status') != 200 or not until(lambda: formed(self.t, self.tgi), 30):
            raise RuntimeError(f'temporary group {self.tgi} not formed: {answer}')
        return self.tgi

    def __exit__(self, *exc):
        try:
            xcap(self.t, f'temporary-delete {self.name}')
            until(lambda: not (status(self.t, SOUTH_SERVER).get('regrouped_groups') or {}), 30)
        except Exception as error:  # the next case forms its own
            print(f'  temporary-delete {self.name}: {error}', flush=True)


class ProbesOnly:
    """client-c and client-d (real clients, members of south) leave south for the case, so that only the probes
    answer for it (MCVideo's real_clients_off), and affiliate again at the end. `keep`: roles that stay."""

    def __init__(self, t, keep=()):
        self.t, self.roles = t, [r for r in ('client-c', 'client-d') if r not in keep]

    def __enter__(self):
        for role in self.roles:
            self.t.client(role, 'deaffiliate')
        until(lambda: not any(status(self.t, role).get('affiliated') for role in self.roles), 10)
        time.sleep(1)
        return self

    def __exit__(self, *exc):
        for role in self.roles:
            self.t.client(role, 'affiliate')
        until(lambda: all(status(self.t, role).get('affiliated') for role in self.roles), 10)


def assoc(group):
    """<associated-group-id> of a client's INVITE to a temporary group (the constituent group it calls from)."""
    return f'<associated-group-id>{group}</associated-group-id>'


def affiliation(t, name, ua, groups):
    """An affiliation PUBLISH of the UA (TS 24.379 clause 9.2.1.2) for the groups, as the crafted UA's own."""
    pidf = ('<?xml version="1.0"?><presence xmlns="urn:ietf:params:xml:ns:pidf" '
            'xmlns:mc="urn:3gpp:ns:mcpttPresInfo:1.0" entity="{{mcptt_id}}"><tuple id="{{client_id}}"><status>'
            + ''.join(f'<mc:affiliation group="{g}"/>' for g in groups)
            + f'</status></tuple><mc:p-id>{name}-{int(time.time() * 1000)}</mc:p-id></presence>')
    return S.publish(name, 'presence', [[MCPTT_INFO, S.info(None, '{{mcptt_id}}')], ['application/pidf+xml', pidf]],
                     ua=ua)


def south_affiliation(t, south=('B', 'C'), groups=None):
    """The affiliation of the south probes to south as the real client makes it: a subscription to its own
    affiliation status, then the PUBLISH; mcptt-server, their participating function, passes it to mcptt-south."""
    steps = []
    for n in south:
        steps += [S.subscribe(f'{n.lower()}-own', 'presence', PSI, ua=n),
                  affiliation(t, f'{n.lower()}-aff', n, groups or [gid(t, 'south')])]
    return steps + [S.wait(1.5)]


def uas(t, tgi, south=('B', 'C'), **extra):
    """probe-a affiliated to north and the temporary group; the south probes sign in unaffiliated and affiliate to
    south in their first steps (south_affiliation)."""
    users = {'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi])}
    for n in south:
        users[n] = dict(user=USERS[n], **extra.get(n, {}))
    return users


def sub_conf(name, ua, target, group, **kw):
    """A client's SUBSCRIBE to the conference event package of its session (TS 24.379 clause 10.1.3.2)."""
    return S.subscribe(name, 'conference', target, ua=ua, parts=[[MCPTT_INFO, S.info(None, group)]], accept=CONF,
                       headers={'Accept-Contact': [ICSI_AC, PTT_AC]}, **kw)


def in_background(t, **kw):
    """t.run in a thread (for real-client commands interleaved with the crafted UAs); join() returns the Run."""
    out = {}
    thread = threading.Thread(target=lambda: out.__setitem__('run', t.run(**kw)), daemon=True)
    thread.start()

    def join():
        thread.join(timeout=400)
        return out.get('run')
    return join


def info_elements(m):
    """{local name: text} of the mcptt-info body of a message (first occurrence of each element)."""
    root = xml_root(part(m, MCPTT_INFO)) if m else None
    out = {}
    if root is not None:
        for e in root.iter():
            name = e.tag.rsplit('}', 1)[-1]
            if name not in ('mcpttinfo', 'mcptt-Params', 'mcpttURI', 'mcpttString', 'mcpttBoolean', 'anyExt'):
                out.setdefault(name, ''.join(e.itertext()).strip())
    return out


def tokens(m, name):
    return [x.strip() for x in ','.join(headers(m, name) if m else []).split(',') if x.strip()]


def contact_tags(m):
    c = header(m, 'contact') if m else ''
    return c, '+g.3gpp.mcptt' in c, f'+g.3gpp.icsi-ref="{ICSI_TAG}"' in c


def contact_uri(m):
    found = re.search(r'<([^>]+)>', header(m, 'contact') if m else '')
    return found[1] if found else None


def pai(m):
    return (header(m, 'p-asserted-identity') or '').strip('<>') if m else None


def code(m):
    try:
        return int(m['line'].split()[1]) if m and not m['request'] else None
    except (IndexError, ValueError):
        return None


def connection(m):
    found = re.search(r'(?m)^c=IN IP4 (\S+)', part(m, SDP) if m else '')
    return found[1] if found else None


def media_kinds(m):
    return sorted(x['media'] for x in sdp_media(part(m, SDP))) if m else []


def uri_of(m):
    return m['line'].split()[1] if m and m['request'] else None


def conf_users(m):
    return [u.get('entity') for u in xml_all(part(m, CONF), 'user')] if m else []


def notifies(r, ua, dialog):
    """The NOTIFYs a UA received in the dialog of its subscription step."""
    sub = r.final(dialog)
    if not sub:
        return []
    return [m for m in r.incoming(ua=ua, method='NOTIFY') if m.get('call_id') == sub.get('call_id')]


def initial(m):
    return ';tag=' not in (header(m, 'to') or '')


class View:
    """The SIP at mcptt-south since the case began (its requests to and from mcptt-server, which is also the
    participating function of the probes)."""

    def __init__(self, t, server=SOUTH_SERVER):
        self.t, self.server = t, server
        self.sip = t.sip_capture(server)
        self.ip = t.probe.extra_media[server][1] if server in t.probe.extra_media else None

    def requests(self, method, sent_by=None):
        return [m for m in self.sip if m['request'] and m['line'].split()[0] == method
                and (sent_by is None or sent_by in header(m, 'via'))]

    def responses(self, request):
        if request is None:
            return []
        return [m for m in self.sip if not m['request'] and header(m, 'call-id') == header(request, 'call-id')
                and header(m, 'cseq') == header(request, 'cseq')]

    def response(self, request, status=200):
        return next((m for m in self.responses(request) if code(m) == status), None)

    def final(self, request):
        return next((m for m in self.responses(request) if (code(m) or 0) >= 200), None)

    def in_call(self, request, method, sender=None):
        """Requests of a method in the dialog of `request` (its Call-ID), sent by `sender` (a Via host) if given."""
        if request is None:
            return []
        return [m for m in self.requests(method, sender) if header(m, 'call-id') == header(request, 'call-id')]

    def link_invite(self, tgi):
        """The controlling function's INVITE to mcptt-south for south (the temporary group in <mcptt-calling-group-id>),
        the last one."""
        found = [m for m in self.requests('INVITE', NORTH_SERVER) if initial(m)
                 and info_elements(m).get('mcptt-calling-group-id') == tgi]
        return found[-1] if found else None

    def invite_to(self, user_id, sent_by=SOUTH_SERVER):
        """The INVITE from `sent_by` naming the user in <mcptt-request-uri> (or the Request-URI), the last one."""
        found = [m for m in self.requests('INVITE', sent_by) if initial(m)
                 and (user_id in m['line'] or info_elements(m).get('mcptt-request-uri') == user_id)]
        return found[-1] if found else None

    def calls_from(self, user_id, tgi, sent_by):
        """Initial INVITEs from `sent_by` for a call of the user on the temporary group."""
        return [m for m in self.requests('INVITE', sent_by) if initial(m)
                and info_elements(m).get('mcptt-calling-user-id') == user_id
                and info_elements(m).get('mcptt-request-uri') == tgi]


def dump_sip(t, v, name='sip-south.txt'):
    """The SIP at mcptt-south, one line per message, beside the verdict."""
    lines = [f"{m['time']:.3f} {m['line'][:100]} | via {header(m, 'via')[:40]} | call-id {header(m, 'call-id')[:20]} "
             f"| cseq {header(m, 'cseq')}" for m in v.sip]
    directory = t.probe.out_dir / t.case.id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text('\n'.join(lines) + '\n')


class Regroup(threading.Thread):
    """client-a forms the temporary group once `ready()` holds (a call of south is in progress), and deletes it `hold`
    seconds after mcptt-south joined that call to the temporary group session (joined=True) or after forming it."""

    def __init__(self, t, name, hold, ready, joined=True):
        super().__init__(daemon=True)
        self.t, self.name, self.tgi, self.hold, self.ready, self.joined = t, name, gid(t, name), hold, ready, joined
        self.formed = self.merged = None
        self.error = ''

    def run(self):
        t, south = self.t, gid(self.t, 'south')
        try:
            if not until(self.ready, 40):
                self.error = f'the call of south never got ready: {call_on(t, SOUTH_SERVER, south)}'
                return
            answer = xcap(t, f'temporary-create {self.name} {self.tgi} {gid(t, "north")},{south}')
            if answer.get('status') != 200 or not until(lambda: formed(t, self.tgi), 30):
                self.error = f'not formed: {answer}'
                return
            self.formed = time.time()
            if self.joined:
                if not until(lambda: (call_on(t, SOUTH_SERVER, south).get('non_controlling') or {}).get('merged')
                             is True, 60):
                    self.error = 'the call of south was not joined'
                    return
                self.merged = time.time()
            time.sleep(self.hold)
            xcap(t, f'temporary-delete {self.name}')
            until(lambda: not (status(t, SOUTH_SERVER).get('regrouped_groups') or {}), 30)
        except Exception as error:  # reported by the case
            self.error = f'{type(error).__name__}: {error}'


def regroup_cleanup(t, rg):
    rg.join(60)
    if formed(t, rg.tgi):
        xcap(t, f'temporary-delete {rg.name}')


# ------------------------------------------------------------------------------
@case('MP.group.200', 'A call on a temporary group through the non-controlling function: the controlling function\'s '
                      'INVITE, the 183 and 200 (OK) to it after the first client answers, NOTIFYs to the subscribers '
                      'on a later answer, the conference subscription relay in both directions, the release')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south, north = gid(t, 'south'), gid(t, 'north')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            # probe-b: a reliable 183 (RFC 3262), then 200 after 2.5 s; probe-c answers after 6 s.
            S.rules('B', dict(method='INVITE', provisional=[dict(status=183, headers={'Require': '100rel',
                                                                                      'RSeq': '1'})], delay=2.5)),
            S.rules('C', dict(method='INVITE', delay=6)),
            S.group_call('call', tgi, info_extra=assoc(north)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.expect('c-inv', 'INVITE', ua='C', timeout=12),
            S.wait(0.5),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(1),
            # probe-a subscribes at the controlling function (TS 24.379 clause 10.1.3.4.1 step 5).
            sub_conf('a-sub', 'A', '{{target:call}}', tgi),
            S.wait(7),
            sub_conf('c-sub', 'C', '{{target:c-inv}}', south),
            S.wait(3),
            # probe-b ends its subscription (TS 24.379 clause 10.1.3.5.4), probe-c's stays
            S.request('b-unsub', 'SUBSCRIBE', ua='B', dialog='b-sub', headers={'Event': 'conference', 'Expires': '0'}),
            S.wait(1),
            S.bye('a-bye', 'call'),
            S.wait(3),
        ], timeout=240)
        v = View(t)
        dump_sip(t, v)
    a_id, b_id, c_id = (t.lab.mcptt_id(u) for u in ('probe-a', 'probe-b', 'probe-c'))
    ctl_psi, south_psi = psi(t, NORTH_SERVER), psi(t, SOUTH_SERVER)
    link = v.link_invite(tgi)
    lres = v.responses(link)
    l183 = [m for m in lres if code(m) == 183]
    l200 = next((m for m in lres if code(m) == 200), None)
    li = info_elements(link)

    step = 'the controlling function invites south through its non-controlling function (TS 24.379 10.1.1.4.1.2)'
    contact, accepts = (header(link, 'contact') if link else ''), (headers(link, 'accept-contact') if link else [])
    t.check(step, 'an INVITE of clause 6.3.3.1.2: Contact a session identity with g.3gpp.mcptt, isfocus and the '
            'ICSI; Accept-Contact g.3gpp.mcptt and the ICSI (require, explicit); the ICSI asserted; Supported timer',
            R('10.1.1.4.1.2/p1/1)'), link is not None and '+g.3gpp.mcptt' in contact and 'isfocus' in contact
            and ICSI_TAG in contact and any('+g.3gpp.mcptt' in a and 'require' in a and 'explicit' in a
                                            and 'icsi-ref' not in a for a in accepts)
            and any(f'icsi-ref="{ICSI_TAG}"' in a and 'require' in a and 'explicit' in a for a in accepts)
            and ICSI in (header(link, 'p-asserted-service') or '') and 'timer' in tokens(link, 'supported'),
            'the header fields of clause 6.3.3.1.2', f'Contact {contact}; Accept-Contact {accepts}; '
            f'P-Asserted-Service {header(link, "p-asserted-service") if link else None}; '
            f'Supported {tokens(link, "supported")}')
    t.check(step, 'P-Asserted-Identity: the PSI of the controlling function', R('10.1.1.4.1.2/p1/3)'),
            link is not None and pai(link) == ctl_psi, ctl_psi, pai(link),
            'both MCPTT servers of the lab have the PSI sip:mcptt@mcx.test')
    t.check(step, '<mcptt-calling-group-id> the temporary group the controlling function serves',
            R('10.1.1.4.1.2/p1/4)b)'), li.get('mcptt-calling-group-id') == tgi, tgi, li.get('mcptt-calling-group-id'))
    t.check(step, 'Recv-Info: g.3gpp.mcptt-floor-request', R('10.1.1.4.1.2/p1/5)'),
            FLOOR_PACKAGE in tokens(link, 'recv-info'), FLOOR_PACKAGE, header(link, 'recv-info') if link else None)
    a_inv = r.sent('call')
    lf = sdp_fmtp(part(link, SDP), 'MCPTT') if link else {}
    t.check(step, 'an SDP offer of clause 6.3.3.1.1 from the originator\'s offer: its media types, the controlling '
            'function\'s address, an mc_floor_ssrc of its own', R('10.1.1.4.1.2/p1/7)'),
            bool(media_kinds(link)) and media_kinds(link) == media_kinds(a_inv)
            and connection(link) == t.probe.server_ip and bool(lf.get('mc_floor_ssrc')),
            f'media {media_kinds(a_inv)}, c= {t.probe.server_ip}, mc_floor_ssrc',
            f'media {media_kinds(link)}, c= {connection(link)}, fmtp {lf}')

    step = 'mcptt-south starts the call of south for the temporary group session (TS 24.379 clause 10.1.1.5.2.2)'
    sess = call_on(t, SOUTH_SERVER, south)
    inv_b, inv_c = v.invite_to(b_id), v.invite_to(c_id)
    invited = [info_elements(m).get('mcptt-request-uri') for m in v.requests('INVITE', SOUTH_SERVER)
               if initial(m) and info_elements(m).get('mcptt-calling-group-id') == tgi]
    t.check(step, 'no call of south was ongoing: a new call is started (the steps of clause 10.1.1.5.2.2)',
            R('10.1.1.5.2.1/p2'), inv_b is not None and inv_c is not None and l200 is not None,
            'south\'s members invited, the controlling function answered', f'invited {invited}; 200 {bool(l200)}')
    t.check(step, 'the group document of south (<mcptt-request-uri>) is used: its members are invited, not north\'s',
            R('10.1.1.5.2.2/p1/6)'), b_id in invited and c_id in invited and a_id not in invited,
            f'{b_id}, {c_id} and not {a_id}', invited)
    t.check(step, 'each member determined is invited (clause 10.1.1.5.1, the INVITE of clause 6.3.4.1.2)',
            R('10.1.1.5.2.2/p1/12)', '10.1.1.5.1/p2/1)'), inv_b is not None and inv_c is not None,
            'INVITEs to probe-b and probe-c', invited, 'the INVITE of clause 6.3.4.1.2 itself: MP.session.200')
    t.check(step, 'each INVITE has an SDP offer from the controlling function\'s (clause 6.3.4.1.1): the same media, '
            'mcptt-south\'s address', R('10.1.1.5.1/p2/2)'), bool(media_kinds(inv_b))
            and media_kinds(inv_b) == media_kinds(link) and connection(inv_b) == v.ip,
            f'{media_kinds(link)} at {v.ip}', f'{media_kinds(inv_b)} at {connection(inv_b)}')
    t.check(step, 'each INVITE is sent towards the terminating network (TS 24.229): it reaches the client through '
            'its participating function', R('10.1.1.5.1/p2/3)'),
            r.received('b-inv') is not None and r.received('c-inv') is not None, 'the INVITEs at probe-b and probe-c',
            (r.received('b-inv') is not None, r.received('c-inv') is not None))

    step = 'probe-b answers 183 with 100rel, then 200 after 2.5 s; probe-c 200 after 6 s'
    rel = [m for m in v.responses(inv_b) if code(m) == 183 and '100rel' in tokens(m, 'require')]
    prack_s = v.in_call(inv_b, 'PRACK', SOUTH_SERVER)
    t.check(step, 'a 183 with the option tag "100rel" reaching mcptt-south is acknowledged with a PRACK',
            R('10.1.1.5.1/p3/1)'), (bool(prack_s) if rel else 'na'), 'PRACK from mcptt-south',
            f'{len(rel)} reliable 183 at mcptt-south, {len(prack_s)} PRACK from it; '
            f'{len(r.incoming(ua="B", method="PRACK"))} PRACK at probe-b',
            '' if rel else 'probe-b\'s reliable 183 is acknowledged by its participating function (mcptt-server), '
            'whose 183s to mcptt-south are not reliable: no lab makes the non-controlling function receive one')
    client_res = [m for m in v.responses(inv_b) + v.responses(inv_c) if (code(m) or 0) > 100]
    first_client = min((m['time'] for m in client_res), default=None)
    first_link = min((m['time'] for m in lres if (code(m) or 0) > 100), default=None)
    t.check(step, 'no response (other than 100) to the controlling function before the first provisional or 200 '
            'response of a client', R('10.1.1.5.2.2/p2'), first_client is not None and first_link is not None
            and first_link >= first_client - 0.01, 'the first response on the link after the first client answer',
            f'client first {first_client}, link first {first_link}; link {[code(m) for m in lres]}',
            'the <on-network-required> member client-c is not affiliated (ProbesOnly) and not invited: mcptt-south '
            'sends no 183 of step 10 at once')
    s183 = l183[0] if l183 else None
    c_, has_ptt, has_icsi = contact_tags(s183)
    t.check(step, 'on the first 18x (no P-Answer-State) a 183 of clause 6.3.4.2.2.1 goes to the controlling function: '
            'Contact with g.3gpp.mcptt and the ICSI, P-Asserted-Identity the PSI of mcptt-south, Supported tdialog',
            R('10.1.1.5.2.2/p3/1)', '10.1.1.5.2.2/p3/2)'), s183 is not None and has_ptt and has_icsi
            and pai(s183) == south_psi and 'tdialog' in tokens(s183, 'supported'), '183 with those header fields',
            f'{len(l183)} 183; Contact {c_}; PAI {pai(s183)}; Supported {tokens(s183, "supported")}')
    b200 = v.response(inv_b)
    c_, has_ptt, has_icsi = contact_tags(l200)
    t.check(step, 'on the first 200 of a client a 200 (OK) of clause 6.3.4.2.2.2 (Contact with g.3gpp.mcptt and the '
            'ICSI, the PSI of mcptt-south asserted) with an SDP answer to the offer goes to the controlling function',
            R('10.1.1.5.2.2/p5/1)', '10.1.1.5.2.2/p5/2)', '10.1.1.5.2.2/p5/4)'),
            l200 is not None and b200 is not None and l200['time'] >= b200['time'] - 0.01 and has_ptt and has_icsi
            and pai(l200) == south_psi and bool(media_kinds(l200)) and media_kinds(l200) == media_kinds(link),
            '200 with an SDP answer, after probe-b\'s 200', f'link 200 {l200["time"] if l200 else None}, probe-b 200 '
            f'{b200["time"] if b200 else None}; Contact {c_}; PAI {pai(l200)}; media {media_kinds(l200)}')
    acks = v.in_call(inv_b, 'ACK', SOUTH_SERVER)
    t.check(step, 'probe-b\'s 200 (OK) is acknowledged (TS 24.229)', R('10.1.1.5.1/p4/1)'),
            b200 is not None and bool(acks), 'ACK from mcptt-south', f'200 {b200 is not None}, {len(acks)} ACK')
    c200 = v.response(inv_c)
    b_notes = notifies(r, 'B', 'b-sub')
    after_c = [m for m in b_notes if c200 and m['time'] >= c200['time'] - 0.05 and c_id in conf_users(m)]
    t.check(step, 'probe-c\'s later 200 brings a NOTIFY (a notification package of clause 6.3.4.3) to the subscribed '
            'probe-b naming probe-c', R('10.1.1.5.1/p4/4)', '10.1.3.5.2/p2/1)', '10.1.3.5.2/p2/2)'),
            r.status('b-sub') == 200 and bool(after_c), 'a NOTIFY to probe-b after probe-c\'s 200, with probe-c',
            f'b-sub {r.status("b-sub")}; {len(b_notes)} NOTIFY, {len(after_c)} after probe-c answered')

    step = 'probe-b subscribes to the conference event package at mcptt-south (TS 24.379 clause 10.1.3.5.1)'
    t.check(step, 'the SUBSCRIBE is handled (RFC 6665): 200 (OK)', R('10.1.3.5.1/p2/2)'), r.status('b-sub') == 200,
            200, r.status('b-sub'))
    t.check(step, 'the subscription is kept: the NOTIFYs of the call go on to probe-b in its dialog',
            R('10.1.3.5.1/p2/3)'), len(b_notes) >= 2, 'more than one NOTIFY in the dialog', len(b_notes))
    first_note = b_notes[0] if b_notes else None
    t.check(step, 'a NOTIFY with a notification package of clause 6.3.4.3 follows the SUBSCRIBE', R('10.1.3.5.1/p2/4)'),
            first_note is not None and bool(part(first_note, CONF)), 'a NOTIFY with conference-info',
            f'{len(b_notes)} NOTIFY')
    up = [m for m in v.requests('SUBSCRIBE', SOUTH_SERVER) if header(m, 'event') == 'conference' and initial(m)]
    t.check(step, 'the first client subscription brings mcptt-south\'s own SUBSCRIBE to the controlling function; '
            'probe-c\'s later one none more', R('10.1.3.5.1/p2/5)'), len(up) == 1, 'one SUBSCRIBE from mcptt-south',
            f'{len(up)} SUBSCRIBE (c-sub {r.status("c-sub")})')
    u = up[0] if up else None
    ui = info_elements(u)
    step = 'mcptt-south\'s SUBSCRIBE to the controlling function (TS 24.379 clause 10.1.3.5.3)'
    t.check(step, 'the ICSI in P-Asserted-Service', R('10.1.3.5.3/p1/3)'),
            (header(u, 'p-asserted-service') if u else '') == ICSI, ICSI,
            header(u, 'p-asserted-service') if u else None)
    acs = headers(u, 'accept-contact') if u else []
    t.check(step, 'Accept-Contact g.3gpp.icsi-ref with the MCPTT ICSI, require, explicit', R('10.1.3.5.3/p1/4)'),
            any(f'icsi-ref="{ICSI_TAG}"' in a and 'require' in a and 'explicit' in a for a in acs), ICSI_AC, acs)
    t.check(step, 'Expires 4294967295', R('10.1.3.5.3/p1/5)'), (header(u, 'expires') if u else None) == '4294967295',
            '4294967295', header(u, 'expires') if u else None)
    t.check(step, 'Accept application/conference-info+xml', R('10.1.3.5.3/p1/6)'),
            CONF in (header(u, 'accept') if u else ''), CONF, header(u, 'accept') if u else None)
    t.check(step, '<mcptt-request-uri> the temporary group, <mcptt-calling-group-id> south',
            R('10.1.3.5.3/p1/7)a)', '10.1.3.5.3/p1/7)b)'), ui.get('mcptt-request-uri') == tgi
            and ui.get('mcptt-calling-group-id') == south, f'{tgi}, {south}', ui or 'no SUBSCRIBE')
    dialogs = {header(m, 'call-id') for m in v.sip if m['request'] and m['line'].split()[0] in ('INVITE', 'SUBSCRIBE')
               and m is not u}
    t.check(step, 'a new SIP dialog (initial SUBSCRIBE, a Call-ID of its own, no To tag)',
            R('10.1.3.5.3/p1/1)', '10.1.3.5.3/p1/8)'), u is not None and header(u, 'call-id') not in dialogs,
            'a new Call-ID, no To tag', f'{header(u, "call-id") if u else None} To {header(u, "to") if u else None}')
    u_ok = next((m for m in v.responses(u) if 200 <= (code(m) or 0) < 300), None)
    link_session = contact_uri(link)
    t.check(step, 'the Request-URI is the temporary MCPTT session identity cached from the Contact of the controlling '
            'function\'s INVITE (NOTE 1 of clause 10.1.3.5.3), and the controlling function accepts it',
            R('10.1.3.5.3/p1/2)', '10.1.1.5.2.2/p1/7)'), u is not None and link_session is not None
            and uri_of(u) == link_session and u_ok is not None, link_session or 'the INVITE\'s Contact',
            f'{uri_of(u)}, answered {code(u_ok)}')
    up_notes = [m for m in v.requests('NOTIFY', NORTH_SERVER) if u and header(m, 'call-id') == header(u, 'call-id')]
    up_ans = [code(m) for n in up_notes for m in v.responses(n)]
    t.check(step, 'the 2xx is taken (RFC 6665): the dialog goes on with the controlling function\'s NOTIFYs',
            R('10.1.3.5.3/p2'), u_ok is not None and bool(up_notes), '2xx, then NOTIFYs in the dialog',
            f'{code(u_ok)}; {len(up_notes)} NOTIFY')
    t.check(step, 'each NOTIFY of the controlling function is answered 200 (RFC 6665)', R('10.1.3.5.3/p3/1)'),
            bool(up_notes) and up_ans.count(200) >= len(up_notes), '200 to each', up_ans)
    merged = [m for m in b_notes if a_id in conf_users(m)]
    t.check(step, 'the conference information of the controlling function is stored and passed on: probe-b\'s NOTIFYs '
            'name probe-a of north', R('10.1.3.5.3/p3/2)'), bool(merged), f'{a_id} in a NOTIFY to probe-b',
            [conf_users(m) for m in b_notes])
    mn = merged[-1] if merged else None
    t.check(step, 'the NOTIFY to the client is mcptt-south\'s own (clause 6.3.4.3): <mcptt-calling-group-id> south, '
            'the controlling function not a user', R('10.1.3.5.3/p3/3)'),
            mn is not None and info_elements(mn).get('mcptt-calling-group-id') == south
            and not any((x or '').startswith('sip:mcptt@') or x == tgi for x in conf_users(mn)),
            f'calling group {south}, no user for the controlling function', f'{info_elements(mn)} {conf_users(mn)}')

    step = ('probe-a subscribes to the conference event package at the controlling function (TS 24.379 clauses '
            '10.1.3.4.1, 10.1.1.4.1.2 and 10.1.3.4.3)')
    # the controlling function's own SUBSCRIBE: no <mcptt-calling-user-id> (a client's, relayed by its participating
    # function mcptt-server, has one)
    down = [m for m in v.requests('SUBSCRIBE', NORTH_SERVER) if header(m, 'event') == 'conference' and initial(m)
            and not info_elements(m).get('mcptt-calling-user-id')]
    d = down[0] if down else None
    di = info_elements(d)
    a_notes = notifies(r, 'A', 'a-sub')
    t.check(step, 'probe-a\'s subscription is accepted and notified by the controlling function',
            R('10.1.3.4.2/p2/2)'), r.status('a-sub') == 200 and bool(a_notes), '200, NOTIFYs to probe-a',
            f'{r.status("a-sub")}; {len(a_notes)} NOTIFY')
    t.check(step, 'the first subscription of a participant of a temporary group session brings a SUBSCRIBE of the '
            'controlling function, in a new dialog, to each non-controlling function (mcptt-south)',
            R('10.1.3.4.1/p2/5)', '10.1.1.4.1.2/p4/2)', '10.1.3.4.3/p2/1)', '10.1.3.4.3/p2/9)'), d is not None,
            'a SUBSCRIBE from mcptt-server to mcptt-south', f'{len(down)} SUBSCRIBE')
    t.check(step, 'its P-Asserted-Identity the controlling function\'s PSI, P-Preferred-Service the ICSI, '
            'Accept-Contact g.3gpp.mcptt require explicit, Expires 4294967295, Accept conference-info',
            R('10.1.3.4.3/p2/3)', '10.1.3.4.3/p2/4)', '10.1.3.4.3/p2/5)', '10.1.3.4.3/p2/6)', '10.1.3.4.3/p2/7)'),
            d is not None and pai(d) == ctl_psi and header(d, 'p-preferred-service') == ICSI
            and any('+g.3gpp.mcptt' in a and 'require' in a and 'explicit' in a for a in headers(d, 'accept-contact'))
            and header(d, 'expires') == '4294967295' and CONF in (header(d, 'accept') or ''), 'those header fields',
            'no SUBSCRIBE' if d is None else {k: header(d, k) for k in ('p-asserted-identity', 'p-preferred-service',
                                                                        'accept-contact', 'expires', 'accept')})
    t.check(step, '<mcptt-request-uri> south, <mcptt-calling-group-id> the temporary group',
            R('10.1.3.4.3/p2/8)a)', '10.1.3.4.3/p2/8)b)'), di.get('mcptt-request-uri') == south
            and di.get('mcptt-calling-group-id') == tgi, f'{south}, {tgi}', di or 'no SUBSCRIBE')
    d_ok = next((m for m in v.responses(d) if 200 <= (code(m) or 0) < 300), None)
    d_notes = [m for m in v.requests('NOTIFY', SOUTH_SERVER) if d and header(m, 'call-id') == header(d, 'call-id')]
    d_ans = [code(m) for n in d_notes for m in v.responses(n)]
    t.check(step, 'the 2xx of mcptt-south is taken (RFC 6665): the dialog goes on with its NOTIFYs',
            R('10.1.3.4.3/p3'), d_ok is not None and bool(d_notes), '2xx, then NOTIFYs in the dialog',
            f'{code(d_ok)}; {len(d_notes)} NOTIFY')
    t.check(step, 'each NOTIFY of mcptt-south is answered 200 (OK) (RFC 6665)', R('10.1.3.4.3/p4/1)'),
            bool(d_notes) and d_ans.count(200) >= len(d_notes), '200 to each', d_ans)
    a_south = [m for m in a_notes if b_id in conf_users(m)]
    an = a_south[-1] if a_south else None
    t.check(step, 'the NOTIFYs of mcptt-south are modified (clause 6.3.3.4: the controlling function\'s own, '
            '<mcptt-calling-group-id> the temporary group, its PSI asserted) and sent to the other subscribers: '
            'probe-a\'s NOTIFYs name probe-b of south', R('10.1.3.4.3/p4/2)', '10.1.3.4.3/p4/3)'),
            an is not None and info_elements(an).get('mcptt-calling-group-id') == tgi and pai(an) == ctl_psi,
            f'{b_id} in a NOTIFY to probe-a, calling group {tgi}', [conf_users(m) for m in a_notes])

    step = 'probe-b ends its subscription at mcptt-south (TS 24.379 clause 10.1.3.5.4)'
    unsub = [m for m in v.requests('SUBSCRIBE', NORTH_SERVER) if header(m, 'event') == 'conference'
             and header(m, 'expires') == '0' and not initial(m)]
    unsub_ok = [code(x) for m in unsub for x in v.responses(m)]
    t.check(step, 'the SUBSCRIBE terminating the subscription is answered 200 (OK) (RFC 6665)', R('10.1.3.5.4/p1/1)'),
            (200 in unsub_ok) if unsub else ('unchecked' if r.status('b-unsub') == 200 else False),
            '200, from mcptt-south', f'{r.status("b-unsub")}; at mcptt-south {len(unsub)} SUBSCRIBE Expires 0, answers '
            f'{unsub_ok}', '' if unsub else 'the unsubscribe was answered 200 at probe-b but did not reach mcptt-south '
            '(mcptt-server, probe-b\'s participating function, answered it): the non-controlling function was not '
            'stimulated')

    step = 'probe-a releases the call: the controlling function\'s BYE to mcptt-south (TS 24.379 clause 10.1.1.5.2.4)'
    lbye = v.in_call(link, 'BYE', NORTH_SERVER)
    lbye_ok = [code(m) for m in v.responses(lbye[0])] if lbye else []
    t.check(step, 'the BYE of the controlling function is answered 200 (OK)', R('10.1.1.5.2.4/p1/2)'),
            200 in lbye_ok, 200, f'{len(lbye)} BYE, answers {lbye_ok}')
    byes = [m for m in v.requests('BYE', SOUTH_SERVER) if lbye and m['time'] >= lbye[0]['time']]
    after = call_on(t, SOUTH_SERVER, south)
    t.check(step, 'a BYE from the controlling function ends the non-controlling mode (clause 10.1.1.5.2.4): the call '
            'of south is released (its clients get a BYE) or goes on in the controlling mode',
            R('10.1.1.5.2.1/p4'), bool(lbye) and (len(byes) >= 2 or bool(after) and not after.get('non_controlling')),
            'BYEs to probe-b and probe-c after the link\'s BYE, or the call without non_controlling',
            f'{len(byes)} BYE from mcptt-south; status {after}', f'session at start {sess}')


# ------------------------------------------------------------------------------
@case('MP.group.201', 'The non-controlling function starts the RFC 4028 session timer on a client\'s 200 (OK): the '
                      'session of the leg is refreshed by the refresher the 200 (OK) names', slow=True)
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.rules('C', dict(method='INVITE', headers={'Session-Expires': '30;refresher=uac', 'Require': 'timer'})),
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.expect('c-inv', 'INVITE', ua='C', timeout=12),
            S.wait(50),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=300)
        v = View(t)
        dump_sip(t, v)
    c_id = t.lab.mcptt_id('probe-c')
    inv_c = v.invite_to(c_id)
    c200 = v.response(inv_c)
    se = header(c200, 'session-expires') if c200 else ''
    delta = re.match(r'\s*(\d+)', se or '')
    refresher = (re.search(r'refresher\s*=\s*(uac|uas)', se or '') or [None, 'uas'])[1]
    t0 = c200['time'] if c200 else 0
    by_south = [m for m in v.in_call(inv_c, 'INVITE', SOUTH_SERVER) + v.in_call(inv_c, 'UPDATE', SOUTH_SERVER)
                if not initial(m)]
    by_north = [m for m in v.in_call(inv_c, 'INVITE', NORTH_SERVER) + v.in_call(inv_c, 'UPDATE', NORTH_SERVER)
                if not initial(m) and any(200 <= (code(x) or 0) < 300 for x in v.responses(m))]
    seen = by_south if refresher == 'uac' else by_north
    in_time = [m for m in seen if delta and m['time'] - t0 <= int(delta[1])]
    at_c = [m for m in r.incoming(ua='C') if m.get('method') in ('INVITE', 'UPDATE') and r.received('c-inv')
            and m.get('call_id') == r.received('c-inv').get('call_id') and m['time'] > r.received('c-inv')['time'] + 1]
    ok = bool(in_time) if delta and int(delta[1]) <= 48 else (True if in_time else 'unchecked')
    t.check('probe-c answers 200 with Session-Expires: 30;refresher=uac',
            'the session timer of mcptt-south\'s leg runs: the refresher of its 200 (OK) refreshes the session before '
            'it expires (mcptt-south itself when "uac", the answer of mcptt-south to mcptt-server\'s refresh when '
            '"uas")', R('10.1.1.5.1/p4/3)'), ok if c200 is not None and delta else 'unchecked',
            'a refresh in the dialog within the Session-Expires of the 200 (OK)',
            f'200 at mcptt-south Session-Expires {se or None}; refreshes by mcptt-south '
            f'{[round(m["time"] - t0, 1) for m in by_south]}, by mcptt-server (answered 2xx) '
            f'{[round(m["time"] - t0, 1) for m in by_north]}; at probe-c {[round(m["time"] - t0, 1) for m in at_c]}',
            '' if c200 is not None and delta else 'the 200 (OK) at mcptt-south has no Session-Expires (no timer '
            'negotiated on the leg)')


# ------------------------------------------------------------------------------
@case('MP.group.202', 'Every invited client refuses: the non-controlling function acknowledges each refusal and '
                      'refuses the controlling function\'s INVITE with the highest prioritised cached response')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    with ProbesOnly(t), Temporary(t) as tgi:
        t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.rules('B', dict(method='INVITE', status=486, provisional=[180])),
            S.rules('C', dict(method='INVITE', status=603, delay=1)),
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.wait(6),
            S.bye('a-bye', 'call'),
            S.wait(1),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    b_id, c_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    inv_b, inv_c = v.invite_to(b_id), v.invite_to(c_id)
    acks = {u: v.in_call(inv, 'ACK', SOUTH_SERVER) for u, inv in (('B', inv_b), ('C', inv_c))}
    t.check('probe-b refuses 486 (after a 180), probe-c 603', 'each refusal is acknowledged with an ACK',
            R('10.1.1.5.1/p5/1)'), all(acks.values()), 'ACK to both',
            {u: (len(x), [code(m) for m in v.responses(inv)]) for (u, x), inv in zip(acks.items(), (inv_b, inv_c))})
    lres = v.responses(v.link_invite(tgi))
    final = next((m for m in lres if (code(m) or 0) >= 300), None)
    ok = next((m for m in lres if code(m) == 200), None)
    step = 'the non-controlling function answers the controlling function'
    t.check(step, 'a reject response (no 200) to the controlling function, sent once every invited client refused',
            R('10.1.1.5.2.2/p7/1)', '10.1.1.5.2.2/p7/3)'), final is not None and ok is None, 'a 3xx-6xx',
            [code(m) for m in lres])
    t.check(step, 'the response is the highest prioritised of the cached refusals (RFC 3261 16.7: a 6xx first): 603',
            R('10.1.1.5.2.2/p7/2)', '10.1.1.5.1/p5/3)'), code(final) == 603, 603, code(final))
    t.check(step, 'the cached provisional response of probe-b (180) is not forwarded after its refusal',
            R('10.1.1.5.1/p5/2)'), not [m for m in lres if code(m) == 180], 'no 180 on the link',
            [code(m) for m in lres])


# ------------------------------------------------------------------------------
@case('MP.group.203', 'A member of south calls the temporary group through the non-controlling function (TS 24.379 '
                      'clause 10.1.1.5.5): the refusals of a user not affiliated and of a non-member, the INVITE to '
                      'the controlling function and its 200 (OK), the answer to the client, the other members invited, '
                      'the conference subscription of the call')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south, north = gid(t, 'south'), gid(t, 'north')
    for role in ('client-c', 'client-d'):  # the real clients of south answer for it (step p5 1))
        t.client(role, 'answer-mode auto')
    with Temporary(t) as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[north, tgi]), 'B': 'probe-b', 'C': 'probe-c'}, steps=[
            S.subscribe('b-own', 'presence', PSI, ua='B'),
            affiliation(t, 'b-aff', 'B', [south, tgi]),
            S.subscribe('c-own', 'presence', PSI, ua='C'),
            affiliation(t, 'c-aff', 'C', [tgi]),
            S.wait(1.5),
            # probe-c, not affiliated to south
            S.group_call('c-noaff', tgi, ua='C', info_extra=assoc(south)),
            S.bye('c-noaff-bye', 'c-noaff', ua='C'),
            affiliation(t, 'c-aff2', 'C', [south, tgi]),
            S.rules('C', dict(method='INVITE', status=486)),
            S.wait(2),
            S.group_call('bcall', tgi, ua='B', info_extra=assoc(south)),
            S.wait(3),
            # probe-b subscribes to the conference event package of its call (the temporary group's session)
            S.subscribe('b-sub', 'conference', '{{target:bcall}}', ua='B', parts=[[MCPTT_INFO, S.info(None, tgi)]],
                        accept=CONF, headers={'Accept-Contact': [ICSI_AC, PTT_AC]}),
            S.wait(3),
            S.bye('b-bye', 'bcall', ua='B'),
            S.wait(2),
            # the Accept-Contact header fields of probe-b's INVITE are copied by its participating function (TS 24.379
            # clause 6.3.2.1.10 step 3): one without g.3gpp.mcptt, one without the ICSI
            S.group_call('b-noptt', tgi, ua='B', info_extra=assoc(south), headers={'Accept-Contact': [ICSI_AC]}),
            S.bye('b-noptt-bye', 'b-noptt', ua='B'),
            S.wait(1),
            S.group_call('b-noicsi', tgi, ua='B', info_extra=assoc(south), headers={'Accept-Contact': [PTT_AC]}),
            S.bye('b-noicsi-bye', 'b-noicsi', ua='B'),
            S.wait(1),
            # probe-a, not a member of south, names south as the group it calls from
            S.group_call('acall', tgi, info_extra=assoc(south)),
            S.bye('a-bye', 'acall'),
            S.wait(2),
        ], timeout=300)
        v = View(t)
        dump_sip(t, v)
    a_id, b_id, c_id = (t.lab.mcptt_id(u) for u in ('probe-a', 'probe-b', 'probe-c'))
    ctl_psi, south_psi = psi(t, NORTH_SERVER), psi(t, SOUTH_SERVER)

    def at_south(step, user):
        """The participating function's INVITE to mcptt-south for the step's call."""
        sent = r.sent(step)
        found = [m for m in v.calls_from(user, tgi, NORTH_SERVER) if sent and sent['time'] - 0.05 <= m['time']
                 <= sent['time'] + 3]
        return found[0] if found else None

    step = 'probe-c, not affiliated to south, calls the temporary group from south'
    m = at_south('c-noaff', c_id)
    w = mc_warnings(r.final('c-noaff')) if r.final('c-noaff') else []
    t.check(step, 'mcptt-south refuses 403 with warning 120 (not affiliated, no emergency or imminent peril '
            'indication)', R('10.1.1.5.5/p1/8)', '10.1.1.5.5/p1/8)*1', '10.1.1.5.5/p1/8)a)', '10.1.1.5.5/p1/8)b)'),
            r.status('c-noaff') == 403 and any(c == 120 for c, _ in w) and code(v.final(m)) == 403,
            '403, warning 120, from mcptt-south', f'{r.status("c-noaff")} {w}; at mcptt-south {code(v.final(m))}')

    step = 'probe-b, a member of south affiliated to it, calls the temporary group from south'
    into = at_south('bcall', b_id)
    inv_up = next(iter(v.calls_from(b_id, tgi, SOUTH_SERVER)), None)
    up_res = v.responses(inv_up)
    up_ok = v.response(inv_up)
    ui = info_elements(inv_up)
    t.check(step, 'mcptt-south sends an INVITE of clause 6.3.4.1.4 to the controlling function: isfocus, '
            '<mcptt-request-uri> the temporary group, <mcptt-calling-group-id> south, the calling user',
            R('10.1.1.5.5/p1/9)', '10.1.1.5.5/p1/10)'), inv_up is not None and 'isfocus' in header(inv_up, 'contact')
            and ui.get('mcptt-calling-group-id') == south and ui.get('mcptt-calling-user-id') == b_id
            and up_ok is not None, 'INVITE to mcptt-server answered 200', f'{ui}; answers {[code(x) for x in up_res]}')
    t.check(step, 'the group document of <associated-group-id> south is retrieved and the checks of clause 6.3.5.2 '
            'pass', R('10.1.1.5.5/p1/4)'), into is not None and inv_up is not None,
            'the call goes on to the controlling function',
            f'{r.status("bcall")}; INVITE at mcptt-south {into is not None}, onwards {inv_up is not None}')
    ack = v.in_call(inv_up, 'ACK', SOUTH_SERVER)
    t.check(step, 'the controlling function\'s 200 (OK) is acknowledged', R('10.1.1.5.5/p2/1)'), bool(ack), 'ACK',
            len(ack))
    c_, has_ptt, has_icsi = contact_tags(up_ok)
    t.check('the controlling function answers the INVITE of mcptt-south (TS 24.379 clause 10.1.1.4.2 step 14 f))',
            'a 200 (OK) of clause 6.3.3.2.3.2 (Contact the session identity with g.3gpp.mcptt and the ICSI, the PSI of '
            'the controlling function asserted) with an SDP answer to the offer, received by mcptt-south',
            R('10.1.1.4.2/p2/14)f)ii)', '10.1.1.4.2/p2/14)f)iii)', '10.1.1.4.2/p2/14)f)iv)'),
            up_ok is not None and has_ptt and has_icsi and pai(up_ok) == ctl_psi and bool(media_kinds(up_ok))
            and media_kinds(up_ok) == media_kinds(inv_up), '200 with those header fields and the offer\'s media',
            f'Contact {c_}; PAI {pai(up_ok)}; media {media_kinds(up_ok)} (offer {media_kinds(inv_up)})')
    b_ok = v.response(into)
    t.check(step, 'probe-b gets a 200 (OK) (TS 24.229) with an SDP answer', R('10.1.1.5.5/p2/2)'),
            r.status('bcall') == 200 and b_ok is not None, '200',
            f'{r.status("bcall")}; at mcptt-south {b_ok is not None}')
    offer, answer = sdp_media(part(into, SDP)) if into else [], sdp_media(part(b_ok, SDP)) if b_ok else []
    answers_offer = bool(offer) and [x['media'] for x in answer] == [x['media'] for x in offer] and all(
        a['port'] == 0 or set(a['formats']) <= set(o['formats']) for a, o in zip(answer, offer))
    t.check(step, 'mcptt-south kept probe-b\'s INVITE: after the controlling function\'s 200 (OK) it answers probe-b '
            'with an SDP answer (clause 6.3.4.2.1) to that INVITE\'s offer',
            R('10.1.1.5.5/p1/5)', '10.1.1.5.5/p2/2)a)'),
            up_ok is not None and b_ok is not None and b_ok['time'] >= up_ok['time'] and answers_offer,
            '200 (OK) to probe-b after the link\'s 200 (OK), its m-lines those of the offer',
            f'link 200 at {up_ok["time"] if up_ok else None}, 200 to probe-b at {b_ok["time"] if b_ok else None}; '
            f'offer {[(x["media"], x["formats"]) for x in offer]}; '
            f'answer {[(x["media"], x["formats"]) for x in answer]}')
    t.check(step, 'its P-Asserted-Identity the PSI of mcptt-south', R('10.1.1.5.5/p2/2)b)'),
            b_ok is not None and pai(b_ok) == south_psi, south_psi, pai(b_ok),
            'both MCPTT servers of the lab have the PSI sip:mcptt@mcx.test')
    bw = [c for c, _ in mc_warnings(r.final('bcall'))] if r.final('bcall') else []
    sw = [c for c, _ in mc_warnings(b_ok)] if b_ok else []
    t.check(step, 'warning 148 (group is regrouped)', R('10.1.1.5.5/p2/2)c)'), 148 in sw, '148',
            f'at mcptt-south {sw}; at probe-b {bw}')
    inv_c = next((x for x in v.requests('INVITE', SOUTH_SERVER) if initial(x) and up_ok and x['time'] >= up_ok['time']
                  - 0.05 and info_elements(x).get('mcptt-request-uri') == c_id), None)
    t.check(step, 'the other members of south are determined (clause 6.3.5.5) and invited (clause 10.1.1.5.1): '
            'probe-c', R('10.1.1.5.5/p2/4)', '10.1.1.5.5/p2/5)'), inv_c is not None
            and info_elements(inv_c).get('mcptt-calling-group-id') == tgi, 'INVITE to probe-c naming the temporary '
            'group', info_elements(inv_c) if inv_c else None)
    c_ack = v.in_call(inv_c, 'ACK', SOUTH_SERVER)
    t.check(step, 'probe-c\'s refusal (486) is handled per TS 24.229: acknowledged, the call goes on',
            R('10.1.1.5.5/p4'), bool(c_ack) and r.status('bcall') == 200, 'ACK to the 486',
            f'{len(c_ack)}; {[code(x) for x in v.responses(inv_c)]}')
    others = [x for x in v.requests('INVITE', SOUTH_SERVER) if initial(x) and up_ok and x['time'] >= up_ok['time']
              - 0.05 and info_elements(x).get('mcptt-request-uri') in (t.lab.mcptt_id('client-c'),
                                                                       t.lab.mcptt_id('client-d'))]
    answered = [(x, v.response(x)) for x in others if v.response(x) is not None]
    t.check(step, 'a member\'s 200 (OK) (the real clients of south) is acknowledged', R('10.1.1.5.5/p5/1)'),
            bool(answered) and all(v.in_call(x, 'ACK', SOUTH_SERVER) for x, _ in answered), 'ACK to each 200',
            f'{len(others)} INVITE to client-c/-d, {len(answered)} answered 200, ACKed '
            f'{[bool(v.in_call(x, "ACK", SOUTH_SERVER)) for x, _ in answered]}')
    a_inv = r.incoming(ua='A', method='INVITE')
    back = [x for x in v.requests('INVITE', NORTH_SERVER) if initial(x) and info_elements(x).get('mcptt-request-uri')
            == south and info_elements(x).get('mcptt-calling-group-id') == tgi
            and x['time'] >= (r.sent('bcall') or {}).get('time', 0)]
    t.check(step, 'the controlling function invites the constituent groups but the calling one (in '
            '<mcptt-calling-group-id>): north\'s members directly (probe-a), no INVITE back to south\'s '
            'non-controlling function', R('10.1.1.4.2/p2/14)f)i)'), bool(a_inv) and not back,
            'probe-a invited, no INVITE for south from mcptt-server', f'probe-a INVITEs {len(a_inv)}, to south '
            f'{len(back)}', 'the lab has no third server: the INVITE to another non-controlling function is the code '
            'path of MP.group.200')

    step = 'probe-b subscribes to the conference event package of its call (TS 24.379 clauses 10.1.3.5.1, 10.1.3.5.3)'
    t.check(step, 'probe-b\'s SUBSCRIBE, naming the temporary group (the group of its session), is accepted',
            R('10.1.3.5.1/p2/2)'), r.status('b-sub') == 200, 200,
            f'{r.status("b-sub")} {warnings(r.final("b-sub")) if r.final("b-sub") else ""}')
    sub_up = [x for x in v.requests('SUBSCRIBE', SOUTH_SERVER) if header(x, 'event') == 'conference' and initial(x)
              and info_elements(x).get('mcptt-request-uri') == tgi and up_ok and x['time'] >= up_ok['time']]
    focus = contact_uri(up_ok)
    t.check(step, 'on the first subscription of a client mcptt-south subscribes to the controlling function in a new '
            'dialog at the temporary session identity: the Contact of the 200 (OK) to its own INVITE',
            R('10.1.3.5.3/p1/1)', '10.1.3.5.3/p1/2)'), bool(sub_up) and focus is not None
            and uri_of(sub_up[0]) == focus, f'SUBSCRIBE {focus or "<session identity>"}',
            f'{len(sub_up)} SUBSCRIBE: {[uri_of(x) for x in sub_up]}',
            'a call the non-controlling function placed itself (clause 10.1.1.5.5): the session identity is the '
            'Contact of the 200 (OK) to its INVITE')
    si = info_elements(sub_up[0]) if sub_up else {}
    t.check(step, '<mcptt-request-uri> the temporary group, <mcptt-calling-group-id> the constituent group',
            R('10.1.3.5.3/p1/7)a)', '10.1.3.5.3/p1/7)b)'), si.get('mcptt-request-uri') == tgi
            and si.get('mcptt-calling-group-id') == south, f'{tgi}, {south}', si or None)

    for name, title, rows in (('b-noptt', 'without the g.3gpp.mcptt media feature tag', ('10.1.1.5.5/p1/3)a)',)),
                              ('b-noicsi', 'without g.3gpp.icsi-ref the MCPTT ICSI', ('10.1.1.5.5/p1/3)b)',))):
        m = at_south(name, b_id)
        acs = headers(m, 'accept-contact') if m else []
        stripped = m is not None and (all('+g.3gpp.mcptt' not in a or 'icsi-ref' in a for a in acs)
                                      if name == 'b-noptt' else all('icsi-ref' not in a for a in acs))
        got = code(v.final(m))
        t.check(f'probe-b calls the temporary group from south with an Accept-Contact {title}',
                'mcptt-south refuses the INVITE of the participating function 403 (Forbidden)', R(*rows),
                (got == 403) if stripped else 'unchecked', '403 from mcptt-south',
                f'at probe-b {r.status(name)}; INVITE at mcptt-south {m is not None}, its Accept-Contact {acs}, '
                f'answered {got}', '' if stripped else 'no INVITE with that Accept-Contact reached mcptt-south (the '
                'participating function refused the client\'s INVITE or completed its Accept-Contact)')
    m = at_south('acall', a_id)
    w = mc_warnings(r.final('acall')) if r.final('acall') else []
    refused = m is not None and code(v.final(m)) == 403
    t.check('probe-a, not a member of south, calls the temporary group with <associated-group-id> south',
            'mcptt-south checks its authorisation (clause 6.3.5.4) and refuses it 403', R('10.1.1.5.5/p1/7)'),
            refused, '403 from mcptt-south',
            f'{r.status("acall")} {w}; at mcptt-south {m is not None}, answered {code(v.final(m))}')
    t.check('probe-a, not a member of south, calls the temporary group with <associated-group-id> south',
            'the 403 has warning 119 user is not authorised to initiate the group call', R('10.1.1.5.5/p1/7)#2'),
            True if refused and any(c == 119 for c, _ in w) else ('remark' if refused and any(c == 116 for c, _ in w)
                                                                 else False),
            '403 119', f'{r.status("acall")} {w}', 'warning 116 (user is not part of the MCPTT group): the group '
            'document check of clause 6.3.5.4 step 2 refuses a non-member before the initiation policy; 119 is for a '
            'member not allowed to initiate (src/server/non_controlling.cpp:571)')


# ------------------------------------------------------------------------------
@case('MP.group.204', 'A call of south joined to a temporary group session while probe-b holds the floor and has '
                      'subscribed to the conference event package, then split again: the 200 (OK) to the controlling '
                      'function, the SIP INFO with the speaker, the conference subscription, the release')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south, north = gid(t, 'south'), gid(t, 'north')
    name = 'temp-merge'
    tgi = gid(t, name)
    if formed(t, tgi):
        xcap(t, f'temporary-delete {name}')
    b_id = t.lab.mcptt_id('probe-b')
    b_rtp = lambda n: S.rtp('bcall', ua='B', kind='audio', count=50, interval=0.02, ssrc='granted', name=n)  # noqa
    with ProbesOnly(t):
        rg = Regroup(t, name, 8, lambda: call_on(t, SOUTH_SERVER, south).get('floor_owner') == b_id)
        rg.start()
        steps = south_affiliation(t) + [
            S.group_call('bcall', south, ua='B'),
            S.expect('c-inv', 'INVITE', ua='C', timeout=12),
            S.wait(1),
            sub_conf('b-sub', 'B', '{{target:bcall}}', south),
            S.floor('b-req', 'bcall', 'Floor Request', [('Floor Priority', 5)], ua='B'),
            S.floor_wait('b-granted', 'bcall', 'Floor Granted', ua='B', timeout=4),
        ] + [b_rtp(f'b-pre-{k}') for k in range(4)] + [
            affiliation(t, 'a-aff', 'A', [north, tgi]), S.wait(1),
            S.group_call('call', tgi, info_extra=assoc(north)),
        ] + [b_rtp(f'b-merge-{k}') for k in range(3)] + [
            S.floor('b-rel', 'bcall', 'Floor Release', ua='B'),
            S.wait(12),
            S.bye('b-bye', 'bcall', ua='B'),
            S.wait(1),
        ]
        try:
            r = t.run(uas={'A': dict(user='probe-a', affiliate=[north]), 'B': 'probe-b', 'C': 'probe-c'}, steps=steps,
                      timeout=400)
        finally:
            regroup_cleanup(t, rg)
        v = View(t)
        dump_sip(t, v)
    south_psi, a_id = psi(t, SOUTH_SERVER), t.lab.mcptt_id('probe-a')
    link = v.link_invite(tgi)
    lres = v.responses(link)
    l200 = v.response(link)
    t.check('setup', 'the call of south (probe-b holding the floor) is joined and split again',
            'TS 24.379 10.1.1.5.2.3',
            link is not None and l200 is not None and not rg.error and r.tc_of('b-granted') is not None,
            'Floor Granted to probe-b, then 200 (OK) on the link', f'granted {r.tc_of("b-granted") is not None}; link '
            f'{link is not None}, 200 {l200 is not None}; {rg.error}')
    step = 'the controlling function\'s INVITE meets the ongoing call of south (TS 24.379 clause 10.1.1.5.2.3)'
    c_, has_ptt, has_icsi = contact_tags(l200)
    t.check(step, 'a 200 (OK) of clause 6.3.4.2.2.2 is sent at once (no client invited again, no 183): Contact with '
            'g.3gpp.mcptt, the ICSI and isfocus, mcptt-south\'s PSI asserted',
            R('10.1.1.5.2.3/p1/6)', '10.1.1.5.2.3/p1/10)'), l200 is not None and not [m for m in lres if code(m) == 183]
            and has_ptt and has_icsi and 'isfocus' in c_ and pai(l200) == south_psi, '200 with those header fields',
            f'{[code(m) for m in lres]}; Contact {c_}; PAI {pai(l200)}')
    t.check(step, 'the 200 (OK) has an SDP answer to the controlling function\'s offer (clause 6.3.4.2.1)',
            R('10.1.1.5.2.3/p1/7)'), bool(media_kinds(l200)) and media_kinds(l200) == media_kinds(link),
            media_kinds(link), media_kinds(l200))
    li = info_elements(l200)
    info = v.in_call(link, 'INFO', SOUTH_SERVER)
    i0 = info[0] if info else None
    i_ok = [code(m) for m in v.responses(i0)]
    t.check(step, 'the 200 (OK) says <floor-state> "floor-taken"; the controlling function waits for the SIP INFO with '
            'the floor request of mcptt-south and takes it', R('10.1.1.4.1.2/p4/3)'),
            li.get('floor-state') == 'floor-taken' and i0 is not None and 200 in i_ok,
            'floor-taken; an INFO answered 200', f'{li.get("floor-state")}; {len(info)} INFO, answers {i_ok}')
    t.check(step, 'the controlling function answers the SIP INFO 200 (OK) (TS 24.229)', R('10.1.1.4.1.2/p6/1)'),
            200 in i_ok, 200, i_ok)
    ack = v.in_call(link, 'ACK', NORTH_SERVER)
    body = part(i0, FLOOR_MIME) if i0 else ''
    t.check('after the ACK', 'a SIP INFO of clause 6.3.4.1.3 reports the current speaker probe-b: Info-Package '
            'g.3gpp.mcptt-floor-request, the user in the floor request body', R('10.1.1.5.2.3/p2/1)a)',
                                                                                 '10.1.1.5.2.3/p2/1)b)'),
            i0 is not None and bool(ack) and i0['time'] >= ack[0]['time'] - 0.01 and b_id in body
            and header(i0, 'info-package') == FLOOR_PACKAGE, 'INFO after the ACK naming probe-b',
            f'{len(info)} INFO; ACK {len(ack)}; Info-Package {header(i0, "info-package") if i0 else None}; '
            f'probe-b in the body {b_id in body}')
    up = [m for m in v.requests('SUBSCRIBE', SOUTH_SERVER) if header(m, 'event') == 'conference' and initial(m)
          and info_elements(m).get('mcptt-request-uri') == tgi]
    t.check('after the ACK', 'probe-b subscribed before the join: mcptt-south subscribes to the controlling '
            'function\'s conference event package (clause 10.1.3.5.3)', R('10.1.1.5.2.3/p2/3)'),
            r.status('b-sub') == 200 and bool(up) and up[0]['time'] >= (l200 or {}).get('time', 1e12) - 0.01,
            'a SUBSCRIBE after the 200 (OK)', f'b-sub {r.status("b-sub")}; {len(up)} SUBSCRIBE')
    link_session = contact_uri(link)
    u_ok = next((m for m in v.responses(up[0]) if 200 <= (code(m) or 0) < 300), None) if up else None
    t.check('after the ACK', 'the SUBSCRIBE goes to the session identity cached from the Contact of the controlling '
            'function\'s INVITE and is accepted', R('10.1.1.5.2.3/p1/4)'), bool(up) and link_session is not None
            and uri_of(up[0]) == link_session and u_ok is not None, link_session or 'the INVITE\'s Contact',
            f'{uri_of(up[0]) if up else None}, answered {code(u_ok)}')
    step = 'the temporary group is deleted: the controlling function\'s BYE (TS 24.379 clause 10.1.1.5.2.4)'
    lbye = v.in_call(link, 'BYE', NORTH_SERVER)
    lbye_ok = [code(m) for m in v.responses(lbye[0])] if lbye else []
    t.check(step, 'the BYE is answered 200 (OK)', R('10.1.1.5.2.4/p1/2)'), 200 in lbye_ok, 200,
            f'{len(lbye)} BYE {lbye_ok}')
    b_notes = notifies(r, 'B', 'b-sub')
    after = [m for m in b_notes if lbye and m['time'] >= lbye[0]['time']]
    kept = bool(lbye) and not [m for m in v.requests('BYE', SOUTH_SERVER) if lbye[0]['time'] <= m['time']
                               <= lbye[0]['time'] + 1 and header(m, 'call-id') != header(link, 'call-id')]
    t.check(step, 'the call of south is kept (release policy): probe-b (subscribed) gets a NOTIFY after the split, '
            'without the participants of the temporary group session', R('10.1.1.5.2.4/p1/3)'),
            kept and bool(after) and a_id not in conf_users(after[-1]), 'no BYE to the clients; a NOTIFY without '
            'probe-a', f'kept {kept}; {[conf_users(m) for m in after]}')


# ------------------------------------------------------------------------------
@case('MP.group.205', 'Late call entry and rejoin at the non-controlling function: a member of south affiliating '
                      'during the temporary group session is invited; a client re-joining at the session identity '
                      'gets mcptt-south\'s session identity; the subscribers are notified')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south = gid(t, 'south')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t, ('B',)) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.wait(1),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(1),
        ] + south_affiliation(t, ('C',)) + [
            S.expect('c-inv', 'INVITE', ua='C', timeout=12),
            S.wait(1.5),
            S.bye('c-bye', 'c-inv', ua='C'),
            S.wait(1.5),
            # the client re-joins naming the group of its session: the temporary group it was invited with
            S.invite('c-rejoin', S.info('prearranged', tgi), ua='C', uri='{{target:c-inv}}'),
            S.wait(2),
            S.bye('c-bye2', 'c-rejoin', ua='C'),
            S.wait(1),
            # ... or the constituent group
            S.invite('c-rejoin2', S.info('prearranged', south), ua='C', uri='{{target:c-inv}}'),
            S.wait(2),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=240)
        v = View(t)
        dump_sip(t, v)
    c_id = t.lab.mcptt_id('probe-c')
    aff, inv_c = r.final('c-aff'), r.received('c-inv')
    t.check('probe-c affiliates to south during the session', 'mcptt-south invites it to the ongoing call (late call '
            'entry, clause 10.1.1.5.1)', R('10.1.1.5.3.2/p1'), inv_c is not None and aff is not None
            and inv_c['time'] > aff['time'], 'an INVITE to probe-c after its PUBLISH',
            f'PUBLISH {aff["time"] if aff else None}, INVITE {inv_c["time"] if inv_c else None}')
    ok = r.final('c-rejoin') if r.status('c-rejoin') == 200 else r.final('c-rejoin2')
    nc_uri = contact_uri(v.invite_to(c_id))
    got = contact_uri(ok) if ok and ok.get('status') == 200 else None
    ctl = contact_uri(v.link_invite(tgi))
    step = 'probe-c leaves and re-joins with an INVITE to the session identity (TS 24.379 clause 10.1.1.5.3.1)'
    t.check(step, 'the 200 (OK) has mcptt-south\'s own session identity in its Contact, not the controlling '
            'function\'s', R('10.1.1.5.3.1/p1/1)'), got is not None and got == nc_uri and got != ctl, nc_uri,
            f'naming the temporary group {r.status("c-rejoin")} '
            f'{mc_warnings(r.final("c-rejoin")) if r.final("c-rejoin") else ""}, naming south {r.status("c-rejoin2")} '
            f'{mc_warnings(r.final("c-rejoin2")) if r.final("c-rejoin2") else ""}; Contact {got} (controlling {ctl})')
    b_notes = notifies(r, 'B', 'b-sub')
    after = [n for n in b_notes if got and n['time'] >= ok['time'] - 0.05 and c_id in conf_users(n)]
    t.check(step, 'probe-b (subscribed) is notified of the re-joined probe-c by mcptt-south (clause 10.1.3.5.2)',
            R('10.1.1.5.3.1/p1/2)'), bool(after), 'a NOTIFY naming probe-c after the re-join',
            f'{len(b_notes)} NOTIFY, {len(after)} after')


# ------------------------------------------------------------------------------
@case('MP.group.206', 'An emergency call on the temporary group: the Resource-Priority of the controlling function\'s '
                      'INVITE is taken by the non-controlling function (its invitations carry it)')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north')) + X.flags(emergency=True, alert=False),
                         headers={'Resource-Priority': X.RP['emergency']}),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.wait(2),
            # the emergency state of the temporary group is cancelled before the release
            X.reinvite('a-cancel', 'call', group=tgi, emergency=False, rp=X.RP['normal']),
            S.wait(1),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    link = v.link_invite(tgi)
    inv_b = v.invite_to(t.lab.mcptt_id('probe-b'))
    rp_in = header(link, 'resource-priority') if link else None
    rp_out = header(inv_b, 'resource-priority') if inv_b else None
    t.check('probe-a makes an emergency call on the temporary group', 'mcptt-south checks the Resource-Priority of the '
            'controlling function\'s INVITE and applies it (its INVITE to probe-b carries the same)',
            R('10.1.1.5.2.2/p1/8)'), bool(rp_in) and rp_out == rp_in, rp_in, f'received {rp_in}, sent {rp_out}; '
            f'call {r.status("call")}, cancel {r.status("a-cancel")}')


# ------------------------------------------------------------------------------
@case('MP.group.207', 'A broadcast group call on the temporary group: a client\'s subscription to the conference '
                      'event package at the non-controlling function is refused 480 with warning 105')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south = gid(t, 'south')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north')) + '<broadcast-ind>true</broadcast-ind>'),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.wait(1),
            sub_conf('a-sub', 'A', '{{target:call}}', tgi),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(1),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    li = info_elements(v.link_invite(tgi))
    w = mc_warnings(r.final('b-sub')) if r.final('b-sub') else []
    t.check('probe-a makes a broadcast group call on the temporary group', 'plumbing: the call is set up and the '
            'controlling function refuses its own participant\'s subscription (480/105)', 'TS 24.379 10.1.3.4.1',
            r.status('call') == 200 and r.status('a-sub') == 480, '200; a-sub 480',
            f'{r.status("call")}; a-sub {r.status("a-sub")} {mc_warnings(r.final("a-sub")) if r.final("a-sub") else ""}'
            f'; link <broadcast-ind> {li.get("broadcast-ind")}')
    t.check('probe-b (south) subscribes at mcptt-south', 'refused 480 (Temporarily Unavailable) with warning 105',
            R('10.1.3.5.1/p3/1)', '10.1.3.5.1/p3/2)'), r.status('b-sub') == 480 and any(c == 105 for c, _ in w),
            '480, 105', f'{r.status("b-sub")} {w}')


# ------------------------------------------------------------------------------
@case('MP.group.208', 'The controlling function ends its subscriptions to the non-controlling functions when no '
                      'subscription to the conference event package is left: ended in its dialog, or run out')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    with ProbesOnly(t), Temporary(t) as tgi:
        join = in_background(t, uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.wait(7),
            sub_conf('a-sub', 'A', '{{target:call}}', tgi),
            S.wait(2),
            S.request('a-unsub', 'SUBSCRIBE', dialog='a-sub', headers={'Event': 'conference', 'Expires': '0'}),
            S.wait(2),
            # a subscription of 6 s that is not refreshed: it runs out
            sub_conf('a-sub2', 'A', '{{target:call}}', tgi, expires='6'),
            S.wait(12),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        # the real clients of north (client-a, client-b) leave the call once it is set up: their own conference
        # subscriptions would remain (and keep the controlling function's subscriptions)
        until(lambda: bool(call_on(t, NORTH_SERVER, tgi)), 40)
        time.sleep(2)
        for role in ('client-a', 'client-b'):
            t.client(role, 'hangup')
        r = join()
        v = View(t)
        dump_sip(t, v)
    if r is None:
        t.check('setup', 'the crafted UAs ran', 'TS 24.379 10.1.3.4.4', 'fail', 'a run', 'none (timeout)')
        return
    south = gid(t, 'south')
    ups = [m for m in v.requests('SUBSCRIBE', NORTH_SERVER) if header(m, 'event') == 'conference'
           and not info_elements(m).get('mcptt-calling-user-id')]
    starts = [m for m in ups if initial(m)]
    ending = [m for m in ups if header(m, 'expires') == '0']

    def ended(sub):
        return next((m for m in ending if header(m, 'call-id') == header(sub, 'call-id')), None) if sub else None

    # The SUBSCRIBE each of probe-a's subscriptions brings is the first one sent after probe-a's own SUBSCRIBE (by
    # time: the real clients' subscriptions, made before they leave, may bring earlier ones).
    def after(step):
        m = r.sent(step)
        return next((s for s in starts if s['time'] >= m['time'] - 0.5), None) if m else None

    first, second = after('a-sub'), after('a-sub2')
    t.check('probe-a subscribes at the controlling function, then ends its subscription (Expires 0)',
            'the SUBSCRIBE that ends the only subscription is answered 200 (OK), and the controlling function '
            'terminates its subscription to mcptt-south (a SUBSCRIBE with Expires 0 in its dialog)',
            R('10.1.3.4.4/p1/2)'), r.status('a-unsub') == 200 and first is not None and ended(first) is not None
            and info_elements(first).get('mcptt-request-uri') == south,
            'a-unsub 200; SUBSCRIBE Expires 0 in the dialog of the first SUBSCRIBE to mcptt-south',
            f'a-sub {r.status("a-sub")}, a-unsub {r.status("a-unsub")}; {len(starts)} initial SUBSCRIBE, '
            f'{len(ending)} with Expires 0')
    late = ended(second)
    t.check('probe-a subscribes again for 6 s and does not refresh it',
            'the subscription runs out: the controlling function terminates its new subscription to mcptt-south',
            R('10.1.3.4.4/p2'), r.status('a-sub2') == 200 and second is not None and late is not None
            and late['time'] >= second['time'] + 5, 'SUBSCRIBE Expires 0 about 6 s later',
            f'a-sub2 {r.status("a-sub2")}; second SUBSCRIBE {second["time"] if second else None}, its end '
            f'{late["time"] if late else None}')


# ------------------------------------------------------------------------------
@case('MP.group.209', 'A client refuses after a provisional response with a Warning: the non-controlling function '
                      'removes that cached response, its Warning does not reach the 200 (OK) to the controlling '
                      'function; a cached 200 (OK)\'s Warning does')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    # probe-b and probe-n answer manually (their am-settings): mcptt-server, their participating function, then
    # sends no 183 of its own (automatic commencement only), so that the client's 183 is the first provisional
    # response mcptt-south gets on the leg.
    b_warn = '399 probe-b "199 g209-refused-client-183"'
    n_warn = '399 probe-n "199 g209-accepting-client-183"'
    c_warn = '399 probe-c "199 g209-client-200"'
    manual = {'answer_mode': 'manual'}
    with ProbesOnly(t), Temporary(t) as tgi:
        t.run(uas=uas(t, tgi, ('B', 'C', 'N'), B=manual, N=manual), steps=south_affiliation(t, ('B', 'C', 'N')) + [
            # probe-b: a 183 with a Warning, then 486 after 1 s; probe-n (the control): a 183 with a Warning, then
            # 200 after 3 s; probe-c: 200 after 2 s with a Warning (the cached 200 (OK), clause 10.1.1.5.1 p4 2)).
            S.rules('B', dict(method='INVITE', status=486, delay=1,
                              provisional=[dict(status=183, headers={'Warning': b_warn})])),
            S.rules('N', dict(method='INVITE', delay=3, provisional=[dict(status=183, headers={'Warning': n_warn})])),
            S.rules('C', dict(method='INVITE', delay=2, warning=c_warn)),
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.expect('n-inv', 'INVITE', ua='N', timeout=12),
            S.wait(4),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    b_id, n_id, c_id = (t.lab.mcptt_id(u) for u in ('probe-b', 'probe-n', 'probe-c'))
    bres, nres = v.responses(v.invite_to(b_id)), v.responses(v.invite_to(n_id))

    def first_18x(res):
        return next((m for m in res if 100 < (code(m) or 0) < 200), None)

    b18, n18 = first_18x(bres), first_18x(nres)
    b486 = next((m for m in bres if code(m) == 486), None)
    n200 = next((m for m in nres if code(m) == 200), None)
    l200 = v.response(v.link_invite(tgi))
    lw = headers(l200, 'warning') if l200 else []
    b_first = b18 is not None and any('g209-refused-client-183' in w for w in headers(b18, 'warning'))
    n_first = n18 is not None and any('g209-accepting-client-183' in w for w in headers(n18, 'warning'))
    b_in, n_in = (any(x in w for w in lw) for x in ('g209-refused-client-183', 'g209-accepting-client-183'))
    setup_ok = b_first and b486 is not None and n_first and n200 is not None and l200 is not None
    actual = (f'link 200 Warning {lw}; at mcptt-south: probe-b first 18x {code(b18)} with its Warning {b_first}, '
              f'486 {b486 is not None}; probe-n first 18x {code(n18)} with its Warning {n_first}, '
              f'200 {n200 is not None}')
    note = '' if setup_ok else 'the setup did not happen as scripted (see sip-south.txt)'
    t.check('control: probe-n answers 183 with a Warning, then 200',
            'the Warning of an accepting client\'s cached provisional response reaches the 200 (OK) to the controlling '
            'function (clause 6.3.3.2.3.2 step 7 as the non-controlling function applies it)', 'TS 24.379 6.3.3.2.3.2',
            n_in if setup_ok else 'fail', f'"{n_warn}" on the link\'s 200', actual, note)
    t.check('probe-b answers 183 with a Warning, then refuses 486',
            'the non-controlling function removed probe-b\'s cached provisional response on its refusal: the 200 (OK) '
            'to the controlling function carries no Warning of probe-b\'s 183', R('10.1.1.5.1/p5/2)'),
            (not b_in) if setup_ok else 'fail', f'no "{b_warn}" on the link\'s 200', actual, note)
    c200 = v.response(v.invite_to(c_id))
    c_sent = c200 is not None and any('g209-client-200' in w for w in headers(c200, 'warning'))
    t.check('probe-c answers 200 (OK) with a Warning',
            'the non-controlling function cached probe-c\'s 200 (OK): its Warning reaches the 200 (OK) to the '
            'controlling function (clause 6.3.3.2.3.2 step 7)', R('10.1.1.5.1/p4/2)'),
            any('g209-client-200' in w for w in lw) if (c_sent and l200) else 'fail', f'"{c_warn}" on the link\'s 200',
            f'link 200 Warning {lw}; probe-c 200 at mcptt-south with its Warning {c_sent}',
            '' if c_sent and l200 else 'the setup did not happen as scripted (see sip-south.txt)')


# ------------------------------------------------------------------------------
@case('MP.group.210', 'A client\'s Warning in a later provisional response (180 then 183 with a Warning; 183 then 183 '
                      'with a Warning): the non-controlling function caches each 183 and its Warning reaches the 200 '
                      '(OK) to the controlling function')
def _(t):
    # TS 24.379 10.1.1.5.1 p3 2): "For each SIP 183 (Session Progress) response received to each SIP INVITE request
    # sent to an MCPTT client, the non-controlling MCPTT function [...] shall cache the received response"; 6.3.3.2.3.2
    # step 7: the 200 (OK) includes the Warning header fields received in responses to the INVITE.
    if not nc_lab(t):
        return
    quiet_south(t)
    b_warn = '399 probe-b "199 g210-second-18x-after-180"'
    n_warn = '399 probe-n "199 g210-second-18x-after-183"'
    manual = {'answer_mode': 'manual'}
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi, ('B', 'C', 'N'), B=manual, N=manual), steps=south_affiliation(t, ('B', 'C', 'N')) + [
            S.rules('B', dict(method='INVITE', delay=3,
                              provisional=[180, dict(status=183, headers={'Warning': b_warn})])),
            S.rules('N', dict(method='INVITE', delay=3,
                              provisional=[183, dict(status=183, headers={'Warning': n_warn})])),
            # probe-c's 183 is reliable (Require 100rel): the non-controlling function PRACKs it (clause 10.1.1.5.1
            # p3 1))
            S.rules('C', dict(method='INVITE', delay=3,
                              provisional=[dict(status=183, headers={'Require': '100rel', 'RSeq': '1'})])),
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.expect('n-inv', 'INVITE', ua='N', timeout=12),
            S.expect('c-prack', 'PRACK', ua='C', timeout=8),
            S.wait(4),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    l200 = v.response(v.link_invite(tgi))
    lw = headers(l200, 'warning') if l200 else []
    for name, uid, warn, tag in (('probe-b (180, then 183 with a Warning)', 'probe-b', b_warn,
                                  'g210-second-18x-after-180'),
                                 ('probe-n (183, then 183 with a Warning)', 'probe-n', n_warn,
                                  'g210-second-18x-after-183')):
        res = v.responses(v.invite_to(t.lab.mcptt_id(uid)))
        prov = [code(m) for m in res if 100 < (code(m) or 0) < 200]
        arrived = any(tag in w for m in res if 100 < (code(m) or 0) < 200 for w in headers(m, 'warning'))
        setup_ok = any(code(m) == 200 for m in res) and l200 is not None
        t.check(f'{name}: Warning in the 200 (OK) to the controlling function',
                'the non-controlling function caches each 183 of the client and the 200 (OK) to the controlling '
                'function carries its Warning (clause 6.3.3.2.3.2 step 7)', R('10.1.1.5.1/p3/2)'),
                (any(tag in w for w in lw) if arrived else 'unchecked') if setup_ok else 'fail',
                f'"{warn}" on the link\'s 200', f'at mcptt-south, the 18x of {uid}: {prov}, the Warning in one: '
                f'{arrived}; the link 200 Warning {lw}', '' if arrived else 'the later 183 with the Warning did not '
                'reach mcptt-south (its participating function mcptt-server forwards only the first)')
    inv_c = v.invite_to(t.lab.mcptt_id('probe-c'))
    pracks = [m for m in v.requests('PRACK', SOUTH_SERVER)
              if inv_c and header(m, 'call-id') == header(inv_c, 'call-id')]
    reliable = [m for m in v.responses(inv_c) if code(m) == 183 and '100rel' in header(m, 'require')]
    t.check('probe-c answers its INVITE with a reliable 183 (Require 100rel, RSeq 1)',
            'the non-controlling function (mcptt-south) sends a PRACK towards probe-c', R('10.1.1.5.1/p3/1)'),
            (bool(pracks) if reliable else 'na'), 'PRACK from mcptt-south',
            f'{len(pracks)} PRACK from mcptt-south in the dialog; reliable 183 at mcptt-south {len(reliable)}; PRACK '
            f'at probe-c {r.received("c-prack") is not None}',
            '' if reliable else 'the participating function (mcptt-server) acknowledges the client\'s reliable 183 '
            'itself and passes no reliable 183 on to mcptt-south: the condition of the step is not met at it')


# ------------------------------------------------------------------------------
@case('MP.group.211', 'south\'s <on-network-required> member client-c (answering by hand after 3 s): the '
                      'non-controlling function sends a 183 with <required> "true" and answers the controlling '
                      'function once client-c answered')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    t.client('client-c', 'answer-mode manual')
    answered = 'not asked'
    try:
        with ProbesOnly(t, keep=('client-c',)), Temporary(t) as tgi:
            join = in_background(t, uas=uas(t, tgi), steps=south_affiliation(t) + [
                S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
                S.expect('b-inv', 'INVITE', ua='B', timeout=12),
                S.wait(12),
                S.bye('a-bye', 'call'),
                S.wait(2),
            ], timeout=200)
            if until(lambda: status(t, 'client-c').get('call_state') == 'ringing', 40):
                time.sleep(3)
                answered = t.client('client-c', 'answer') or 'answered'
            else:
                answered = 'client-c never rang'
            join()
            v = View(t)
            dump_sip(t, v)
    finally:
        time.sleep(1)
        t.client('client-c', 'answer-mode auto')
    lres = v.responses(v.link_invite(tgi))
    l183 = next((m for m in lres if code(m) == 183), None)
    l200 = next((m for m in lres if code(m) == 200), None)
    cc200 = v.response(v.invite_to(t.lab.mcptt_id('client-c')))
    b200 = v.response(v.invite_to(t.lab.mcptt_id('probe-b')))
    t.check('the controlling function invites south', 'a 183 of clause 6.3.4.2.2.1 with <required> "true"',
            R('10.1.1.5.2.2/p1/10)'), l183 is not None and info_elements(l183).get('required') == 'true',
            '183, <required>true', f'{[code(m) for m in lres]} {info_elements(l183) if l183 else None}')
    t.check('probe-b answers at once, client-c (required) by hand after 3 s', 'the 200 (OK) to the controlling '
            'function waits for the required member\'s 200', R('10.1.1.5.2.2/p6'), l200 is not None
            and cc200 is not None and b200 is not None and l200['time'] >= cc200['time'] - 0.01
            and b200['time'] < cc200['time'] - 1, 'link 200 after client-c\'s 200',
            f'probe-b {b200["time"] if b200 else None}, client-c {cc200["time"] if cc200 else None}, link '
            f'{l200["time"] if l200 else None}; client-c: {answered}')


# ------------------------------------------------------------------------------
@case('MP.group.212', 'The controlling function\'s INVITE meets a call of south in the emergency state: the '
                      'non-controlling function refuses it 403 with warning 166')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south, north = gid(t, 'south'), gid(t, 'north')
    name = 'temp-merge'
    tgi = gid(t, name)
    if formed(t, tgi):
        xcap(t, f'temporary-delete {name}')
    with ProbesOnly(t):
        rg = Regroup(t, name, 12, lambda: bool(call_on(t, SOUTH_SERVER, south)), joined=False)
        rg.start()
        try:
            r = t.run(uas={'A': dict(user='probe-a', affiliate=[north]), 'B': 'probe-b', 'C': 'probe-c'},
                      steps=south_affiliation(t) + [
                S.group_call('bcall', south, ua='B', info_extra=X.flags(emergency=True, alert=False),
                             headers={'Resource-Priority': X.RP['emergency']}),
                S.expect('c-inv', 'INVITE', ua='C', timeout=12),
                S.wait(8),  # client-a forms the temporary group meanwhile
                affiliation(t, 'a-aff', 'A', [north, tgi]), S.wait(1),
                S.group_call('call', tgi, info_extra=assoc(north)),
                S.wait(3),
                S.bye('a-bye', 'call'),
                # the emergency state of south is cancelled before the release
                X.reinvite('b-cancel', 'bcall', ua='B', group=south, emergency=False, rp=X.RP['normal']),
                S.wait(1),
                S.bye('b-bye', 'bcall', ua='B'),
                S.wait(1),
            ], timeout=300)
        finally:
            regroup_cleanup(t, rg)
        v = View(t)
        dump_sip(t, v)
    link = v.link_invite(tgi)
    final = v.final(link)
    w = mc_warnings(final) if final else []
    t.check('setup', 'probe-b\'s emergency call of south is set up, the temporary group formed meanwhile and called',
            'TS 24.379 10.1.1.5.2.3', r.status('bcall') == 200 and rg.formed is not None and link is not None,
            'bcall 200; formed; the INVITE to mcptt-south', f'bcall {r.status("bcall")}; formed {rg.formed}; link '
            f'{link is not None}; call {r.status("call")}; cancel {r.status("b-cancel")}; {rg.error}')
    t.check('the controlling function invites south while its call is in the emergency state',
            'mcptt-south refuses 403 with warning 166 (constituent group is in an emergency call state)',
            R('10.1.1.5.2.3/p1/2A)'), code(final) == 403 and any(c == 166 for c, _ in w), '403 166',
            f'{code(final)} {w}')


# ------------------------------------------------------------------------------
@case('MP.group.213', 'The controlling function refuses the INVITE of the non-controlling function (the caller is '
                      'affiliated to south only): the non-controlling function acts as the controlling function of '
                      'south and invites its members')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south = gid(t, 'south')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas={'A': dict(user='probe-a', affiliate=[gid(t, 'north'), tgi]), 'B': 'probe-b', 'C': 'probe-c'},
                  steps=south_affiliation(t) + [
            S.group_call('bcall', tgi, ua='B', info_extra=assoc(south)),
            S.wait(4),
            S.bye('b-bye', 'bcall', ua='B'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    b_id, c_id = t.lab.mcptt_id('probe-b'), t.lab.mcptt_id('probe-c')
    up = next(iter(v.calls_from(b_id, tgi, SOUTH_SERVER)), None)
    final = v.final(up)
    refused = final is not None and code(final) >= 300
    inv_c = next((m for m in v.requests('INVITE', SOUTH_SERVER) if initial(m) and refused
                  and m['time'] >= final['time'] - 0.05 and info_elements(m).get('mcptt-request-uri') == c_id), None)
    t.check('probe-b (affiliated to south, not to the temporary group) calls the temporary group from south',
            'on a refusal of the controlling function mcptt-south acts as the controlling function of south and '
            'invites its members (probe-c)', R('10.1.1.5.5/p3/2)'), (inv_c is not None) if refused else 'unchecked',
            'an INVITE to probe-c after the refusal', f'mcptt-south\'s INVITE {up is not None}, answered {code(final)} '
            f'{mc_warnings(final) if final else ""}; INVITE to probe-c {inv_c is not None}; at probe-b '
            f'{r.status("bcall")}', '' if refused else 'the controlling function accepted the INVITE: the paragraph '
            'is not reached on this lab')


# ------------------------------------------------------------------------------
def ncpol_lab(t):
    """True on the nc lab whose south has <on-network-allow-conference-state> (call_policy conference_members:
    mcv_lab.py prepare --service mcptt --temporary-merge --south-policy '{"conference_members": ["probe-b"]}');
    else one 'na' check."""
    site = json.loads((t.lab.directory / 'generated' / 'site.json').read_text())
    south = next((g for g in site['groups'] if g['id'] == gid(t, 'south')), {})
    if 'mcptt-south' in json.loads(t.lab.compose_file.read_text()).get('services', {}) \
            and (south.get('call_policy') or {}).get('conference_members'):
        return True
    t.check('lab', 'the nc lab with a conference state rule on south (--south-policy)', 'TS 24.379 10.1.3.5.1', 'na',
            'nc policy lab', 'another lab', 'run with --case on lab-mcpp-ncpol')
    return False


@case('MP.group.214', 'south\'s <on-network-allow-conference-state> at the non-controlling function: the conference '
                      'subscription of a member not allowed is refused 403 with warning 138 and goes no further '
                      '(port of MV.ncg.103)')
def _(t):
    if not ncpol_lab(t):
        return
    quiet_south(t)
    south, north = gid(t, 'south'), gid(t, 'north')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(north)),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.expect('c-inv', 'INVITE', ua='C', timeout=12),
            S.wait(1),
            sub_conf('c-sub', 'C', '{{target:c-inv}}', south),
            S.wait(1.5),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            S.wait(2),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    t.check('probe-a calls the temporary group; probe-b and probe-c (south) are invited through mcptt-south',
            'plumbing: the call is set up', 'TS 24.379 10.1.1.5.2.2',
            r.status('call') == 200 and r.received('b-inv') is not None and r.received('c-inv') is not None,
            '200; both invited', (r.status('call'), r.received('b-inv') is not None, r.received('c-inv') is not None))
    w = mc_warnings(r.final('c-sub')) if r.final('c-sub') else []
    at_south = [m for m in v.requests('SUBSCRIBE') if (header(m, 'event') or '') == 'conference'
                and t.lab.mcptt_id('probe-c') in (part(m, MCPTT_INFO) or '')]
    step = 'probe-c (not in south\'s <on-network-allow-conference-state> list) subscribes to the conference events'
    t.check(step, 'mcptt-south refuses it 403 (Forbidden) with warning 138', R('10.1.3.5.1/p2/1)', '10.1.3.5.1/p2/1)a)'),
            r.status('c-sub') == 403 and any(c == 138 for c, _ in w) and bool(at_south), '403 138 from mcptt-south',
            f'{r.status("c-sub")} {w}; SUBSCRIBE at mcptt-south {len(at_south)}')
    sub_call = (r.step('c-sub') or {}).get('call_id')
    c_notes = [m for m in r.incoming(ua='C', method='NOTIFY') if sub_call and m.get('call_id') == sub_call]
    up = [m for m in v.requests('SUBSCRIBE', SOUTH_SERVER) if (header(m, 'event') or '') == 'conference']
    b_time = (r.sent('b-sub') or {}).get('time', 0)
    t.check(step, 'nothing more for it: no NOTIFY to probe-c, no SUBSCRIBE of mcptt-south to the controlling function '
            'before probe-b\'s subscription', R('10.1.3.5.1/p2/1)b)'),
            r.status('c-sub') == 403 and not c_notes and all(m['time'] >= b_time - 0.05 for m in up),
            'no NOTIFY, no SUBSCRIBE upstream', f'{len(c_notes)} NOTIFY; upstream SUBSCRIBE times '
            f'{[round(m["time"] - b_time, 2) for m in up]} (relative to probe-b\'s)')
    t.check('probe-b (allowed) subscribes', 'accepted (200)', 'TS 24.379 10.1.3.5.1', r.status('b-sub') == 200, 200,
            r.status('b-sub'))


# ==============================================================================
# The cross-server lab (mcv_lab.py prepare --service mcptt --cross-server): mcptt-server as the non-controlling function
# of ptt-ext in a temporary group (a regroup) the crafted peer X (probe-ctl) controls, ports of MV.misc.30/31. X makes
# what the lab's own controlling function never does: refusable INVITEs, and floor control messages with a Track Info
# field naming one client, the acknowledgement bit on a Floor Taken / Floor Idle, a Floor Ack downstream.
def ua_refs(entry):
    from mcp_cases_floor_nc import ua_refs as refs
    return refs(entry)


def ua_fields(entry):
    from mcp_cases_floor_nc import ua_fields as fields
    return fields(entry)


def xs_focus(session):
    return f'<sip:{session}@{{{{ip}}}}:{{{{port}}}};transport=tcp>;isfocus;+g.3gpp.mcptt'


def xs_nc(t, stamp):
    """(tgi, the regroup creation steps, an INVITE step maker, the removal steps)."""
    import mcp_cases_mgmt as M
    tgi = f'sip:xs-nc-{stamp}@{t.lab.domain}'
    regroup = [[MCPTT_INFO, S.info(None, None, client_id=None)],
               [M.REGROUP, M.regroup_xml('create', tgi, M.G('ptt-remote'), groups=[M.EXT])]]

    def invite(name, accept=None, sdp=None, **kw):
        info = S.info('prearranged', M.EXT, client_id=None,
                      mcptt_calling_user_id=f'<mcpttURI>{t.lab.mcptt_id("probe-a")}</mcpttURI>',
                      mcptt_calling_group_id=f'<mcpttURI>{tgi}</mcpttURI>')
        headers = {'P-Asserted-Identity': f'<{M.xpsi()}>', 'Contact': xs_focus(f'xs-nc-{name}-{stamp}'),
                   'P-Asserted-Service': ICSI, 'Answer-Mode': 'Auto',
                   'Accept-Contact': accept if accept is not None else [ICSI_AC, PTT_AC]}
        return S.invite(name, info, ua='X', headers=headers, sdp=sdp, **{'from': M.xpsi()}, **kw)
    return tgi, [S.wait(1), M.x_message('create', regroup), S.wait(1)], invite, \
        [S.wait(0.5), M.x_message('remove', [[M.REGROUP, M.regroup_xml('remove', tgi)]]), S.wait(0.5)]


def xs_uas_nc():
    import mcp_cases_mgmt as M
    return {'X': M.peer_ua('X'), 'A': dict(user='probe-a', affiliate=[M.EXT]),
            'B': dict(user='probe-b', affiliate=[M.EXT]), 'C': dict(user='probe-c', affiliate=[M.EXT])}


@case('MP.group.215', 'Cross-server lab: X\'s INVITE to mcptt-server\'s non-controlling function of ptt-ext refused '
                      'without the MCPTT feature tags (403) or the speech codec (488), with no call of ptt-ext and '
                      'with one ongoing')
def _(t):
    import mcp_cases_mgmt as M
    if not M.has_xs(t):
        return
    stamp = int(time.time())
    tgi, create, invite, remove = xs_nc(t, stamp)
    no_audio = {'omit_media': ['audio']}
    # a group already regrouped refuses a call of its own (403 148): the call of ptt-ext for the join state is made
    # first, in a second run, and the regroup created while it goes on
    r = t.run(uas=xs_uas_nc(), steps=create + [
        invite('new-no-ptt', accept=[ICSI_AC]), S.wait(0.3),
        invite('new-no-icsi', accept=[PTT_AC]), S.wait(0.3),
        invite('new-no-codec', sdp=no_audio), S.wait(0.5),
    ] + remove, timeout=150)
    tgi2, create2, invite2, remove2 = xs_nc(t, stamp + 1)
    r2 = t.run(uas=xs_uas_nc(), steps=[
        S.group_call('call', M.EXT, headers={'Accept-Contact': [ICSI_AC, PTT_AC]}),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.wait(1)] + create2 + [
        invite2('join-no-ptt', accept=[ICSI_AC]), S.wait(0.3),
        invite2('join-no-icsi', accept=[PTT_AC]), S.wait(0.3),
        invite2('join-no-codec', sdp=no_audio), S.wait(0.5),
        S.bye('bye', 'call'), S.wait(1),
    ] + remove2, timeout=150)
    t.check('X regroups ptt-ext into its temporary group', 'plumbing: 200 (OK)', 'TS 24.379 16.2.4.1',
            r.status('create') == 200, 200, M.xs_outcome(r, 'create'))
    for when, rows in (('new', ('10.1.1.5.2.2/p1/3)a)', '10.1.1.5.2.2/p1/3)b)', '10.1.1.5.2.2/p1/2)')),
                       ('join', ('10.1.1.5.2.3/p1/2)a)', '10.1.1.5.2.3/p1/2)b)', '10.1.1.5.2.3/p1/1)'))):
        state = 'no call of ptt-ext ongoing' if when == 'new' else 'a call of ptt-ext ongoing (probe-a\'s)'
        if when == 'join':
            r = r2
            t.check('probe-a calls ptt-ext, then X regroups it', 'plumbing: the call is set up, probe-b invited; '
                    'the regroup 200 (OK)', 'TS 24.379 10.1.1.4.1',
                    r.status('call') == 200 and r.received('b-inv') is not None and r.status('create') == 200,
                    '200, 200', f'call {r.status("call")}; regroup {M.xs_outcome(r, "create")}')
        t.check(f'X\'s INVITE for the non-controlling function, {state}: Accept-Contact without g.3gpp.mcptt',
                '403 (Forbidden)', R(rows[0]), r.status(f'{when}-no-ptt') == 403, 403, M.xs_outcome(r, f'{when}-no-ptt'))
        t.check(f'the same, {state}: Accept-Contact without the MCPTT ICSI', '403 (Forbidden)', R(rows[1]),
                r.status(f'{when}-no-icsi') == 403, 403, M.xs_outcome(r, f'{when}-no-icsi'))
        t.check(f'the same, {state}: an SDP offer without the speech media (no MCPTT speech codec)',
                '488 (Not Acceptable Here)', R(rows[2]), r.status(f'{when}-no-codec') == 488, 488,
                M.xs_outcome(r, f'{when}-no-codec'))


@case('MP.group.216', 'Cross-server lab: the floor control server interface of mcptt-server (non-controlling function '
                      'of ptt-ext) with X as the controlling function: Floor Deny, Floor Ack, Floor Idle and Floor '
                      'Taken with a Track Info to one client, the acknowledgement of a Floor Taken / Floor Idle')
def _(t):
    import mcp_cases_mgmt as M
    if not M.has_xs(t):
        return
    stamp = int(time.time())
    tgi, create, invite, remove = xs_nc(t, stamp)
    b = t.lab.mcptt_id('probe-b')
    x = 'sip:xs-talker@mcx.test'
    # TS 24.380 clauses 8.2.5 to 8.2.12 (validate_on_network_floor): a Floor Granted has Duration, Floor Priority and
    # an Audio SSRC and no User ID; a Floor Taken an Audio SSRC and a Message Sequence Number
    ssrc = ('Audio SSRC of Granted Participant', 0x5157)
    taken = [("Granted Party's Identity", x), ('Permission to Request the Floor', 1), ssrc]
    uas_ = xs_uas_nc()
    uas_.pop('A')
    r = t.run(uas=uas_, steps=create + [
        invite('nc'),
        S.expect('b-inv', 'INVITE', ua='B', timeout=6),
        S.expect('c-inv', 'INVITE', ua='C', timeout=6),
        S.wait(1),
        S.tc('b-req', 'b-inv', 'Floor Request', [('Floor Priority', 5)], ua='B'),
        S.tc_wait('x-req', 'nc', 'Floor Request', ua='X', timeout=4),
        S.tc('x-deny', 'nc', 'Floor Deny', [('Reject Cause', {'cause': 1}), ('Track Info', {'copy': 'x-req'})],
             ua='X'),
        S.tc_wait('b-deny', 'b-inv', 'Floor Deny', ua='B', timeout=4),
        S.wait(0.3),
        S.tc('b-req2', 'b-inv', 'Floor Request', [('Floor Priority', 5)], ua='B'),
        S.tc_wait('x-req2', 'nc', 'Floor Request', ua='X', timeout=4),
        S.tc('x-grant', 'nc', 'Floor Granted', [('Duration', 30), ('Floor Priority', 5), ssrc,
                                               ('Track Info', {'copy': 'x-req2'})], ua='X'),
        S.tc_wait('b-granted', 'b-inv', 'Floor Granted', ua='B', timeout=4),
        S.tc('x-ack', 'nc', 'Floor Ack', [('Source', 2), ('Message Type', 1), ('Track Info', {'copy': 'x-req2'})],
             ua='X'),
        S.tc_wait('b-ack', 'b-inv', 'Floor Ack', ua='B', timeout=4),
        S.wait(0.3),
        S.tc('x-taken', 'nc', 'Floor Taken', taken + [('Message Sequence Number', 20)], ua='X', ack=True),
        S.tc_wait('b-taken', 'b-inv', 'Floor Taken', ua='B', timeout=4),
        S.tc_wait('x-taken-ack', 'nc', 'Floor Ack', ua='X', timeout=4, since='dialog'),
        S.wait(0.3),
        S.tc('x-idle', 'nc', 'Floor Idle', [('Message Sequence Number', 21)], ua='X', ack=True),
        S.tc_wait('x-idle-ack', 'nc', 'Floor Ack', ua='X', timeout=4),
        S.wait(0.5),
        S.tc('x-idle1', 'nc', 'Floor Idle', [('Message Sequence Number', 22), ('Track Info', {'copy': 'x-req2'})],
             ua='X'),
        S.tc_wait('b-idle1', 'b-inv', 'Floor Idle', ua='B', timeout=4),
        S.wait(0.5),
        S.tc('x-taken1', 'nc', 'Floor Taken', taken + [('Message Sequence Number', 23),
                                                      ('Track Info', {'copy': 'x-req2'})], ua='X'),
        S.tc_wait('b-taken1', 'b-inv', 'Floor Taken', ua='B', timeout=4),
        S.wait(1),
        S.bye('nc-bye', 'nc', ua='X'),
    ] + remove, timeout=150)

    def at(name):
        return (r.tc_of(name) or {}).get('t')

    def out(name):
        return at(name) or 0

    def got(ua, msg, start, end=None):
        return [e for e in r.tc(ua=ua) if e.get('dir') == 'in' and e.get('msg') == msg and e['t'] >= start - 0.01
                and (end is None or e['t'] < end)]

    t.check('X invites mcptt-server (non-controlling function of ptt-ext) to its temporary group call',
            'plumbing: 200 (OK); probe-b and probe-c invited; probe-b\'s Floor Request reaches X with a Track Info',
            'TS 24.379 10.1.1.5.2.2', r.status('nc') == 200 and r.received('b-inv') is not None
            and r.tc_of('x-req') is not None and ua_refs(r.tc_of('x-req')) is not None, '200, invited, request at X',
            f'create {r.status("create")}; nc {M.xs_outcome(r, "nc")}; B {r.received("b-inv") is not None}; '
            f'request at X {r.tc_of("x-req") is not None}')
    deny = r.tc_of('b-deny')
    step = 'X answers probe-b\'s request with a Floor Deny carrying the Track Info of the request (one reference)'
    t.check(step, 'the client named by the last reference gets the Floor Deny', X.FR('6.5.4.7/p1/1.', '6.5.4.7/p1/3.',
                                                                                 '6.5.5.3.6/p1/1.'),
            deny is not None and not got('C', 'Floor Deny', at('x-req') or 0), 'Floor Deny at probe-b only',
            f'B {deny is not None}; C {len(got("C", "Floor Deny", at("x-req") or 0))}')
    t.check(step, 'the only reference: the Track Info field is removed', X.FR('6.5.4.7/p1/2.'),
            deny is not None and ua_refs(deny) is None, 'no Track Info', ua_refs(deny) if deny else 'no Floor Deny')
    fa = r.tc_of('b-ack')
    t.check('X sends a Floor Ack with probe-b\'s Track Info while probe-b holds the permission',
            'probe-b gets the Floor Ack', X.FR('6.5.5.4.4/p1/1.', '6.5.5.5.2/p2/1.'), r.tc_of('b-granted') is not None and fa is not None,
            'Floor Ack at probe-b', f'granted {r.tc_of("b-granted") is not None}; Floor Ack {fa is not None}')
    xa = r.tc_of('x-taken-ack')
    xf = ua_fields(xa)
    t.check('X sends a Floor Taken (another talker) asking for an acknowledgement, no Track Info',
            'mcptt-server sends X a Floor Ack: Source 3 (non-controlling function), Message Type 2 (Floor Taken)',
            X.FR('6.5.4.9/p1/2.*2', '6.5.4.9/p1/2.*2#2'), xa is not None and xf.get('Source') == 3
            and xf.get('Message Type') == 2, 'Source 3, Message Type 2', xf or 'no Floor Ack')
    t.check('the same Floor Taken', 'probe-b, which held the permission, gets the Floor Taken',
            X.FR('6.5.5.4.6/p1/1.'), r.tc_of('b-taken') is not None, 'Floor Taken at probe-b',
            r.tc_of('b-taken') is not None)
    bt, ct = r.tc_of('b-taken'), next(iter(got('C', 'Floor Taken', out('x-taken'))), None)
    seqs = [ua_fields(e).get('Message Sequence Number') for e in (bt, ct)]
    kept = all(ua_fields(e).get("Granted Party's Identity") == x and
               ua_fields(e).get('Audio SSRC of Granted Participant') == 0x5157 for e in (bt, ct) if e)
    t.check('the same Floor Taken (no Track Info) at probe-b and probe-c', 'the received fields, and each client\'s '
            'own Message Sequence Number (not X\'s 20)', 'req 24.380:6.5.4.9/p1/2.-1; req 24.380:6.5.4.9/p1/2.-2',
            bt is not None and ct is not None and kept and 20 not in seqs and all(isinstance(n, int) for n in seqs),
            'Granted Party\'s Identity and Audio SSRC kept, local sequence numbers',
            f'B {ua_fields(bt)}; C {ua_fields(ct)}')
    bi = next(iter(got('B', 'Floor Idle', out('x-idle'), out('x-idle1') or None)), None)
    ci = next(iter(got('C', 'Floor Idle', out('x-idle'), out('x-idle1') or None)), None)
    iseq = [ua_fields(e).get('Message Sequence Number') for e in (bi, ci)]
    t.check('X\'s Floor Idle (no Track Info) at probe-b and probe-c', 'the received fields and each client\'s own '
            'Message Sequence Number (not X\'s 21)', 'req 24.380:6.5.4.8/p1/2.-1; req 24.380:6.5.4.8/p1/2.-2',
            bi is not None and ci is not None and 21 not in iseq and all(isinstance(n, int) for n in iseq),
            'local sequence numbers', f'B {ua_fields(bi)}; C {ua_fields(ci)}')
    ia = r.tc_of('x-idle-ack')
    xf = ua_fields(ia)
    t.check('X sends a Floor Idle asking for an acknowledgement, no Track Info',
            'a Floor Ack to X: Source 3, Message Type 5 (Floor Idle)', X.FR('6.5.4.8/p1/2.*2', '6.5.4.8/p1/2.*2#2'),
            ia is not None and xf.get('Source') == 3 and xf.get('Message Type') == 5, 'Source 3, Message Type 5',
            xf or 'no Floor Ack')
    s2 = at('b-taken1')
    idle_c = got('C', 'Floor Idle', out('x-idle1'), out('x-taken1'))
    t.check('X sends a Floor Idle with probe-b\'s Track Info', 'only probe-b gets it, without the Track Info',
            X.FR('6.5.4.8/p1/1.'), r.tc_of('b-idle1') is not None and ua_refs(r.tc_of('b-idle1')) is None and not idle_c,
            'Floor Idle at probe-b only', f'B {r.tc_of("b-idle1") is not None}; C {len(idle_c)}')
    taken_c = got('C', 'Floor Taken', out('x-taken1'))
    t.check('X sends a Floor Taken with probe-b\'s Track Info', 'only probe-b gets it, without the Track Info',
            X.FR('6.5.4.9/p1/1.'), r.tc_of('b-taken1') is not None and ua_refs(r.tc_of('b-taken1')) is None
            and not taken_c, 'Floor Taken at probe-b only', f'B {s2 is not None}; C {len(taken_c)}')


# ------------------------------------------------------------------------------
@case('MP.group.217', 'The non-controlling function ends its subscription to the conference event package at the '
                      'controlling function when its last client subscription ends (TS 24.379 clause 10.1.3.5.4)')
def _(t):
    if not nc_lab(t):
        return
    quiet_south(t)
    south = gid(t, 'south')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.wait(2),
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south),
            # mcptt-south subscribes at the controlling function a few seconds later (once the controlling
            # function's own subscription to it is there): the client's subscription ends after that
            S.wait(7),
            S.request('b-unsub', 'SUBSCRIBE', dialog='b-sub', ua='B',
                      headers={'Event': 'conference', 'Expires': '0'}),
            S.wait(2),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    ups = [m for m in v.requests('SUBSCRIBE', SOUTH_SERVER) if header(m, 'event') == 'conference']
    sub = r.sent('b-sub')
    start = next((m for m in ups if initial(m) and sub and m['time'] >= sub['time'] - 0.5), None)
    unsub = r.sent('b-unsub')
    t.check('setup', 'mcptt-south\'s subscription at the controlling function is there before probe-b ends its own',
            'TS 24.379 10.1.3.5.2', start is not None and unsub is not None and start['time'] < unsub['time'],
            'SUBSCRIBE up before b-unsub', f'up {start and start["time"]}, b-unsub {unsub and unsub["time"]}')
    end = next((m for m in ups if start and header(m, 'call-id') == header(start, 'call-id')
                and header(m, 'expires') == '0'), None)
    t.check('setup', 'the call on the temporary group reaches probe-b through mcptt-south; probe-b\'s subscription '
            'at mcptt-south makes it subscribe at the controlling function', 'TS 24.379 10.1.3.5.2',
            r.status('call') == 200 and r.status('b-sub') == 200 and start is not None, '200; b-sub 200; SUBSCRIBE up',
            f'{r.status("call")}; b-sub {r.status("b-sub")}; {len(ups)} conference SUBSCRIBE(s) from mcptt-south')
    t.check('probe-b ends its subscription (Expires 0), the last one at mcptt-south',
            'mcptt-south terminates its subscription at the controlling function: a SUBSCRIBE with Expires 0 in its '
            'dialog', R('10.1.3.5.4/p1/2)'), r.status('b-unsub') == 200 and end is not None,
            'b-unsub 200; SUBSCRIBE Expires 0 up', f'b-unsub {r.status("b-unsub")}; end {end is not None}')


@case('MP.group.218', 'The non-controlling function ends its subscription to the conference event package at the '
                      'controlling function when its last client subscription expires (TS 24.379 clause 10.1.3.5.4 '
                      'p3)')
def _(t):
    # MP-GRP-2: the expiry of the subscription timer (MP.group.217: the client's Expires 0).
    if not nc_lab(t):
        return
    quiet_south(t)
    south = gid(t, 'south')
    with ProbesOnly(t), Temporary(t) as tgi:
        r = t.run(uas=uas(t, tgi), steps=south_affiliation(t) + [
            S.group_call('call', tgi, info_extra=assoc(gid(t, 'north'))),
            S.expect('b-inv', 'INVITE', ua='B', timeout=12),
            S.wait(2),
            # mcptt-south subscribes at the controlling function a few seconds later; probe-b's subscription
            # (Expires 14) runs out, unrefreshed, after that
            sub_conf('b-sub', 'B', '{{target:b-inv}}', south, expires='14'),
            S.wait(22),
            S.bye('a-bye', 'call'),
            S.wait(2),
        ], timeout=200)
        v = View(t)
        dump_sip(t, v)
    ups = [m for m in v.requests('SUBSCRIBE', SOUTH_SERVER) if header(m, 'event') == 'conference']
    sub = r.sent('b-sub')
    start = next((m for m in ups if initial(m) and sub and m['time'] >= sub['time'] - 0.5), None)
    expiry = sub['time'] + 14 if sub else None
    t.check('setup', 'probe-b\'s subscription (Expires 14) at mcptt-south makes it subscribe at the controlling '
            'function before probe-b\'s expires', 'TS 24.379 10.1.3.5.2',
            r.status('call') == 200 and r.status('b-sub') == 200 and start is not None and start['time'] < expiry,
            '200; b-sub 200; SUBSCRIBE up before the expiry',
            f'{r.status("call")}; b-sub {r.status("b-sub")}; up {start and start["time"]}, expiry {expiry}')
    end = next((m for m in ups if start and header(m, 'call-id') == header(start, 'call-id')
                and header(m, 'expires') == '0'), None)
    bye = r.sent('a-bye')
    t.check('probe-b\'s subscription expires (the last one at mcptt-south), the call still up',
            'mcptt-south terminates its subscription at the controlling function: a SUBSCRIBE with Expires 0 in its '
            'dialog, after the expiry and before the call ends', R('10.1.3.5.4/p3'),
            end is not None and expiry is not None and expiry - 1 <= end['time'] and bye is not None
            and end['time'] < bye['time'], 'SUBSCRIBE Expires 0 between expiry and BYE',
            f'end {end and end["time"]}, expiry {expiry}, BYE {bye and bye["time"]}')
