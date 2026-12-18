# Unit Test Tutorial 19: MCVideo emergency, ad hoc and regrouped video calls

One computer runs the OpenMCS system from the published images, with four headless clients in place of phones. Each
client sends a synthetic H.264 picture sequence as its camera. A script takes them through the MCVideo services that
change who is called, or how urgently:

- an **emergency group call** (TS 24.281 clauses 6.2.8.1 and 9.2.1.4): its cancellation, a refused upgrade, **imminent
  peril**, and an emergency that **pre-empts** a normal transmission (TS 24.581 clause 6.3.4.4);
- an **emergency private call** (TS 24.281 clause 10.2.2) and an **emergency alert** with its cancellation (clause 11.2);
- **ad hoc group calls** (clause 22), with a list of users and with participant criteria, and an **ad hoc group
  emergency alert** (clause 12.1A);
- **regroups using a preconfigured group** (clause 21): a group regroup, a call on it, the refusals while it lasts, and a
  user regroup.

A capture of the lab network records every SIP message, every video packet and every transmission control message,
so you can follow each call in Wireshark.

The tutorial is built on the scenarios `tests/integration/mcvideo_emergency_scenario.py`,
`tests/integration/mcvideo_adhoc_scenario.py` and `tests/integration/mcvideo_regroup_scenario.py` of the OpenMCS
regression tests and uses the same images. The MCPTT counterparts are Unit Test Tutorials
[5](../05-emergency-imminent-peril/README.md) (emergency and imminent peril), [8](../08-adhoc-group-calls/README.md)
(ad hoc group calls) and [10](../10-dynamic-groups/README.md) (regroups): MCVideo follows the same procedures, with its
own MIME bodies and transmission control in place of floor control.

> **SIP in clear, for learning.** The system runs in its debug mode: SIP goes over TCP without TLS (port 5060), so
> Wireshark shows every message, its SDP and its MCVideo XML. A real system uses TLS (End to End Tutorials 1 to 6).
> Video and transmission control are not encrypted in this tutorial in either mode. The HTTPS traffic to the common
> services (sign-in, configuration, keys) stays encrypted and is not captured.

<p align="center"><img src="images/architecture.svg" width="900" alt="Unit Test Tutorial 19: client-a makes emergency, ad hoc and regrouped MCVideo calls and raises emergency alerts; client-b raises imminent peril and calls a user regroup; client-c is pre-empted and refused; client-d is refused; the OpenMCS system (SIP core, MCVideo server, MCPTT and MCData servers, common services) on one computer, on the lab network 172.31.19.0/24"></p>

## The services

| | How it is asked for | Who is told | Resource-Priority |
|---|---|---|---|
| Emergency group call | INVITE, or re-INVITE in the call, with `<emergency-ind>` true | every participant, by INVITE or re-INVITE | `mcpttp.15` |
| Imminent peril | the same with `<imminentperil-ind>` true | every participant | `mcpttp.10` |
| Emergency private call | private call INVITE with `<emergency-ind>` true | the called user | `mcpttp.15` |
| Emergency alert | SIP MESSAGE with `<alert-ind>` true and the user's location | the other affiliated members; the sender gets a receipt (`<alert-ind-rcvd>`) | — |
| Ad hoc group call | INVITE with `<session-type>adhoc` and a list of users, or criteria | the users listed, or those meeting the criteria | `mcpttp.0` |
| Ad hoc group emergency alert | SIP MESSAGE with `<adhoc-alert-ind>` true and criteria | the users meeting the criteria; the sender gets a receipt | — |
| Group regroup | SIP MESSAGE with an `application/vnd.3gpp.mcvideo-regroup+xml` body naming groups | every affiliated member of the groups | — |
| User regroup | the same, naming users | the users named | — |

The Resource-Priority values use the namespace `mcpttp` of RFC 8101, which TS 24.281 clause 4.6.1 asks MCVideo to use
as well.

## What you need

- A computer with Docker and Docker Compose v2 (Linux, or Docker Desktop on macOS or Windows) and a bash shell for
  `run.sh` (on Windows: WSL or Git Bash).
- No phones, no camera, no network set-up, nothing to compile: the tutorial uses the **prebuilt OpenMCS images from
  Docker Hub** (`openmcx/openmcx-*:develop`) and publishes no port; everything stays on the computer.
- [Wireshark](https://www.wireshark.org/) to look at the capture (optional: `run.sh` prints a summary).

## 1. Make the configuration

```bash
cd tutorials/unit-tests/19-mcvideo-emergency-adhoc-regroup
docker compose run --rm setup
```

The setup container runs the generator of the regression lab (`tools/prepare-prearranged-test.py --debug-sip
--mcvideo`). It writes `./config` with these parts:

- a new certificate authority with the servers' and clients' certificates;
- the users `alice` (client-a), `bob` (client-b), `client-c` and `client-d`, each with an MCVideo ID
  (`sip:alice.mcvideo@mcx.test`, …), all in the group `operations`; alice is also the only member of `video-closed`;
- the preconfigured group `video-regroup`, which may not be called itself (`<preconfigured-group-use-only>`): a
  regroup takes its configuration from it;
- the MCVideo priority policy of `operations`: alice and bob may raise and cancel an emergency, imminent peril and an
  emergency alert, only alice may cancel an alert, and client-c may do none of these; alice may make emergency private
  calls;
- the MCVideo rights (TS 24.484): every user but client-d may make ad hoc group calls; alice may raise and cancel an
  ad hoc group emergency alert; alice may regroup (`<allow-regroup>`), bob may not.

It runs once. To start over, see step 5. The certificates last 30 days.

## 2. Start the system

```bash
docker compose up -d --wait
```

After about half a minute `--wait` returns and every service is healthy, with the capture already running.

| Address | Container |
|---|---|
| 172.31.19.10 | SIP core (Kamailio) |
| 172.31.19.20 | MCPTT server (running, not used here) |
| 172.31.19.21 | MCData server (running, not used here) |
| 172.31.19.22 | MCVideo server |
| 172.31.19.51 | CRL distribution point (`crl`, serves `lab.crl`) |
| 172.31.19.101 | client-a, user `alice` |
| 172.31.19.102 | client-b, user `bob` |
| 172.31.19.103 | client-c, user `client-c` |
| 172.31.19.104 | client-d, user `client-d` |

## 3. Run the steps

```bash
./run.sh
```

The script sends each command to a client and waits until the clients and the server show its result before going
on. It takes about a minute and a quarter. Where video flows, the receiving client compares the pictures it decodes with the
ones the sender encoded, by RTP timestamp, so a step passes only if the video arrived intact:

```
2. Emergency group call: alice calls operations as an emergency; she cancels the emergency
  $ client-a: mcvideo-call emergency
  ok: all four in the group call
  ok: every member knows the call is an emergency
  $ client-a: mcvideo-emergency off
  ok: alice's cancellation is accepted (200)
  ok: every member back to normal
...
15. The capture: captures/19-mcvideo-emergency-adhoc-regroup-run.pcap.gz
```

Each command is the same program the clients run, with `--command`. To type one yourself:

```bash
docker compose exec client-a mcx-client --config /config/client-a.json --command "mcvideo-call emergency"
docker compose exec client-a mcx-client --config /config/client-a.json --command "mcvideo-hangup"
```

| Step | Command | What happens (TS 24.281 unless noted) |
|---|---|---|
| 1 | — | The four clients sign in and affiliate to `operations` for MCVideo. |
| 2 | `client-a: mcvideo-call emergency`, `mcvideo-emergency off` | alice's INVITE carries `<emergency-ind>` true, `<alert-ind>` false and `Resource-Priority: mcpttp.15` (clause 6.2.8.1.1). The server puts the group in the in-progress emergency state and invites the members with the same indication and priority (clause 9.2.1.4.1.1 step 6). alice cancels with a re-INVITE in her dialog, `<emergency-ind>` false and `mcpttp.0`; the server sends re-INVITEs to the other three, which bring them back to normal (clause 9.2.1.4.7 step 8). |
| 3 | `client-c: mcvideo-emergency on` | client-c is not in the group's priority policy: 403 (clause 9.2.1.4.7 step 3) with an MCVideo body whose `<emergency-ind>` and `<alert-ind>` are false (clause 6.3.3.1.13); the others are not told. |
| 4 | `client-b: mcvideo-imminent on`, `off` | bob's re-INVITE with `<imminentperil-ind>` true and `mcpttp.10` (clause 6.2.8.1.9): the server sends re-INVITEs to the others at `mcpttp.10` (clause 9.2.1.4.8); bob ends it the same way with `mcpttp.0`. |
| 5 | `client-a: mcvideo-emergency on`, `client-c: mcvideo-transmit`, `client-a: mcvideo-transmit`, `mcvideo-end`, `mcvideo-emergency off`, `mcvideo-hangup` | alice raises the emergency in the call (clause 9.2.1.4.7 step 6), and client-c, a normal user, starts to transmit. alice then asks to transmit: a request from a user in the emergency state pre-empts (TS 24.581 clause 6.3.4.4). The server revokes client-c's transmission with cause #4 (pre-empted), client-c ends it, and alice is granted; bob decodes her pictures. alice ends her transmission, cancels the emergency and leaves: under the server's policy the call ends for all, as she started it (clause 6.3.8.1). |
| 6 | `client-a: mcvideo-private <bob> auto emergency` | An emergency private call (clause 10.2.2): `<emergency-ind>` true and `mcpttp.15`, kept in the INVITE to bob (clause 10.2.2.4.1 step 6). |
| 7 | `client-a: mcvideo-alert on`, `off` | The emergency alert (clause 11.2.1.1): a SIP MESSAGE with `<alert-ind>` true and alice's location in `application/vnd.3gpp.mcvideo-location-info+xml`. The server answers 200, tells bob, client-c and client-d with the location (clause 11.2.3.1), and then sends alice a receipt with `<alert-ind-rcvd>` true (clause 6.3.3.1.19). The cancellation goes the same way with `<alert-ind>` false (clause 11.2.3.2). |
| 8 | `client-a: mcvideo-adhoc <bob> <client-c>`, `mcvideo-transmit`, `mcvideo-end`, `client-b: mcvideo-transmit`, `client-a: mcvideo-hangup`, `client-b: mcvideo-hangup` | An ad hoc group call with a list (clause 22.2.2.1.1): `<session-type>adhoc` and the two MCVideo IDs in a `resource-lists` body. The server assigns the ad hoc group identity (clause 22.4.2) and names it in `<mcvideo-calling-group-id>` of its INVITEs and of alice's 200 OK; client-d is not invited. The transmission goes round as in a group call. alice, the originator, leaves: an MCVideo ad hoc group call goes on without its initiator (clause 6.3.8.1 item 3 is for pre-arranged group calls), so bob and client-c stay in it, and bob goes on transmitting. Then bob leaves: client-c is alone and the server ends the call (clause 6.3.8.1). |
| 9 | `client-a: mcvideo-adhoc criteria affiliated:operations`, `mcvideo-hangup`, `client-b`, `client-c: mcvideo-hangup`, `client-d: mcvideo-adhoc <alice>` | The participants by criteria, in `<anyExt><call-participants-criteria>` (clause 22.2.2.1.1 step 12): every user affiliated to `operations` is invited. alice leaves, and the call goes on for the other three until they leave: after bob and client-c, client-d is alone and the server ends the call. client-d may not make ad hoc group calls: 403 with warning `185` (clause 22.3.2.1.1); nobody is invited. |
| 10 | `client-a: mcvideo-adhoc-alert affiliated:operations`, `cancel`; `client-b: mcvideo-adhoc-alert …` | The ad hoc group emergency alert (clause 12.1A.1.1): a SIP MESSAGE with `<adhoc-alert-ind>` true, the criteria and alice's location. The server creates an ad hoc group for it, tells the users meeting the criteria, and sends alice a receipt with `<adhoc-alert-ind-rcvd>` true (clause 12.1A.3.1). alice cancels it (clause 12.1A.3.2): the users are told, and after the 200 OK the server sends alice a receipt with `<adhoc-alert-ind>` false, `<adhoc-alert-ind-rcvd>` true and her `<mcvideo-client-id>` (clause 12.1A.3.2 step 4 g)); her client stays cancel pending (AH-MEA 4) until it arrives. bob may not raise one: his MCVideo user profile has no `<allow-activate-adhoc-group-emergency-alert>`, so his client refuses it and sends nothing (clause 6.2.8.1.27); the server would answer 403 with `<adhoc-alert-ind>` false. |
| 11 | `client-b: mcvideo-regroup create …`, `client-a: mcvideo-regroup create <video-rg1> <video-regroup> groups operations,video-closed` | bob has no `<allow-regroup>`: 403 with warning `160` (clause 21.2.2.2). alice's request is accepted (clause 21.2.3.1): 200, and every affiliated member of both groups is told with a SIP MESSAGE (clause 21.2.2.4): a multipart body with a copy of alice's `application/vnd.3gpp.mcvideo-info+xml` body first, then the regroup body, and both Accept-Contact header fields of her request (step 3 b) and d)). Each member told is affiliated with the regroup (step 3 h)). |
| 12 | `client-a: mcvideo-call group=<video-rg1>`, `mcvideo-transmit`, `mcvideo-hangup` | The notice made every member affiliated with the regroup (clause 21.2.1.3 step 4), so nobody sends an affiliation request for it. alice's call names the group she calls from, `operations`, in `<associated-group-id>` (clause 9.2.1.2.1.1 step 14 d) i)). The server invites the members of both groups; each INVITE names the regroup in `<mcvideo-calling-group-id>` and the member's constituent group in `<associated-group-id>` (clause 6.3.4.1.2 steps 6a and 6b). Her video reaches client-c. |
| 13 | `client-b: mcvideo-call`, `client-b: mcvideo-regroup remove …`, `client-a: mcvideo-regroup remove <video-rg1>` | A call on `operations` while it is regrouped: 403 with warning `148`, then the server sends bob a copy of the regroup notice (clause 9.2.1.4.2 step 5 c)). bob may not remove the regroup: 403 with warning `161`. alice removes it: 200, and every member is told, without the list of groups (clause 21.2.2.5). |
| 14 | `client-a: mcvideo-regroup create <video-rg2> <video-regroup> users bob,client-c`, `client-b: mcvideo-call group=<video-rg2>`, `client-a: mcvideo-regroup remove <video-rg2>` | A user regroup (clause 21.3): only bob and client-c are told, which affiliates them with it (clause 21.3.2.4), and bob's call on it reaches client-c, not alice or client-d. When bob leaves, client-c is alone and the server ends the call (clause 6.3.8.1). The removal tells both. |

## 4. Look at the capture

The script `run.sh` copies the capture of your run to `captures/19-mcvideo-emergency-adhoc-regroup-run.pcap.gz`. The folder also holds a
reference run, [`captures/19-mcvideo-emergency-adhoc-regroup-full.pcap.gz`](captures/19-mcvideo-emergency-adhoc-regroup-full.pcap.gz) (262 KB, 2 971 frames): the frame
numbers below and in the call flows are those of the reference. Wireshark opens the compressed file directly (or
`gunzip` it first).

The capture filter is `ip and not host 172.31.19.1 and (tcp port 5060 or (udp and not port 53) or icmp)`:

- SIP on 5060/tcp, with every TCP segment, so Wireshark rebuilds a message split over two segments;
- every UDP flow, since the video and transmission control ports come from the SDP and are not fixed;
- ICMP, which shows media sent to a closed port (a few packets still on their way when a client has left a call).

DNS, the encrypted HTTPS, the CRL fetches (HTTP on 8080/tcp) and the host's own traffic on the bridge (172.31.19.1)
are left out.

Each request a client sends usually appears twice, because the SIP core challenges it with `407` first and the client
sends it again with its credentials; the frame numbers below are those of the second one. A request from the MCVideo
server also appears twice: once from the server to the SIP core, once from the SIP core to the client.

Wireshark learns the video ports and the payload type from the SDP, so it shows the video packets as `RTP` and
`H264` without any setting. The transmission control messages are RTCP APP packets named `MCV0` (sent by a client),
`MCV1` (sent by the server) and `MCV2` (either); Wireshark shows their subtype as a number (TS 24.581 clause 9.2.2.1:
for example `MCV0` 0 Transmission Request, `MCV1` 0 Transmission Granted, 4 Transmission Revoked, 15 Transmission
idle, 14 Transmission end notify, `MCV2` 0 Transmission end request).

Useful display filters:

| Filter | Shows |
|---|---|
| `sip.Resource-Priority` | The priority of each request: `mcpttp.0`, `mcpttp.10`, `mcpttp.15`. |
| `sip.msg_body contains "emergency-ind"` | The emergency INVITEs, re-INVITEs and MESSAGEs. |
| `sip.msg_body contains "alert-ind"` | The alerts, their receipts and the ad hoc group alerts. |
| `sip.msg_body contains "adhoc"` | The ad hoc group calls and alerts. |
| `sip.msg_body contains "regroup-action"` | The regroup requests and notices. |
| `sip.Warning` or `sip.Status-Code >= 400` | The refusals (warnings 148, 160, 161, 185). |
| `rtcp.app.name contains "MCV"` | Transmission control. |

What to look for, in the reference run:

- **Emergency group call** (frames 708 to 749): alice's INVITE (708) with `Resource-Priority: mcpttp.15`,
  `<emergency-ind>` true and `<alert-ind>` false. The server's INVITEs to bob (714), client-c (724)
  and client-d (732) carry the same priority and indication; alice's 200 OK (749) too.
- **Cancellation** (frames 871 to 886): alice's re-INVITE (871) with `<emergency-ind>` false and
  `mcpttp.0`, the 200 OK (876), and the server's re-INVITEs to bob (878), client-c (883) and
  client-d (886).
- **Refused upgrade** (frames 925 to 933): client-c's re-INVITE (925) at `mcpttp.15`; the 403 (930,
  to client-c 933) with `<emergency-ind>` false and `<alert-ind>` false. No re-INVITE goes to the others.
- **Imminent peril** (frames 945 to 1012): bob's re-INVITE (945) with `<imminentperil-ind>` true and
  `mcpttp.10`, the re-INVITEs to alice (954), client-c (956) and client-d (959); bob's
  re-INVITE back to `mcpttp.0` (996) and its re-INVITEs (1007 to 1012).
- **Pre-emption** (frames 1048 to 1290): alice's emergency re-INVITE (1048) and the server's re-INVITEs
  (1057 to 1065); client-c's Transmission Request (`MCV0` 0, 1095) and Granted (1096).
  alice's Transmission Request (1140) makes the server revoke client-c (`MCV1` 4, 1141); client-c ends its
  transmission (`MCV2` 0, 1143), the server tells alice (1145), bob (1147) and client-d (1150) that it has
  ended (`MCV1` 14), and only then is alice granted (1146). Her video reaches the server
  (1152) and bob (1157). alice's cancellation (1231) and her BYE (1281), then the server's BYEs to bob
  (1290), client-d (1288) and client-c (1285).
- **Emergency private call** (frames 1374 to 1408): alice's INVITE (1374) with `<session-type>private`,
  `<emergency-ind>` true and `mcpttp.15`; the server's INVITE to bob (1380) keeps both.
- **Emergency alert** (frames 1427 to 1500): alice's MESSAGE (1427) with `<alert-ind>` true and the
  `mcvideo-location-info` body; the 200 OK (1431); the MESSAGEs to bob (1434), client-c (1442) and
  client-d (1449) with alice in `<mcvideo-calling-user-id>` and her location; the receipt to alice
  (1451) with `<alert-ind-rcvd>` true. The cancellation (1469, 200 OK 1472) goes to alice herself (1474)
  and the same three (1476 to 1481), and its receipt (1483) has `<alert-ind>` false and `<alert-ind-rcvd>`
  true.
- **Ad hoc group call** (frames 1520 to 1906): alice's INVITE (1520) with `<session-type>adhoc` and bob and
  client-c in `resource-lists`. The server's INVITEs to bob (1526) and client-c (1536) name the ad hoc
  group `sip:adhoc-ze7RN0C87QPjJIQ4lrlJ3zki8EXWhnqaBVq4HPLDOj8@mcx.test` in `<mcvideo-calling-group-id>`, as does alice's 200 OK (1545). alice is granted
  (1641) and her video reaches client-c (1651); then bob is granted (1704). alice's BYE
  (1750) leaves bob and client-c in the call, bob still transmitting; bob's BYE (1895) leaves client-c alone, and
  the server sends its BYE to client-c (1906). No INVITE goes to client-d.
- **By criteria** (frames 1939 to 2228): alice's INVITE (1939) with
  `<anyExt><call-participants-criteria>affiliated:sip:operations@mcx.test`; INVITEs to bob (1945), client-c
  (1955) and client-d (1962). alice's BYE (2103) leaves the other three in the call until bob (2145) and
  client-c (2178) leave and the server sends its BYE to client-d (2189). client-d's own ad hoc INVITE (2220) gets 403 with
  `Warning: 399 mcvideo-server "185 user is not authorised to initiate the adhoc group call"` (2228).
- **Ad hoc group emergency alert** (frames 2249 to 2312): alice's MESSAGE (2249) with
  `<adhoc-alert-ind>` true, the criteria and her location; the MESSAGEs to bob (2253),
  client-c (2261) and client-d (2268) with the alert's ad hoc group `sip:adhoc-EdBkZft7slbV4K1E-H2UXVregkill2RlCLIWZs3QvBI@mcx.test`; the 200 OK (2270); the receipt to
  alice (2271) with `<adhoc-alert-ind-rcvd>` true. The cancellation (2290) and its MESSAGEs to alice herself and the
  three others (2293 to 2301), then, after its 200 OK (2296), the receipt to alice (2312) with `<adhoc-alert-ind>` false,
  `<adhoc-alert-ind-rcvd>` true, the alert's ad hoc group and her `<mcvideo-client-id>`.
  bob's client refuses his alert itself and sends no MESSAGE.
- **Group regroup** (frames 2332 to 2372): bob's request (2332) refused with warning `160` (2336). alice's
  MESSAGE (2344) with `application/vnd.3gpp.mcvideo-regroup+xml`: `<mcvideo-regroup-uri>` `video-rg1`,
  `<preconfigured-group>` `video-regroup`, `<groups-for-regroup>` and `<regroup-action>create`; the 200 OK (2348);
  the notices to alice (2351), bob (2353), client-c (2355) and client-d
  (2359). Each notice is a multipart body, a copy of alice's mcvideo-info body (her `<mcvideo-client-id>`) first and
  then the regroup body, with both Accept-Contact header fields of her request, `+g.3gpp.mcvideo` and the MCVideo ICSI.
  The copy after a refused call and the removal notices below are built the same way.
- **The call on the regroup** (frames 2402 to 2629): no affiliation request precedes it. alice's INVITE (2402) with
  `video-rg1` in `<mcvideo-request-uri>` and `operations` in `<associated-group-id>`; the server's INVITEs to bob
  (2409), client-c (2419) and client-d (2426) with `video-rg1` in `<mcvideo-calling-group-id>` and `operations` in
  `<associated-group-id>`; alice's video reaches client-c (2578).
- **While regrouped** (frames 2722 to 2782): bob's call on `operations` (2722) gets 403 with warning `148`
  (2726), then a copy of the regroup notice (2728). bob's removal (2746) gets 403 with warning `161`
  (2750). alice's removal (2758, 200 OK 2762) and the notices (2765 to 2773) with
  `<regroup-action>remove` and no `<groups-for-regroup>`.
- **User regroup** (frames 2801 to 2961): alice's request (2801) with `<users-for-regroup>`; notices to bob
  (2807) and client-c (2810) only. bob's call (2832) reaches client-c (2838); bob's BYE
  (2911) and the server's BYE to client-c (2915). The removal (2948) tells bob (2954) and client-c
  (2956).

## 5. Stop or start over

```bash
docker compose down -v        # remove the containers and their data (status files, capture)
rm -rf config                 # with down -v: start over at step 1
```

To run the steps again on the same system, run `./run.sh` again: the capture keeps everything since `up`. For a new
capture, `docker compose down -v` and `docker compose up -d --wait` first (the configuration stays).

## Images

The compose file names every image in full, all from Docker Hub:

| Image | What it is |
|---|---|
| `docker.io/openmcx/openmcx-setup:develop` | The setup: the lab's generator |
| `docker.io/openmcx/openmcx-mcvideo-server:develop` | The MCVideo server |
| `docker.io/openmcx/openmcx-mcptt-server:develop`, `docker.io/openmcx/openmcx-mcdata-server:develop` | The MCPTT and MCData servers |
| `docker.io/openmcx/openmcx-common:develop`, `docker.io/openmcx/openmcx-http-proxy:develop`, `docker.io/openmcx/openmcx-user-db:develop` | The common services and the CRL distribution point |
| `docker.io/openmcx/openmcx-client:develop` | The headless client (`openMCS/openmcs-client` repository) |
| `docker.io/openmcx/openmcx-kamailio:develop` | The SIP core |
| `docker.io/library/mysql@sha256:…` | The SIP core's database |
| `docker.io/nicolaka/netshoot@sha256:…` | tcpdump, for the capture |

To use images you built yourself, change the `image:` lines in `docker-compose.yaml` (building them:
[docs/BUILD.md](../../../docs/BUILD.md)).

## When something does not work

- **A service stays unhealthy**: `docker compose logs <service>`.
- **A step of run.sh fails**: it prints the step that did not complete. `docker compose exec client-a cat
  /artifacts/client-a/status.json` shows a client's state (`mcvideo_call_state`, `mcvideo_call_type`,
  `mcvideo_group`, `mcvideo_priority`, `mcvideo_priority_result`, `mcvideo_alerts`, `mcvideo_adhoc_alert_state`,
  `mcvideo_regroups`, `mcvideo_regroup_result`, `mcvideo_last_call`, `last_error`), and
  `/artifacts/mcvideo-server/status.json` the server's (`affiliations`). Start over from a clean state with
  `docker compose down -v` and `docker compose up -d --wait`.
- **A step stops after the regroup is created**: a regroup lives until it is removed; if a run stopped half-way, start
  over from a clean state as above.
- **No capture, or `capture` exited**: `docker compose logs capture`. The capture container uses the host's network
  to reach the lab's bridge (`openmcx-ut19`), and the address range 172.31.19.0/24 must be free on the computer.
- **Certificates expired** (after 30 days): start over (step 5).

## How it is put together

- `docker-compose.yaml`: the regression lab of `prepare-prearranged-test.py --debug-sip --mcvideo` (the
  `mcvideo-emergency`, `mcvideo-adhoc` and `mcvideo-regroup` labs of `tools/regress.py`), written for the published
  images by `tools/tutorial-compose.py`. Each container has a fixed address, so the capture reads by role. The status
  files are in a volume, and the capture runs on the lab's bridge.
- `run.sh`: MV-EM-01 to MV-EM-07 of `mcvideo_emergency_scenario.py`, MV-AH-01 to MV-AH-04 and MV-AH-06 of
  `mcvideo_adhoc_scenario.py`, and MV-RG-01 to MV-RG-06 of `mcvideo_regroup_scenario.py`, in one run. The SIP wire
  checks of the scenarios (MV-EM-08, MV-AH-05, MV-RG-07) are the frames listed in step 4. Left out: what the scenarios'
  test reports list as not exercised — the late emergency alert, cancelling an emergency private call, modifying an ad
  hoc call's participants, a regroup removed by the server, chat regroups.
- `captures/19-mcvideo-emergency-adhoc-regroup-full.pcap.gz`: the reference run.

## Call flow

Drawn from the reference capture; the regression's test reports
([`tests/mcvideo/MCVIDEO_EMERGENCY_TEST.md`](../../../tests/mcvideo/MCVIDEO_EMERGENCY_TEST.md),
[`tests/mcvideo/MCVIDEO_ADHOC_TEST.md`](../../../tests/mcvideo/MCVIDEO_ADHOC_TEST.md),
[`tests/mcvideo/MCVIDEO_REGROUP_TEST.md`](../../../tests/mcvideo/MCVIDEO_REGROUP_TEST.md)) have none. The SIP core is
left out.

**An emergency in a group call, and the pre-emption** (step 5). A = client-a, C = client-c (transmitting), O = the
other participants.

```mermaid
sequenceDiagram
    participant A as Emergency user A
    participant S as MCVideo server
    participant C as Transmitting user C
    participant O as Other participants
    A->>S: re-INVITE emergency-ind true, Resource-Priority mcpttp.15
    S-->>A: 200 OK
    S->>C: re-INVITE emergency-ind true, mcpttp.15
    S->>O: re-INVITE emergency-ind true, mcpttp.15
    C->>S: Transmission Request (MCV0 0)
    S->>C: Transmission Granted (MCV1 0)
    C->>S: Video
    A->>S: Transmission Request (MCV0 0)
    Note over S: A is in the emergency state: pre-emptive
    S->>C: Transmission Revoked (MCV1 4), cause 4
    C->>S: Transmission end request (MCV2 0)
    S->>A: Transmission End Notify (MCV1 14)
    S->>O: Transmission End Notify (MCV1 14)
    S->>A: Transmission Granted (MCV1 0)
    A->>S: Video
    S->>O: Video
```

**Emergency alert and its cancellation** (step 7). A = client-a, M = bob, client-c and client-d.

```mermaid
sequenceDiagram
    participant A as Alerting user A
    participant S as MCVideo server
    participant M as Other affiliated members
    A->>S: MESSAGE alert-ind true, mcvideo-location-info
    Note over S: Authorise A (group priority policy)
    S-->>A: 200 OK
    S->>M: MESSAGE alert-ind true, calling user A, location
    S->>A: MESSAGE alert-ind true, alert-ind-rcvd true
    A->>S: MESSAGE alert-ind false
    S-->>A: 200 OK
    S->>M: MESSAGE alert-ind false
    S->>A: MESSAGE alert-ind false, alert-ind-rcvd true
```

**Ad hoc group call with a list** (step 8). A = client-a, B = client-b, C = client-c.

```mermaid
sequenceDiagram
    participant A as Originator A
    participant S as MCVideo server
    participant B as Listed user B
    participant C as Listed user C
    A->>S: INVITE session-type adhoc, resource-lists B, C
    Note over S: Authorise A (403, warning 185), assign the ad hoc group identity
    S->>B: INVITE adhoc, mcvideo-calling-group-id ad hoc group
    B-->>S: 200 OK
    S->>C: INVITE adhoc, mcvideo-calling-group-id ad hoc group
    C-->>S: 200 OK
    S-->>A: 200 OK, mcvideo-calling-group-id ad hoc group
    A->>S: Transmission Request, then video
    S->>B: Video
    S->>C: Video
    A->>S: BYE
    Note over S: The call goes on without A
    B->>S: BYE
    Note over S: C is alone: the call ends
    S->>C: BYE
```

**Group regroup, a call on it, and a call on a regrouped group** (steps 11 to 13). A = client-a, B = client-b,
M = all members (A, B, client-c, client-d).

```mermaid
sequenceDiagram
    participant A as Regrouping user A
    participant S as MCVideo server
    participant B as Member B
    participant M as Affiliated members
    A->>S: MESSAGE mcvideo-regroup+xml create video-rg1, groups operations, video-closed
    Note over S: Authorise A (403, warning 160)
    S-->>A: 200 OK
    S->>M: MESSAGE copy of A's mcvideo-info + regroup notice video-rg1, groups, create
    Note over M: Affiliated with video-rg1 (no request)
    A->>S: INVITE mcvideo-request-uri video-rg1, associated-group-id operations
    S->>M: INVITE mcvideo-calling-group-id video-rg1, associated-group-id operations
    M-->>S: 200 OK
    S-->>A: 200 OK
    B->>S: INVITE mcvideo-request-uri operations
    S-->>B: 403 warning 148 group is regrouped
    S->>B: MESSAGE copy of the regroup notice
    A->>S: MESSAGE regroup remove video-rg1
    S-->>A: 200 OK
    S->>M: MESSAGE regroup notice video-rg1, remove
```

| Message | Frames |
|---|---|
| Emergency group call: INVITE; to bob, client-c, client-d; 200 OK to alice | 708; 714, 724, 732; 749 |
| Cancellation: re-INVITE; 200 OK; re-INVITEs to bob, client-c, client-d | 871; 876; 878, 883, 886 |
| Refused upgrade: client-c's re-INVITE; 403 | 925; 930 |
| Imminent peril: bob's re-INVITE; re-INVITEs to alice, client-c, client-d; bob's end | 945; 954, 956, 959; 996 |
| Pre-emption: alice's emergency re-INVITE; client-c's request, Granted; alice's request; Revoked to client-c; client-c's end request; End Notify to alice, bob, client-d; Granted to alice | 1048; 1095, 1096; 1140; 1141; 1143; 1145, 1147, 1150; 1146 |
| Call end: alice's BYE; BYEs to bob, client-c, client-d | 1281; 1290, 1285, 1288 |
| Emergency private call: INVITE; to bob | 1374; 1380 |
| Emergency alert: MESSAGE; 200 OK; to bob, client-c, client-d; receipt | 1427; 1431; 1434, 1442, 1449; 1451 |
| Alert cancellation: MESSAGE; 200 OK; to alice, bob, client-c, client-d; receipt | 1469; 1472; 1474, 1476, 1478, 1481; 1483 |
| Ad hoc call: INVITE; to bob, client-c; 200 OK; Granted to alice; alice's BYE; bob's BYE; BYE to client-c | 1520; 1526, 1536; 1545; 1641; 1750; 1895; 1906 |
| By criteria: INVITE; to bob, client-c, client-d; alice's BYE; bob's, client-c's BYEs; BYE to client-d; client-d's INVITE; 403 (185) | 1939; 1945, 1955, 1962; 2103; 2145, 2178; 2189; 2220; 2224 |
| Ad hoc alert: MESSAGE; 200 OK; to bob, client-c, client-d; receipt; cancellation; its 200 OK; its receipt | 2249; 2270; 2253, 2261, 2268; 2271; 2290; 2296; 2312 |
| Group regroup: bob's 403 (160); alice's MESSAGE; 200 OK; notices to alice, bob, client-c, client-d | 2336; 2344; 2348; 2351, 2353, 2355, 2359 |
| Call on the regroup: INVITE; to bob, client-c, client-d; 200 OK to alice | 2402; 2409, 2419, 2426; 2443 |
| While regrouped: bob's INVITE; 403 (148); notice copy; bob's removal 403 (161); alice's removal; notices | 2722; 2726; 2728; 2750; 2758; 2765, 2767, 2769, 2773 |
| User regroup: MESSAGE; notices to bob, client-c; bob's INVITE; to client-c; removal; notices | 2801; 2807, 2810; 2832; 2838; 2948; 2954, 2956 |
