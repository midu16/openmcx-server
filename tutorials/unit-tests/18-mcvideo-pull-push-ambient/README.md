# Unit Test Tutorial 18: MCVideo pull and push of video, and ambient viewing calls

One computer runs the OpenMCS system from the published images, with four headless clients in place of phones. Each
client sends a synthetic H.264 picture sequence as its camera. A script takes them through the MCVideo services in
which one user's video goes to another user, or to and from the server, without the usual request to transmit:

- a **video push** (TS 24.281 clause 13.2): client-a sends its video to client-b, and then to the MCVideo server,
  which records it and tells client-a where the recording is;
- a **video pull** (TS 24.281 clause 12.2): client-a asks for client-b's video, and then client-b asks the server for
  client-a's recording and sees the very pictures client-a pushed;
- **remote transmission** in a group call (TS 23.281 clauses 7.7.1.3.6.3 and 7.7.1.3.7, with the messages of TS 24.581
  clauses 9.2.22 to 9.2.25): client-a makes client-b transmit, then stops it;
- an **ambient viewing call** (TS 24.281 clause 15): client-a views client-b's camera without client-b's user being
  able to end it, or client-a asks client-b to view it; then a server release when someone calls client-b;
- refused requests for each.

A capture of the lab network records every SIP message, every video packet and every transmission control message,
so you can follow each call in Wireshark.

The tutorial is built on the scenarios `tests/integration/mcvideo_pull_push_scenario.py` and
`tests/integration/mcvideo_ambient_scenario.py` of the OpenMCS regression tests and uses the same images.
[Unit Test Tutorial 9](../09-remote-ambient-calls/README.md) shows the MCPTT ambient listening call, on which the
ambient viewing call is modelled.

> **SIP in clear, for learning.** The system runs in its debug mode: SIP goes over TCP without TLS (port 5060), so
> Wireshark shows every message, its SDP and its MCVideo XML. A real system uses TLS (End to End Tutorials 1 to 6).
> Video and transmission control are not encrypted in this tutorial in either mode. The HTTPS traffic to the common
> services (sign-in, configuration, keys) stays encrypted and is not captured.

<p align="center"><img src="images/architecture.svg" width="900" alt="Unit Test Tutorial 18: client-a pushes video to client-b and to the MCVideo server, pulls video from client-b, has client-b transmit remotely and views client-b; client-b pulls the recording; client-c and client-d are refused; the OpenMCS system (SIP core, MCVideo server, MCPTT and MCData servers, common services) on one computer, on the lab network 172.31.18.0/24"></p>

## The services

| | Who sends video | How it starts | Who may end it |
|---|---|---|---|
| One-to-one video push | the caller (client-a) | its INVITE is the implicit transmission request (`mc_implicit_request`) | either side |
| One-to-one video pull | the called user (client-b) | its Transmission Request once the call is up, without its user asking | either side |
| Video push to the server | the caller; the server records | the server answers at once and sends the recording's URL in a SIP INFO | the caller |
| Video pull from the server | the server replays a recording | the INVITE names the recording in `<video-pull-url>` | the caller |
| Remote transmission | the user named by the requester | a Remote Transmission request (RTCP APP `MCV0`, subtype 7) in a running call | the requester, by a cancel request (subtype 8) |
| Ambient viewing, `remote-init` | the viewed-to user (client-b), without being asked | client-a's INVITE; client-b's device answers silently | client-a only |
| Ambient viewing, `local-init` | the viewed-to user, who asked (client-a) | client-a's INVITE; client-b is told and views | both |

## What you need

- A computer with Docker and Docker Compose v2 (Linux, or Docker Desktop on macOS or Windows) and a bash shell for
  `run.sh` (on Windows: WSL or Git Bash).
- No phones, no camera, no network set-up, nothing to compile: the tutorial uses the **prebuilt OpenMCS images from
  Docker Hub** (`openmcx/openmcx-*:develop`) and publishes no port; everything stays on the computer.
- [Wireshark](https://www.wireshark.org/) to look at the capture (optional: `run.sh` prints a summary).

## 1. Make the configuration

```bash
cd tutorials/unit-tests/18-mcvideo-pull-push-ambient
docker compose run --rm setup
```

The setup container runs the generator of the regression lab (`tools/prepare-prearranged-test.py --debug-sip
--mcvideo`). It writes `./config` with these parts:

- a new certificate authority with the servers' and clients' certificates;
- the users `alice` (client-a), `bob` (client-b), `client-c` and `client-d`, each with an MCVideo ID
  (`sip:alice.mcvideo@mcx.test`, …), all in the group `operations`;
- their MCVideo rights (TS 24.484): alice may push to and pull from the server, start and end other users'
  transmissions and make both types of ambient viewing call; bob may pull from the server only; client-c may do none
  of these, but may make private calls; client-d may make no private calls, so no one-to-one push or pull either.

It runs once. To start over, see step 5. The certificates last 30 days.

## 2. Start the system

```bash
docker compose up -d --wait
```

After about half a minute `--wait` returns and every service is healthy, with the capture already running.

| Address | Container |
|---|---|
| 172.31.18.10 | SIP core (Kamailio) |
| 172.31.18.20 | MCPTT server (running, not used here) |
| 172.31.18.21 | MCData server (running, not used here) |
| 172.31.18.22 | MCVideo server |
| 172.31.18.51 | CRL distribution point (`crl`): the certificates' revocation list, which the servers and clients fetch over HTTP |
| 172.31.18.101 | client-a, user `alice` |
| 172.31.18.102 | client-b, user `bob` |
| 172.31.18.103 | client-c, user `client-c` |
| 172.31.18.104 | client-d, user `client-d` |

## 3. Run the steps

```bash
./run.sh
```

The script sends each command to a client and waits until the clients and the server show its result before going
on. It takes about two minutes. Each client compares the pictures it decodes with the ones the sender encoded, by RTP
timestamp, so a step passes only if the video arrived intact:

```
2. Video push: alice pushes her video to bob
  $ client-a: mcvideo-push sip:bob.mcvideo@mcx.test auto
  ok: alice and bob in a one-to-one video push call
  ok: alice transmits without asking; bob does not transmit
  ok: bob decodes alice's pictures, each equal to the one she encoded
...
7. Remote transmission in a group call: alice has bob transmit, then stops him; client-c may do neither
  $ client-a: mcvideo-call
  ok: all four in the MCVideo group call, nobody transmits
  $ client-a: mcvideo-remote-transmit sip:bob.mcvideo@mcx.test
  ok: alice's Remote Transmission request is granted (Result 1)
...
12. The capture: captures/18-mcvideo-pull-push-ambient-run.pcap.gz
```

Each command is the same program the clients run, with `--command`. To type one yourself:

```bash
docker compose exec client-a mcx-client --config /config/client-a.json --command "mcvideo-pull sip:bob.mcvideo@mcx.test auto"
docker compose exec client-a mcx-client --config /config/client-a.json --command "mcvideo-hangup"
```

| Step | Command | What happens |
|---|---|---|
| 1 | — | The four clients sign in and affiliate to `operations` for MCVideo. |
| 2 | `client-a: mcvideo-push <bob> auto`, `mcvideo-hangup` | A private call with `<session-type>one-to-one video push` (TS 24.281 clause 13.2.2.1). alice's offer is her transmission request, so the server grants it as soon as the call is up (TS 24.581 clause 6.2). bob is told the call is a push (clause 13.2.2.2), and asks to receive the video. |
| 3 | `client-a: mcvideo-pull <bob> auto`, `mcvideo-hangup` | The same with `one-to-one video pull` (clause 12.2): this time bob, the called user, transmits (clause 12.2.2.2). The server's offer to him has no `mc_implicit_request`, so his answer has none either (TS 24.581 clause 14.3.1), and his client asks with a Transmission Request as soon as the call is up. |
| 4 | `client-a: mcvideo-push-server`, `mcvideo-hangup` | `one-to-server video push` (clause 13.2.2.4), with no `resource-lists` body. The server answers at once, records the video, and sends the recording's URL to alice in a SIP INFO with `Info-Package: g.3gpp.mcvideo-info` and a `<video-push-url>` (clause 13.2.3.2.3). |
| 5 | `client-b: mcvideo-pull-server <url>`, `mcvideo-hangup` | `one-from-server video pull` (clause 12.2.2.4) names the recording in `<video-pull-url>`. The server replays it as recorded (clause 12.2.3.2.5), after a Media Transmission Notification that names the server as the transmitter: same SSRC, same RTP timestamps, so bob's pictures can be checked against alice's. |
| 6 | four refused calls | client-c pulling from and pushing to the server: 403 with warning `100` (clauses 12.2.3.2.5 and 13.2.3.2.3 step 2); bob pulling an unknown recording: 404; client-d pushing to alice: 403 with warning `107` (no private calls, clause 13.2.3.2.1 step 2). Nobody is invited. |
| 7 | `client-a: mcvideo-call`, `mcvideo-remote-transmit <bob>`, `mcvideo-remote-cancel <bob>`; client-c the same | In the group call, alice's Remote Transmission request names bob: the server grants bob the transmission as if he had asked, and answers alice. client-c may not end it. alice's cancel request revokes bob's transmission with cause #5 ("terminate the RTP stream"); bob ends it (TS 24.581 clause 6.2.4.5.5). client-c may not start client-d's transmission, and a cancel for a user who is not transmitting fails. |
| 8 | `client-a: mcvideo-ambient <bob> remote`, `client-b: mcvideo-hangup`, `client-a: mcvideo-hangup` | client-a views client-b (clause 15.2.1.1). bob's device is invited with `Priv-Answer-Mode: Auto` and a null `Alert-Info`, answers silently and transmits, with a Transmission Request as soon as the call is up. Only alice gets the release capability (`Feature-Caps`, annex D.3), so bob's own client refuses his hangup (clause 15.2.1.3 step 1). alice ends it. |
| 9 | `client-a: mcvideo-ambient <bob> local`, `client-b: mcvideo-hangup` | alice asks bob to view her (`local-init`): bob is invited with the release capability and may end the call, which he does. |
| 10 | `client-b: mcvideo-ambient <alice> remote` | bob may not make ambient viewing calls: the 1.0.0 client sends the call and the server refuses it with 403 and warning `154` (clause 15.4.2 step 3). Later clients read bob's MCVideo user profile, which does not allow it (`<allow-request-remote-initiated-ambient-viewing>`), and send nothing (clause 15.2.1.1); the step accepts either. |
| 11 | `client-a: mcvideo-ambient <bob> remote`, then `client-c: mcvideo-private <bob> auto` | A call to the viewed-to user ends the ambient viewing call (clause 15.4.3): BYE to bob first, then BYE to alice with `<release-reason>call-request-for-viewed-to-client`; only then is bob invited to client-c's call. |

## 4. Look at the capture

The script `run.sh` copies the capture of your run to `captures/18-mcvideo-pull-push-ambient-run.pcap.gz`. The folder also holds a reference
run, [`captures/18-mcvideo-pull-push-ambient-full.pcap.gz`](captures/18-mcvideo-pull-push-ambient-full.pcap.gz) (227 KB, 2 039 frames, more than a quarter of them video): the frame
numbers below and in the call flows are those of the reference. Wireshark opens the compressed file directly (or
`gunzip` it first).

The capture filter is `ip and not host 172.31.18.1 and (tcp port 5060 or (udp and not port 53) or icmp)`:

- SIP on 5060/tcp, with every TCP segment, so Wireshark rebuilds a message split over two segments;
- every UDP flow, since the video and transmission control ports come from the SDP and are not fixed;
- ICMP, which shows media sent to a closed port.

DNS, the encrypted HTTPS, the CRL fetches (HTTP to `crl`) and the host's own traffic on the bridge (172.31.18.1) are left out.

Each request a client sends usually appears twice, because the SIP core challenges it with `407` first and the client
sends it again with its credentials; the frame numbers below are those of the second one.

Wireshark learns the video ports and the payload type from the SDP, so it shows the video packets as `RTP` and
`H264` without any setting. The transmission control messages are RTCP APP packets named `MCV0` (sent by a client),
`MCV1` (sent by the server) and `MCV2` (either); Wireshark shows their subtype as a number (TS 24.581 clause 9.2.2.1:
for example `MCV1` 0 Transmission Granted, 4 Transmission Revoked, 6 Media Transmission Notification, 14 Transmission
End Notify, 15 Transmission idle).

Useful display filters:

| Filter | Shows |
|---|---|
| `sip.msg_body contains "session-type"` | The MCVideo INVITEs, with their session type. |
| `sip.Method == "INFO"` | The URL of the recording, from the server to client-a. |
| `sip.Warning` or `sip.Status-Code >= 400` | The refusals (warnings 100, 107, and the 404). |
| `rtcp.app.name contains "MCV"` | Transmission control. |
| `rtp` | The video. |
| `sip.Method == "BYE"` | The releases; the server's BYE to the viewing user carries the `<release-reason>`. |

What to look for, in the reference run:

- **Video push to bob** (frames 725 to 819): alice's INVITE (725) with `<session-type>one-to-one video push`, bob in a
  `resource-lists` entry and `mc_implicit_request` in the SDP. The server invites bob (731, 735); bob answers (737),
  and only then does alice get her 200 OK (742, 748). The server tells bob the transmission is idle (745), grants alice
  (751) with no Transmission Request from her, and tells bob who transmits: Media Transmission Notification (752, manual
  reception, TS 24.581 clause 6.3.6.3.3). bob asks for the video, Receive media request (753), and the server answers
  (754). The video flows alice → server → bob (from 755 and 758). alice's BYE (810) ends it; bob gets a Transmission
  End Notify (814) before his BYE (819).
- **Video pull from bob** (frames 834 to 928): the INVITE (834) with `one-to-one video pull`; the server's INVITE to bob
  (844) has no `mc_implicit_request`, so neither has bob's 200 OK (846): his client asks with a Transmission Request
  (858) once the call is up, and it is bob who is granted (859). alice gets a Media Transmission Notification (862)
  naming bob, asks for the video (863, 864), and receives it (from 865 and 868). alice sends no video.
- **Video push to the server** (frames 950 to 1040): the INVITE (950) with `one-to-server video push` and no
  `resource-lists`; the server answers 200 OK at once (954, 958) and invites nobody. Its INFO (961, to alice 963) has
  `Info-Package: g.3gpp.mcvideo-info` and the `<video-push-url>`
  `https://mcvideo-server/recordings/395f6c66336d54505f4433444f576142`, inside `<anyExt>` as the schema has it. alice
  answers 200 OK (967); her video (from 964, SSRC `0x8df55854`) goes to the server only.
- **Video pull from the server** (frames 1054 to 1140): bob's INVITE (1054) with `one-from-server video pull` and that URL
  in `<video-pull-url>`; 200 OK (1058, 1062). The server sends bob a Media Transmission Notification naming
  `sip:mcvideo@mcx.test` (1065), and bob asks for the video (1066, 1067). The server's video to bob (from 1068) has
  alice's SSRC `0x8df55854` and her RTP timestamps: the recording, replayed.
- **Refusals** (frames 1154 to 1218): 403 with warning `100 function not allowed due to video pull from server not
  authorised` (1158) and `… video push to server not authorised` (1177) for client-c; 404 for the unknown recording
  (1196); 403 with warning `107 user not authorised to make private calls` for client-d's push (1215). No INVITE leaves
  the server for any of them.
- **Remote transmission** (frames 1230 to 1514): the group call (1230) reaches bob (1239), client-c (1248) and
  client-d (1255); nobody transmits. alice's Remote Transmission request (`MCV0` 7, 1393) names bob: bob is granted
  (1394), the others are told bob transmits (client-c's Media Transmission Notification, 1396), and alice gets the
  Remote Transmission response (`MCV1` 11, 1398). bob's video reaches client-c (from 1403 and 1407). client-c's cancel
  request (1463) gets its response (1464) and changes nothing. alice's cancel request (1495) makes the server revoke
  bob (`MCV1` 4, 1496), tell the others that bob's transmission has ended (Transmission End Notify, client-c 1501) and
  everyone that the transmission is idle (client-c, 1502), and answer alice (1505); bob ends his transmission,
  Transmission end request (`MCV2` 0, 1497) and response (1506). client-c's request for client-d (1507, 1508) and
  alice's cancel for client-d (1509, 1510) grant nothing: client-d never transmits.
- **Ambient viewing, remote-init** (frames 1599 to 1785): alice's INVITE (1599) with `<session-type>ambient-viewing`
  and `<ambient-viewing-type>remote-init`. The server invites bob (1605, 1609) with `Priv-Answer-Mode: Auto` and
  `Alert-Info: <file:///dev/null>`, without the release capability; bob answers (1611) and alice gets her 200 OK with
  `Feature-Caps: *;+g.3gpp.mcvideo.ambient-viewing-call-release` (1616, 1621), without the null `Alert-Info`, which
  belongs only in the INVITE and in 180 and 183 responses (RFC 3261, RFC 7462). bob's client asks to transmit (1622)
  and is granted (1623), and his video goes to alice (from 1629 and 1632). bob's client sends no BYE; alice's BYE (1778)
  ends the call (the server's BYE to bob, 1785).
- **Ambient viewing, local-init** (frames 1800 to 1903): alice's INVITE (1800) with `local-init`; bob is invited with
  the release capability (1806, 1810) and no null alert. alice is granted (1825), her video reaches bob (from 1829 and
  1832), and bob's BYE (1896) ends it.
- **Refused ambient viewing call**: bob's client reads his MCVideo user profile, which does not allow the call, and
  sends no INVITE, so the capture has nothing for step 10 between bob's BYE (1896) and alice's next INVITE (1916);
  alice is not invited. (The 1.0.0 client sent it, and the server answered 403 with warning `154 user not authorised
  to make ambient viewing call`.)
- **Release by a call to the viewed-to user** (frames 1916 to 2025): alice views bob again (1916, 200 OK 1940).
  client-c's private call to bob (1978) reaches the server (1980); the server sends BYE to bob (1982), waits for his
  200 OK (1987), then sends BYE to alice with `<release-reason>call-request-for-viewed-to-client` (1991, 1992), and
  only then invites bob to client-c's call (1996, 1999); client-c gets its 200 OK (2013).

## 5. Stop or start over

```bash
docker compose down -v        # remove the containers and their data (status files, recordings, capture)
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
| `docker.io/openmcx/openmcx-common:develop`, `docker.io/openmcx/openmcx-http-proxy:develop`, `docker.io/openmcx/openmcx-user-db:develop` | The common services and the CRL distribution point (`crl`) |
| `docker.io/openmcx/openmcx-client:develop` | The headless client (`openMCS/openmcs-client` repository) |
| `docker.io/openmcx/openmcx-kamailio:develop` | The SIP core |
| `docker.io/library/mysql@sha256:…` | The SIP core's database |
| `docker.io/nicolaka/netshoot@sha256:…` | tcpdump, for the capture |

To use images you built yourself, change the `image:` lines in `docker-compose.yaml` (building them:
[docs/BUILD.md](../../../docs/BUILD.md)).

## When something does not work

- **A service stays unhealthy**: `docker compose logs <service>`.
- **A step of run.sh fails**: it prints the step that did not complete. `docker compose exec client-a cat
  /artifacts/client-a/status.json` shows a client's state (`mcvideo_call_state`, `mcvideo_video_mode`,
  `mcvideo_transmitting`, `mcvideo_last_call`, `mcvideo_remote_result`, `last_error`), and
  `/artifacts/mcvideo-server/status.json` the server's (`video_recorded`, `video_streamed`). Start over from a clean
  state with `docker compose down -v` and `docker compose up -d --wait`.
- **No capture, or `capture` exited**: `docker compose logs capture`. The capture container uses the host's network
  to reach the lab's bridge (`openmcx-ut18`), and the address range 172.31.18.0/24 must be free on the computer.
- **Certificates expired** (after 30 days): start over (step 5).

## How it is put together

- `docker-compose.yaml`: the regression lab of `prepare-prearranged-test.py --debug-sip --mcvideo` (the
  `mcvideo-pull-push` and `mcvideo-ambient` labs of `tools/regress.py`), written for the published images by
  `tools/tutorial-compose.py`. Each container has a fixed address, so the capture reads by role. The status files and
  the server's recordings are in a volume, and the capture runs on the lab's bridge.
- `run.sh`: MV-PP-01 to MV-PP-05 and MV-RT-01 to MV-RT-05 of `mcvideo_pull_push_scenario.py`, and MV-AV-01 to MV-AV-04
  of `mcvideo_ambient_scenario.py`, in one run. The SIP wire checks of the scenarios (MV-PP-06, MV-AV-05) are the
  frames listed in step 4. Left out: what the scenarios' test reports list as not implemented — remotely initiated
  video push, ambient viewing over a pre-established session, and the other release reasons of clause 15.4.3, which
  the MCPTT ambient listening call of [Unit Test Tutorial 9](../09-remote-ambient-calls/README.md) shows.
- `captures/18-mcvideo-pull-push-ambient-full.pcap.gz`: the reference run.

## Call flow

Drawn from the reference capture; the regression's test reports
([`tests/mcvideo/MCVIDEO_PULL_PUSH_TEST.md`](../../../tests/mcvideo/MCVIDEO_PULL_PUSH_TEST.md),
[`tests/mcvideo/MCVIDEO_AMBIENT_VIEWING_TEST.md`](../../../tests/mcvideo/MCVIDEO_AMBIENT_VIEWING_TEST.md)) have none.
The SIP core is left out.

**Video push to the server, then video pull from it** (steps 4 and 5). A = client-a, B = client-b.

```mermaid
sequenceDiagram
    participant A as Pushing user A
    participant S as MCVideo server
    participant B as Pulling user B
    A->>S: INVITE session-type one-to-server video push, no resource-lists, mc_implicit_request
    Note over S: Authorise A (403, warning 100)
    S-->>A: 200 OK
    S->>A: INFO Info-Package g.3gpp.mcvideo-info, video-push-url
    S->>A: Transmission Granted (MCV1 0)
    A->>S: Video (RTP H.264), recorded
    A-->>S: 200 OK (INFO)
    A->>S: BYE
    S-->>A: 200 OK
    B->>S: INVITE session-type one-from-server video pull, video-pull-url
    Note over S: Authorise B (403, warning 100), find the recording (404)
    S-->>B: 200 OK
    S->>B: Media Transmission Notification (MCV1 6), the server transmits
    B->>S: Receive media request (MCV0 4)
    S->>B: Receive media response (MCV1 7)
    S->>B: Video replayed: A's SSRC and timestamps
    B->>S: BYE
    S-->>B: 200 OK
```

**Remote transmission in a group call** (step 7). A = client-a, B = client-b, C = client-c (and client-d).

```mermaid
sequenceDiagram
    participant A as Requesting user A
    participant S as MCVideo server
    participant B as Remote user B
    participant C as Other members
    Note over A,C: Group call established, transmission idle
    A->>S: Remote Transmission request (MCV0 7), User ID B
    S->>B: Transmission Granted (MCV1 0)
    S->>A: Media Transmission Notification (MCV1 6), B transmits
    S->>C: Media Transmission Notification (MCV1 6), B transmits
    S->>A: Remote Transmission response (MCV1 11)
    B->>S: Video
    S->>C: Video
    A->>S: Remote Transmission cancel request (MCV0 8), User ID B
    S->>B: Transmission Revoked (MCV1 4), cause 5
    B->>S: Transmission end request (MCV2 0)
    S->>A: Transmission End Notify (MCV1 14)
    S->>A: Transmission idle (MCV1 15)
    S->>B: Transmission idle (MCV1 15)
    S->>C: Transmission End Notify (MCV1 14)
    S->>C: Transmission idle (MCV1 15)
    S->>A: Remote Transmission cancel response (MCV1 12)
    S->>B: Transmission end response (MCV2 1)
```

**Ambient viewing call, remote-init, then a release by a call to the viewed-to user** (steps 8 and 11). V = client-a
(viewing), T = client-b (viewed-to), C = client-c.

```mermaid
sequenceDiagram
    participant V as Viewing user V
    participant S as MCVideo server
    participant T as Viewed-to user T
    participant C as Calling user C
    V->>S: INVITE session-type ambient-viewing, remote-init, resource-lists T
    Note over S: Authorise V (403, warning 154)
    S-->>V: 183 Session Progress
    S->>T: INVITE ambient-viewing remote-init, Priv-Answer-Mode Auto, Alert-Info null
    Note over T: Answers silently, may not release
    T-->>S: 200 OK
    S-->>V: 200 OK, Feature-Caps ambient-viewing-call-release
    T->>S: Transmission Request
    S->>T: Transmission Granted
    T->>S: Video
    S->>V: Video
    C->>S: INVITE private call to T
    S->>T: BYE
    T-->>S: 200 OK
    S->>V: Transmission End Notify, Transmission idle
    S->>V: BYE, release-reason call-request-for-viewed-to-client
    V-->>S: 200 OK
    S->>T: INVITE private call from C
    T-->>S: 200 OK
    S-->>C: 200 OK
```

| Message | Frames |
|---|---|
| Push to bob: INVITE; server → bob; bob's 200 OK; 200 OK to alice; Granted to alice; first video in, out | 725; 731, 735; 737; 742, 748; 751; 755, 758 |
| Pull from bob: INVITE; bob's 200 OK; bob's Transmission Request; Granted to bob; first video in, out | 834; 846; 858; 859; 865, 868 |
| Push to the server: INVITE; 200 OK; INFO with the URL; alice's 200 OK; first video | 950; 954; 961, 963; 967; 964 |
| Pull from the server: INVITE; 200 OK; Media Transmission Notification; first replayed video | 1054; 1058; 1065; 1068 |
| Refusals: client-c pull, push (403); unknown recording (404); client-d push (403) | 1158; 1177; 1196; 1215 |
| Remote transmission: request; Granted to bob; response; bob's first video, to client-c | 1393; 1394; 1398; 1403, 1407 |
| Remote cancel: client-c's request, response; alice's request; Revoked; response; bob's end request, response | 1463, 1464; 1495; 1496; 1505; 1497, 1506 |
| Ambient remote-init: INVITE; server → bob; bob's 200 OK; 200 OK to alice; bob's Transmission Request; Granted to bob; first video in, out | 1599; 1605, 1609; 1611; 1616, 1621; 1622; 1623; 1629, 1632 |
| Ambient local-init: INVITE; server → bob; bob's 200 OK; Granted to alice; bob's BYE | 1800; 1806, 1810; 1812; 1825; 1896 |
| Ambient refused (by bob's client: no INVITE) | none |
| Release: client-c's INVITE; BYE to bob; his 200 OK; BYE to alice with the reason; bob invited to client-c's call | 1978; 1982; 1987; 1991; 1996 |
