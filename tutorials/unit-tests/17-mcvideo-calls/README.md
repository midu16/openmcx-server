# Unit Test Tutorial 17: MCVideo group and private calls with transmission control

One computer runs the OpenMCS system from the published images, with four headless clients in place of phones.
A script takes them through on-network MCVideo calls (TS 24.281) and their transmission control (TS 24.581):

- a prearranged group call: every member joins, one member at a time transmits video, the others receive it;
- reception control: a member that accepts video by hand, and a member that pauses its reception;
- the transmission queue, a rejected request, and a transmission the server revokes after its 15 s;
- a group call with an implicit transmission request, and the two ways the server ends a group call;
- private calls with transmission control (automatic and manual commencement, declined, refused) and one without
  transmission control, where both users send video at once.

A capture of the lab network records every SIP message, every transmission control message and the H.264 video, so
you can follow each call in Wireshark.

The tutorial is built on two scenarios of the OpenMCS regression tests,
`tests/integration/mcvideo_group_call_scenario.py` and `tests/integration/mcvideo_private_call_scenario.py`, and uses
the same images.

> **SIP in clear, for learning.** The system runs in its debug mode: SIP goes over TCP without TLS (port 5060), so
> Wireshark shows every message, its SDP and its MCVideo XML. A real system uses TLS (tutorials 1 to 6). Video and
> transmission control are not encrypted in this tutorial in either mode. The HTTPS traffic to the common services
> (sign-in, configuration, keys) stays encrypted and is not captured.

<p align="center"><img src="images/architecture.svg" width="900" alt="Unit Test Tutorial 17: four clients in MCVideo group calls with transmission control, and client-a and client-b in private calls with and without transmission control; client-d accepts video by hand and may make no private calls; the OpenMCS system (SIP core, MCVideo server, MCPTT and MCData servers, common services) on one computer, on the lab network 172.31.17.0/24"></p>

## Transmission control in a few words

MCVideo has no floor in the MCPTT sense. A member asks the **transmission control server** (in the MCVideo server)
for permission to send video, and the server decides who transmits (TS 24.581 clause 6.3.4). Separately, each other
member decides whether it **receives** the video (reception control, clause 4.1.1.2): the server tells it who
transmits with a Media Transmission Notification (clauses 6.3.4.4.2 and 6.3.6.3.3), and the member accepts with a
Receive media request. In a broadcast, emergency or imminent peril call the notification says the reception is
automatic, and the video comes without a request. A member can stop and resume its reception while the transmission
goes on. When the transmission it was told of ends, the member gets a Transmission End Notify (clause 6.3.6.3.8).

The messages are RTCP APP packets (payload type 204) with the names `MCV0` (sent by the client), `MCV1` (sent by
the server) and `MCV2` (sent by either), on the UDP port of the SDP line `m=application … udp MCVideo` (clause 9.2.2):

| Name, subtype | Message | Name, subtype | Message |
|---|---|---|---|
| MCV0, 0 | Transmission Request | MCV1, 7 | Receive media response |
| MCV0, 4 | Receive media request | MCV1, 14 | Transmission End Notify |
| MCV1, 0 | Transmission Granted | MCV1, 15 | Transmission idle |
| MCV1, 1 | Transmission Rejected | MCV2, 0 | Transmission end request |
| MCV1, 4 | Transmission Revoked | MCV2, 1 | Transmission end response |
| MCV1, 5 | Queue Position Info | MCV2, 2 | Media reception end request |
| MCV1, 6 | Media Transmission Notification | MCV2, 3 | Media reception end response |

## What you need

- A computer with Docker and Docker Compose v2 (Linux, or Docker Desktop on macOS or Windows) and a bash shell for
  `run.sh` (on Windows: WSL or Git Bash).
- No phones, no camera, no network set-up, nothing to compile: the tutorial uses the **prebuilt OpenMCS images from
  Docker Hub** (`openmcx/openmcx-*:develop`) and publishes no port; everything stays on the computer. The clients send a
  generated H.264 test pattern (240p, 15 pictures per second).
- [Wireshark](https://www.wireshark.org/) to look at the capture (optional: `run.sh` prints a summary).

## 1. Make the configuration

```bash
cd tutorials/unit-tests/17-mcvideo-calls
docker compose run --rm setup
```

The setup container runs the generator of the regression lab (`tools/prepare-prearranged-test.py --debug-sip
--mcvideo`). It writes `./config` with these parts:

- a new certificate authority with the servers' and clients' certificates;
- the users `alice` (client-a), `bob` (client-b), `client-c` and `client-d`, each also an MCVideo user
  (`sip:alice.mcvideo@mcx.test` and so on), members of the group `sip:operations@mcx.test`;
- the MCVideo server's transmission control: requests are queued, and a transmission lasts at most 15 s;
- the clients' settings: client-a, client-b and client-c accept offered video at once and queue their requests;
  client-d accepts video only by hand and does not queue;
- a private call ruleset in each user's MCVideo profile (TS 24.484): `alice` may call `bob` and `client-c` in any
  commencement mode; `bob` may call anyone automatically or manually; `client-c` may call anyone automatically and
  may be called only by `alice`; `client-d` may neither make nor receive private calls.

It runs once. To start over, see step 5. The certificates last 30 days.

## 2. Start the system

```bash
docker compose up -d --wait
```

After about half a minute `--wait` returns and every service is healthy, with the capture already running.

| Address | Container |
|---|---|
| 172.31.17.10 | SIP core (Kamailio) |
| 172.31.17.20 | MCPTT server (running, not used here) |
| 172.31.17.21 | MCData server (running, not used here) |
| 172.31.17.22 | MCVideo server |
| 172.31.17.51 | CRL distribution point (`crl`): the certificates' revocation list, which the servers and clients fetch over HTTP |
| 172.31.17.101 | client-a, user `alice` |
| 172.31.17.102 | client-b, user `bob` |
| 172.31.17.103 | client-c, user `client-c` |
| 172.31.17.104 | client-d, user `client-d` |

## 3. Run the steps

```bash
./run.sh
```

The script sends each command to a client and waits until the clients show its result before going on. Each
receiver compares every picture it decodes with the picture the sender encoded for the same RTP timestamp. It takes
about a minute and a half:

```
3. client-a asks to transmit and is granted; client-d accepts the video by hand; client-b pauses its reception
  $ client-a: mcvideo-transmit
  ok: client-a transmits
  ok: the others know client-a transmits, and were offered the video
  ok: client-d receives nothing before it accepts
  $ client-d: mcvideo-receive
  ok: client-b, client-c and client-d decode the pictures client-a sends
...
5. client-c transmits for too long: the server revokes its transmission after 15 s
  ok: client-c revoked with cause 2 (transmitted too long)
...
12. The capture: captures/17-mcvideo-calls-run.pcap.gz
```

Each command is the same program the clients run, with `--command`. To type one yourself:

```bash
docker compose exec client-a mcx-client --config /config/client-a.json --command "mcvideo-private sip:bob.mcvideo@mcx.test manual"
```

| Step | Command | What happens (TS 24.281 and TS 24.581) |
|---|---|---|
| 1 | none | The four clients sign in, get MCVideo service authorisation and affiliate to the group. |
| 2 | `client-a: mcvideo-call` | client-a's INVITE to the MCVideo service (TS 24.281 clause 9.2.1.2.1.1) offers audio, H.264 video and the transmission control entity. The server, as controlling function, invites the other affiliated members (clause 9.2.1.4.2) and answers client-a. Transmission idle goes to everyone. Each member subscribes to the session's conference events (clause 9.2.3) and sees the four participants. |
| 3 | `client-a: mcvideo-transmit`, `client-d: mcvideo-receive`, `client-b: mcvideo-stop-receiving` and `mcvideo-receive` | client-a's Transmission Request is granted (TS 24.581 clause 6.3.4.4.2). The others get a Media Transmission Notification naming client-a, with manual reception (clause 6.3.6.3.3). client-b and client-c accept at once with a Receive media request; client-d gets no video until its user accepts. client-b then ends its reception (Media reception end request) and resumes it. |
| 4 | `client-a: mcvideo-end`, then `client-b`, `client-c`, `client-d: mcvideo-transmit`, `client-b: mcvideo-end` | client-a ends its transmission with a Transmission end request (clause 6.2.4.5.3); the others get a Transmission End Notify, and Transmission idle follows. client-b is granted. client-c's request is queued (Queue Position Info); client-d, which does not queue, is rejected (Transmission Rejected, cause #1). When client-b ends, the server grants client-c from the queue, without a new request. |
| 5 | none | client-c transmits for longer than the 15 s its Transmission Granted allowed (Duration field). The server revokes the transmission (Transmission Revoked, cause #2 "Media burst too long"), and client-c ends it with a Transmission end request (clause 6.2.4.5.5). |
| 6 | `client-a: mcvideo-hangup` | client-a started the call and leaves it: by the server's local policy, it releases the group call for everyone (TS 24.281 clause 6.3.8.1 item 3) and sends BYE to the other three. |
| 7 | `client-d: mcvideo-call implicit`, then `mcvideo-hangup` on client-a, client-b and client-c | client-d's offer carries `mc_implicit_request` (clause 6.4): it is granted as the call starts, without a Transmission Request. client-a and client-b leave and the call goes on; when client-c leaves, client-d is alone and the server releases the call (clause 6.3.8.1 item 2). |
| 8 | `client-a: mcvideo-private <bob> auto`, both `mcvideo-transmit` and `mcvideo-end`, `client-b: mcvideo-hangup` | A private call with transmission control and automatic commencement (clause 10.2.2): the INVITE names `bob` in a resource list and carries `Answer-Mode: Auto`. Only these two are in the call; they take turns to transmit. client-b's BYE ends it for both. |
| 9 | `client-a: mcvideo-private <bob> manual`, `client-b: mcvideo-answer`, then again with `mcvideo-reject` | Manual commencement: client-b rings (180 Ringing) and answers when its user accepts. The second time it declines with 480 and Warning 110, which the server relays to client-a. |
| 10 | four `mcvideo-private … auto` | The server checks the private call rulesets before inviting anyone (clauses 10.2.2.3.1.1 and 10.2.2.3.2): 403 with Warning 107 (client-d may not make private calls), 144 (alice may not call client-d), 127 (client-d may not be called) and 159 (client-c may not be called by bob). |
| 11 | `client-a: mcvideo-private <bob> auto no-control`, `client-a: mcvideo-hangup` | A private call without transmission control (clause 10.2.3): the offer has no `udp MCVideo` line, there is no transmission control message, and both users send video at the same time. |

## 4. Look at the capture

The script `run.sh` copies the capture of your run to `captures/17-mcvideo-calls-run.pcap.gz`. The folder also holds a reference run,
[`captures/17-mcvideo-calls-full.pcap.gz`](captures/17-mcvideo-calls-full.pcap.gz) (260 KB, 3 042 frames): the frame numbers below and in the call flow are
those of the reference. Wireshark opens the compressed file directly (or `gunzip` it first).

The capture filter is `ip and not host 172.31.17.1 and (tcp port 5060 or (udp and not port 53) or icmp)`:

- SIP on 5060/tcp, with every TCP segment, so Wireshark rebuilds a message split over two segments;
- every UDP flow, since the video and transmission control ports come from the SDP and are not fixed;
- ICMP, which shows media sent to a closed port.

DNS, the encrypted HTTPS, the CRL fetches (HTTP to `crl`) and the host's own traffic on the bridge (172.31.17.1) are left out.

Useful display filters:

| Filter | Shows |
|---|---|
| `sip.Method == "INVITE" \|\| sip.Method == "BYE" \|\| sip.Status-Code >= 300` | The calls and how each one ended. **Telephony → SIP Flows** draws them as ladders. |
| `sip.Warning` | The responses with an MCVideo warning text (110, 107, 144, 127, 159). |
| `rtcp.app.name matches "^MCV"` | Transmission control. Add a column for `rtcp.app.subtype` and read it with the table above. |
| `rtp` | The H.264 video. **Telephony → RTP → RTP Streams** lists each sender's stream and the server's copy to each receiver; they keep the sender's SSRC. |
| `sdp.media contains "MCVideo"` | The SDP with a transmission control entity; compare with the offer of step 11, which has none. |

Wireshark 4.2 has no dissector for the fields of the MCVideo messages and shows them as application data. In the
Transmission Granted of frame 881, `01 02 00 0f` is the Duration field (field ID 1, 15 s), `0e 06 …` the audio SSRC
(field ID 14), `17 06 cb 58 38 8a …` the video SSRC (field ID 23) and `00 02 00 00` the priority (field ID 0) (TS
24.581 clause 9.2.5).

What to look for, in the reference run:

- **Group call set-up** (frames 711 to 767): client-a's INVITE (718, after the SIP core's `407` challenge to 711) goes
  to `sip:mcvideo@mcx.test` with `P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mcvideo`, the MCVideo XML with
  `<session-type>prearranged</session-type>` and the group, and an SDP with `m=audio` (AMR-WB), `m=video` (`H264/90000`,
  `packetization-mode=1`) and `m=application 5200 udp MCVideo` with `mc_queueing`. The server invites client-b (728),
  client-c (737) and client-d (744); each invitation names client-a in `<mcvideo-calling-user-id>` and the group in
  `<mcvideo-calling-group-id>`. It answers client-a (753, 759) once client-b and client-c have accepted, with the
  session URI and `isfocus` in the Contact, and with no 180 Ringing before it (TS 24.281 clause 9.2.1.4.2). The 200 OK
  carries `P-Asserted-Identity` (the MCVideo service) and the option tags `tdialog`, `norefersub`, `explicitsub` and
  `nosub` in `Supported` (clause 6.3.3.2.3.2). Transmission idle goes to every member (756,
  757, 767, 758).
- **Conference events** (frames 836 to 853): client-a's SUBSCRIBE with `Event: conference` to the session (839) and
  the server's NOTIFY with the participants (853); the other members do the same.
- **Transmission and reception** (frames 880 to 1216): client-a's Transmission Request (880), Transmission Granted
  (881), and to each other member a Media Transmission Notification naming client-a (882 to 884).
  client-b and client-c accept (885, 886) and get a Receive media response (887, 888); client-a's video starts at 889
  and reaches client-b at 892. client-d gets no video until its Receive media request (1000) and response (1001); its
  first picture is 1003. client-b's Media reception end request (1198) and response (1199) stop its copy, which RTP
  Streams shows as 5 "lost" packets, until its new Receive media request (1215, 1216).
- **End, queue and reject** (frames 1237 to 1322): client-a's Transmission end request (1237), response (1238), and
  Transmission idle to all, with a Transmission End Notify before it to each of the others (1239 to 1245). client-b's
  request (1246) and grant (1247). client-c's request (1282) gets Queue Position Info (1283); client-d's (1299) a
  Transmission Rejected (1300). client-b's Transmission end request (1319) and response (1320), and at once a
  Transmission End Notify (1321) and Transmission Granted to client-c (1322), which asked only once.
- **Revoke** (frames 1322 to 2070): client-c's video from 1332. Exactly 15 s after its grant comes the Transmission
  Revoked (2058); client-c's Transmission end request (2062), the response (2063) and Transmission idle to all, with a
  Transmission End Notify before it to the others (2064 to 2070).
- **The initiator leaves** (frames 2071 to 2094): client-a's BYE (2074); the server's BYEs to client-d (2081),
  client-b (2090) and client-c (2094), none of which asked to leave.
- **Implicit request** (frames 2152 to 2547): client-d's offer has `mc_implicit_request` (2159), and so has the
  server's answer (2194). Transmission Granted to client-d (2216) without a Transmission Request; its video from 2254.
  client-a (2431), client-b (2485) and client-c (2528) leave; then the server's BYE to client-d (2547). client-b and
  client-c close their media ports as they hang up, so the video the server still sends them until their BYE (sent
  again after the SIP core's `407`) arrives draws ICMP port unreachable (2479, 2483, 2527).
- **Private call with transmission control** (frames 2563 to 2714): client-a's INVITE (2570) has `Answer-Mode: Auto`,
  `<session-type>private</session-type>` and an `application/resource-lists+xml` body naming `bob`. Then the
  INVITE to client-b (2580), its 200 OK (2582) and the 200 OK to client-a (2593), with no 180 Ringing: client-b
  answers automatically and never rings, and the server sends one only when the called client's arrives (TS 24.281
  clause 10.2.2.4.2). client-a's request and grant (2601, 2602), its video at client-b (2609), its Transmission end
  request (2648) and the Transmission End Notify to client-b (2651); client-b's request and grant (2653, 2654), its
  video at client-a (2661). client-b's BYE (2705), and the server's Transmission End Notify (2709) and BYE (2714) to
  client-a.
- **Manual commencement and decline** (frames 2721 to 2821): client-b's 180 Ringing (2739), passed on to client-a
  (2745), and 200 OK (2748); in the second call its 480 with `Warning: 399 mcx "110 user declined the call invitation"` (2812), relayed to client-a
  (2821).
- **Refused** (frames 2828 to 2897): the 403 responses with Warning 107 (2839), 144 (2857), 127 (2876) and 159 (2894),
  each relayed to the caller. None of the called users gets an INVITE.
- **Without transmission control** (frames 2902 to 3029): client-a's offer (2908) has `m=audio` and `m=video` but no
  `m=application … udp MCVideo`. No transmission control message at all; client-b's video starts at 2932 and
  client-a's at 2939, and the two run at the same time. client-a's BYE (3028).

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
| `docker.io/openmcx/openmcx-mcptt-server:develop`, `docker.io/openmcx/openmcx-mcdata-server:develop` | The MCPTT and MCData servers (running, not used here) |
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
  /artifacts/client-a/status.json` shows a client's state (`mcvideo_call_state`, `mcvideo_transmitting`,
  `mcvideo_transmitter`, `mcvideo_receiving`, `mcvideo_queue_position`, `mcvideo_reject_cause`, `mcvideo_last_call`).
  Start over from a clean state with `docker compose down -v` and `docker compose up -d --wait`.
- **No capture, or `capture` exited**: `docker compose logs capture`. The capture container uses the host's network
  to reach the lab's bridge (`openmcx-ut17`), and the address range 172.31.17.0/24 must be free on the computer.
- **Certificates expired** (after 30 days): start over (step 5).

## How it is put together

- `docker-compose.yaml`: the regression lab of `prepare-prearranged-test.py --debug-sip --mcvideo`, written for the
  published images by `tools/tutorial-compose.py`. Each container has a fixed address, so the capture reads by role.
  The status files are in a volume, and the capture runs on the lab's bridge.
- `run.sh`: steps from `tests/integration/mcvideo_group_call_scenario.py` (group call, transmission and reception
  control, queue, reject, revoke, implicit request) and `tests/integration/mcvideo_private_call_scenario.py`
  (automatic and manual commencement, decline, the four refusals, the call without transmission control). Left out:
  the chat group call, the forced automatic answer, the MCVideo user profile checks, and the audio of an MCVideo call
  (the clients send video only).
- `captures/17-mcvideo-calls-full.pcap.gz`: the reference run.

## Call flow

Drawn from the reference capture. Registration and service authorisation come before it. Each SIP arrow passes
through the SIP core, which is left out, as are digest challenges, ACKs and TCP acknowledgements.

Group call, transmission and reception control, queue and revoke (steps 2 to 6):

```mermaid
sequenceDiagram
    participant A as client-a
    participant S as MCVideo server
    participant B as client-b
    participant C as client-c
    participant D as client-d
    A->>S: INVITE MCVideo service, group, SDP audio, video, udp MCVideo
    S->>B: INVITE, calling user A, calling group
    S->>C: INVITE
    S->>D: INVITE
    B-->>S: 200 OK
    C-->>S: 200 OK
    S-->>A: 200 OK, session URI (isfocus)
    D-->>S: 200 OK
    S->>A: Transmission idle (also to B, C, D)
    A->>S: Transmission Request
    S->>A: Transmission Granted (Duration 15 s)
    S->>B: Media Transmission Notification (A transmits, also to C, D)
    B->>S: Receive media request
    S->>B: Receive media response
    A->>S: H.264 RTP
    S->>B: H.264 RTP (also to C)
    D->>S: Receive media request (by hand)
    S->>D: Receive media response, then H.264 RTP
    A->>S: Transmission end request
    S->>A: Transmission end response
    S->>B: Transmission End Notify (also to C, D)
    S->>A: Transmission idle (also to B, C, D)
    B->>S: Transmission Request
    S->>B: Transmission Granted
    C->>S: Transmission Request
    S->>C: Queue Position Info
    D->>S: Transmission Request
    S->>D: Transmission Rejected, cause 1
    B->>S: Transmission end request
    S->>B: Transmission end response
    S->>C: Transmission End Notify (also to A, D)
    S->>C: Transmission Granted (from the queue)
    Note over S,C: 15 s later
    S->>C: Transmission Revoked, cause 2
    C->>S: Transmission end request
    S->>C: Transmission end response
    S->>A: Transmission End Notify (also to B, D)
    S->>A: Transmission idle (also to B, C, D)
    A->>S: BYE
    S->>B: BYE (also to D and C)
```

Private calls (steps 8 to 11):

```mermaid
sequenceDiagram
    participant A as client-a
    participant S as MCVideo server
    participant B as client-b
    A->>S: INVITE, private, resource-lists B, Answer-Mode Auto, SDP with udp MCVideo
    S->>B: INVITE, calling user A
    B-->>S: 200 OK
    S-->>A: 200 OK
    A->>S: Transmission Request
    S->>A: Transmission Granted
    A->>S: H.264 RTP
    S->>B: H.264 RTP
    A->>S: Transmission end request
    S->>B: Transmission End Notify
    B->>S: Transmission Request
    S->>B: Transmission Granted
    B->>S: BYE
    S->>A: Transmission End Notify
    S->>A: BYE
    A->>S: INVITE, Answer-Mode Manual
    S->>B: INVITE
    B-->>S: 180 Ringing
    S-->>A: 180 Ringing
    alt User answers
        B-->>S: 200 OK
        S-->>A: 200 OK
    else User rejects
        B-->>S: 480, Warning 110
        S-->>A: 480, Warning 110
    end
    A->>S: INVITE to a user the rulesets forbid
    S-->>A: 403, Warning 107, 144, 127 or 159 (nobody invited)
    A->>S: INVITE, Answer-Mode Auto, SDP without udp MCVideo
    S->>B: INVITE
    B-->>S: 200 OK
    S-->>A: 200 OK
    A->>S: H.264 RTP
    B->>S: H.264 RTP
    S->>B: H.264 RTP
    S->>A: H.264 RTP
```

The messages in the reference capture (A, B, C, D = client-a to client-d). A frame pair is the message on both
legs, through the SIP core:

| Message | Frames |
|---|---|
| Step 2: A INVITE (group); INVITE to B, C, D | 718, 720; 728, 737, 744 |
| Step 2: B, C, D 200 OK; 200 OK to A; Transmission idle to B, C, A, D | 730, 739, 746; 753, 759; 756, 757, 767, 758 |
| Step 2: A SUBSCRIBE (conference); NOTIFY to A | 839, 841; 853 |
| Step 3: A Transmission Request; Granted; Media Transmission Notification to B, C, D | 880; 881; 882 to 884 |
| Step 3: C, B Receive media request; responses; A's video; at B | 886, 885; 888, 887; 889; 892 |
| Step 3: D Receive media request; response; first video to D | 1000; 1001; 1003 |
| Step 3: B Media reception end request; response; B Receive media request; response | 1198; 1199; 1215; 1216 |
| Step 4: A Transmission end request; response; Transmission End Notify to B, C, D and Transmission idle to all | 1237; 1238; 1239 to 1245 |
| Step 4: B request; Granted; C request; Queue Position Info; D request; Rejected | 1246; 1247; 1282; 1283; 1299; 1300 |
| Step 4: B Transmission end request; response; Transmission End Notify to C; Granted to C; C's video | 1319; 1320; 1321; 1322; 1332 |
| Step 5: Transmission Revoked to C; C end request; response; Transmission End Notify to A, B, D and Transmission idle to all | 2058; 2062; 2063; 2064 to 2070 |
| Step 6: A BYE; BYE to D, B, C | 2074, 2075; 2081, 2090, 2094 |
| Step 7: D INVITE (implicit request); 200 OK (implicit request); to D; Granted to D; D's video | 2159, 2161; 2194; 2200; 2216; 2254 |
| Step 7: A, B, C BYE; BYE to D | 2431, 2485, 2528; 2547 |
| Step 8: A INVITE (private, auto); INVITE to B; B 200 OK; 200 OK to A | 2570, 2572; 2580; 2582; 2593 |
| Step 8: A request; Granted; A's video at B; A end request; Transmission End Notify to B; B request; Granted; B's video at A | 2601; 2602; 2609; 2648; 2651; 2653; 2654; 2661 |
| Step 8: B BYE; Transmission End Notify to A; BYE to A | 2705, 2706; 2709; 2714 |
| Step 9: A INVITE (manual); to B; B 180 Ringing; 180 Ringing to A; B 200 OK; 200 OK to A | 2727; 2737; 2739; 2745; 2748; 2757 |
| Step 9: A INVITE; to B; B 480 (Warning 110); 480 to A | 2791; 2801; 2812; 2821 |
| Step 10: 403 (107) to D; 403 (144) to A; 403 (127) to B; 403 (159) to B | 2839, 2842; 2857, 2860; 2876, 2879; 2894, 2897 |
| Step 11: A INVITE (no udp MCVideo); 200 OK to A; B's video; A's video; A BYE | 2908; 2929; 2932; 2939; 3028 |
