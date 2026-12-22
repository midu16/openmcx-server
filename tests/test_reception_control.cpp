//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The reception control of the MCVideo transmission control server (src/mcvideo/reception_control.cpp): the 'general
// reception control operation' state machine of TS 24.581 clause 6.3.6 with timer T5 (Reception Inactivity), and the
// 'basic reception control operation towards the transmission participant' state machines of clause 6.3.7 with
// counter C9 (Reception Active) and the Active SSRC List. A citation names the list item the check below it shows.
// The messages themselves are the server's (src/mcvideo/transmission_control.cpp, the probe cases MV.tc.*).
//
// Specifications: TS 24.581 V19.2.0 (Rel-19).

#ifdef NDEBUG
#undef NDEBUG
#endif
#include "reception_control.hpp"

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

using namespace mcx;

namespace {

using G = GeneralReception;
using U = ParticipantReception;

const ReceptionStream alice{"alice", 0x1111, 0x2222};
const ReceptionStream carol{"carol", 0x3333, 0x4444};

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.2 and 6.3.7.2: the machines at the call setup.
void start_and_join() {
  ReceptionControl rc(5000);
  std::vector<std::string> log;
  rc.on_state = [&log](const std::string &who, const char *state) { log.push_back(who + "=" + state); };
  // Clause 6.3.6.2.1: before any input the general machine is in 'Start-stop'.
  assert(rc.state() == G::start_stop);
  // Clause 6.3.7.2.2 1 a and b with clause 6.3.6.2.2 steps 1 to 3 a: the first participant's SIP session: the call's
  // general machine is created and enters 'Gr: Reception Idle' (clause 6.3.6.3.2 step 3), once the participant's
  // machine is there; T5 is not started from 'Start-stop' (clause 6.3.6.3.2: "from any state except").
  rc.join("leg-a", 4, 0);
  assert(rc.state() == G::idle);
  assert(!rc.t5_running());
  // Clause 6.3.7.3.2 steps 1 to 3: 'U: not permitted to receive', C9 0, the Active SSRC List empty.
  assert(rc.state("leg-a") == U::not_permitted);
  assert(rc.c9("leg-a") == 0 && rc.active_ssrcs("leg-a").empty());
  // Clause 6.3.6.1 p12: one general machine per call: further participants (clause 6.3.7.2.2 2 a i and b i) only get
  // their own machine, in 'U: not permitted to receive'.
  rc.join("leg-b", 4, 0);
  rc.join("leg-c", 4, 0);
  assert(rc.state() == G::idle && rc.state("leg-b") == U::not_permitted && rc.state("leg-c") == U::not_permitted);
  assert((log == std::vector<std::string>{"=Gr: Reception Idle", "leg-a=U: not permitted to receive",
                                          "leg-b=U: not permitted to receive", "leg-c=U: not permitted to receive"}));
  // A second join changes nothing (the machine exists: TS 24.581 clauses 6.3.4.4.2 3 h and 6.3.5.4.5 2 f initiate it
  // only when it is not there).
  rc.join("leg-a", 4, 0);
  assert(log.size() == 4);
  // Clause 6.3.7.2.1: a participant that leaves returns to 'Start-stop'.
  rc.leave("leg-c", 0);
  assert(rc.state("leg-c") == U::start_stop && !rc.joined("leg-c"));
  std::cout << "start_and_join ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.3 1 b, 6.3.6.3.6, 6.3.6.4.3, 6.3.7.3.3 step 6, 6.3.7.3.6, 6.3.7.4.3 and 6.3.7.4.11: manual
// reception.
void manual_reception() {
  ReceptionControl rc(5000);
  rc.join("leg-b", 4, 0);
  rc.join("leg-c", 4, 0);
  // Clause 6.3.6.3.3 1.b.iii and clause 6.3.7.3.3 6.a: a Media Transmission Notification with Reception Mode '1'
  // leaves the general state in 'Gr: Reception Idle' and the participant in 'U: not permitted to receive'.
  rc.notification("leg-b", alice, false, 10);
  rc.notification("leg-c", alice, false, 10);
  assert(rc.state() == G::idle && rc.state("leg-b") == U::not_permitted && rc.c9("leg-b") == 0);
  // Clause 6.3.6.3.7 step 2: RTP media in 'Gr: Reception Idle': discarded (nobody permitted), the state kept.
  assert(!rc.forwards("leg-b", alice.video_ssrc) && rc.state() == G::idle);
  // A Receive Media Request the arbitration logic rejects (the server's decision): clause 6.3.6.3.6 1.b ('Gr: Reception
  // idle' kept) and clause 6.3.7.3.4 step 3 ('U: not permitted to receive' kept): nothing changes.
  assert(rc.may_request("leg-b"));
  assert(rc.state() == G::idle && rc.state("leg-b") == U::not_permitted);
  // Granted: clause 6.3.7.3.6 step 3 (C9 + 1), step 4 (the audio and video SSRCs in the Active SSRC List), step 5 ('U:
  // permitted to receive'); clause 6.3.6.3.6 2.a (T5 stopped), 2.d (the SSRCs stored), 2.g ('Gr: Reception accepted'),
  // clause 6.3.6.4.2 steps 1 and 2.
  rc.granted("leg-b", alice, 20);
  assert(rc.state("leg-b") == U::permitted && rc.c9("leg-b") == 1);
  assert((rc.active_ssrcs("leg-b") == std::set<std::uint32_t>{alice.audio_ssrc, alice.video_ssrc}));
  assert(rc.state() == G::accepted && !rc.t5_running());
  assert(rc.receivers("alice") == std::set<std::string>{"leg-b"});
  // Clause 6.3.7.4.3 steps 1 and 2: the SSRCs of the Active SSRC List go to the participant, others are discarded,
  // and to a participant not permitted to receive nothing goes.
  assert(rc.forwards("leg-b", alice.video_ssrc) && rc.forwards("leg-b", alice.audio_ssrc));
  assert(!rc.forwards("leg-b", carol.video_ssrc) && !rc.forwards("leg-c", alice.video_ssrc));
  // Clause 6.3.7.4.3 step 3 and clause 6.3.6.4.7 step 2: media leaves the states as they are.
  assert(rc.state("leg-b") == U::permitted && rc.state() == G::accepted);
  // In 'Gr: Reception accepted' a rejected request keeps the general state (clause 6.3.6.4.3 1.b) and the requester's
  // (clause 6.3.7.3.4 step 3); a granted one: clause 6.3.6.4.3 2.a (T5 stays stopped), 2.d, 2.h ('Gr: Reception
  // accepted' kept).
  rc.granted("leg-c", alice, 30);
  assert(rc.state() == G::accepted && !rc.t5_running() && rc.state("leg-c") == U::permitted);
  assert(rc.receivers("alice") == (std::set<std::string>{"leg-b", "leg-c"}));
  // Clause 6.3.7.4.11 steps 3 to 5: granted again in 'U: permitted to receive', another transmitter's stream: C9 + 1,
  // its SSRCs stored, the state kept. The same stream again is not counted twice.
  rc.granted("leg-b", carol, 40);
  assert(rc.state("leg-b") == U::permitted && rc.c9("leg-b") == 2 && rc.active_ssrcs("leg-b").size() == 4);
  rc.granted("leg-b", carol, 41);
  assert(rc.c9("leg-b") == 2 && rc.active_ssrcs("leg-b").size() == 4);
  // Clause 6.3.7.4.10 step 4: a rejected request in 'U: permitted to receive' keeps it.
  assert(rc.state("leg-b") == U::permitted);
  std::cout << "manual_reception ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.3 1 a, 6.3.6.4.10, 6.3.7.3.3 step 5 and 6.3.7.4.5: automatic reception.
void automatic_reception() {
  ReceptionControl rc(5000);
  rc.join("leg-b", 4, 0);
  rc.join("leg-c", 4, 0);
  // Clause 6.3.7.3.3 5.a (C9 + 1), 5.b (the transmitter's SSRCs in the Active SSRC List), 5.c ('U: permitted to
  // receive'); clause 6.3.6.3.3 1.a.ii (the receiving participants stored) and 1.a.iv ('Gr: Reception accepted').
  rc.notification("leg-b", alice, true, 10);
  rc.notification("leg-c", alice, true, 10);
  assert(rc.state("leg-b") == U::permitted && rc.c9("leg-b") == 1);
  // TS 24.581 6.3.7.3.3 5.b.: the audio and video SSRCs of the transmitter in the Active SSRC List.
  assert((rc.active_ssrcs("leg-c") == std::set<std::uint32_t>{alice.audio_ssrc, alice.video_ssrc}));
  // TS 24.581 6.3.6.3.3 1.a.iv.: the general machine enters 'Gr: Reception Accepted'.
  assert(rc.state() == G::accepted);
  assert(rc.receivers("alice") == (std::set<std::string>{"leg-b", "leg-c"}));
  // Clause 6.3.7.4.5 4.a and 4.b, step 6: another automatic notification in 'U: permitted to receive': C9 + 1, its
  // SSRCs stored, the state kept; clause 6.3.6.4.10 1.a.ii and step 2: stored, 'Gr: Reception accepted' kept.
  rc.notification("leg-b", carol, true, 20);
  assert(rc.c9("leg-b") == 2 && rc.active_ssrcs("leg-b").contains(carol.video_ssrc));
  // TS 24.581 6.3.7.4.5 6.: 'U: permitted to receive' kept.
  assert(rc.state("leg-b") == U::permitted);
  assert(rc.receivers("carol") == std::set<std::string>{"leg-b"});
  // TS 24.581 6.3.6.4.10 2.: 'Gr: Reception Accepted' kept.
  assert(rc.state() == G::accepted);
  // A manual notification in 'U: permitted to receive' changes nothing.
  rc.notification("leg-c", carol, false, 20);
  assert(rc.c9("leg-c") == 1 && !rc.forwards("leg-c", carol.video_ssrc));
  std::cout << "automatic_reception ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.8, 6.3.6.4.11, 6.3.7.3.7 and 6.3.7.4.7: the Transmission End Notify.
void end_notify() {
  ReceptionControl rc(5000);
  rc.join("leg-b", 4, 0);
  rc.join("leg-c", 4, 0);
  rc.notification("leg-b", alice, true, 0);
  rc.notification("leg-b", carol, true, 0);
  // Clause 6.3.7.3.7 step 3: in 'U: not permitted to receive' the participant stays there.
  rc.end_notify("leg-c", alice, 5);
  assert(rc.state("leg-c") == U::not_permitted);
  // Clause 6.3.7.4.7 steps 3 and 4: alice's SSRCs in the list: C9 - 1, removed; step 5: C9 above 0, 'U: permitted to
  // receive' kept.
  rc.end_notify("leg-b", alice, 10);
  assert(rc.c9("leg-b") == 1 && !rc.active_ssrcs("leg-b").contains(alice.video_ssrc));
  // TS 24.581 6.3.7.4.7 5.: C9 above its lower limit: 'U: permitted to receive' kept.
  assert(rc.state("leg-b") == U::permitted && rc.state() == G::accepted);
  // Step 6: C9 at 0: 'U: not permitted to receive' (clause 6.3.7.3.2: list emptied). Clause 6.3.6.4.11 steps 3 and 5:
  // no stream received any more: 'Gr: Reception Idle', entered from another state than 'Start-stop': T5 started and
  // the state set (clause 6.3.6.3.2 steps 1 and 3).
  rc.end_notify("leg-b", carol, 20);
  assert(rc.state("leg-b") == U::not_permitted && rc.c9("leg-b") == 0 && rc.active_ssrcs("leg-b").empty());
  assert(rc.state() == G::idle && rc.t5_running());
  assert(!rc.t5_expired(5019) && rc.t5_expired(5020));
  // Clause 6.3.6.3.8 step 3: a Transmission End Notify in 'Gr: Reception Idle' keeps it (and T5 running).
  rc.end_notify("leg-c", carol, 30);
  assert(rc.state() == G::idle && rc.t5_expired(5020));
  std::cout << "end_notify ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.1, 6.3.7.1, 6.3.7.3.5, 6.3.7.4.4, 6.3.7.4.8, 6.3.7.4.9 and 6.3.7.4.12: the end of a reception.
void reception_end() {
  ReceptionControl rc(5000);
  rc.join("leg-b", 4, 0);
  rc.join("leg-c", 4, 0);
  // Clause 6.3.6.1 p13 step 3 and clause 6.3.7.1 p15 step 3: a Media Reception End Request in 'U: not permitted to
  // receive' (and 'Gr: Reception Idle') has no procedure: the server discards it and the states stay.
  assert(!rc.may_end("leg-b"));
  assert(rc.state("leg-b") == U::not_permitted && rc.state() == G::idle);
  rc.granted("leg-b", alice, 10);
  rc.granted("leg-b", carol, 10);
  rc.granted("leg-c", alice, 10);
  // Clause 6.3.7.4.4 step 2: in 'U: permitted to receive' it has a procedure, and the state is kept until the response.
  assert(rc.may_end("leg-b") && rc.state("leg-b") == U::permitted);
  // Clause 6.3.7.4.9 (S: Media Reception End Response) for carol's stream: step 1 (no more media of it), steps 3 and 4
  // (C9 - 1, its SSRCs removed), step 5 (C9 above 0: 'U: permitted to receive').
  rc.reception_ended("leg-b", &carol, 20);
  assert(!rc.forwards("leg-b", carol.video_ssrc) && rc.forwards("leg-b", alice.video_ssrc));
  assert(rc.c9("leg-b") == 1 && rc.state("leg-b") == U::permitted);
  // Step 6: C9 at 0: 'U: not permitted to receive'.
  rc.reception_ended("leg-b", &alice, 30);
  assert(rc.c9("leg-b") == 0 && rc.state("leg-b") == U::not_permitted && !rc.forwards("leg-b", alice.video_ssrc));
  assert(rc.state() == G::accepted); // leg-c still receives
  // Clause 6.3.7.3.5 steps 1 and 2: the Media Reception End Response in 'U: not permitted to receive' changes no state.
  assert(rc.state("leg-b") == U::not_permitted);
  // Clause 6.3.7.4.8 steps 1 and 4: the server's Media Reception End Request: no more media, 'U: not permitted to
  // receive'; the last reception gone: 'Gr: Reception Idle' with T5.
  rc.reception_end_requested("leg-c", 40);
  assert(rc.state("leg-c") == U::not_permitted && !rc.forwards("leg-c", alice.video_ssrc));
  assert(rc.state() == G::idle && rc.t5_running());
  // Clause 6.3.7.4.12 steps 1 and 2: the response in 'U: permitted to receive' keeps it.
  rc.granted("leg-c", alice, 50);
  assert(rc.state("leg-c") == U::permitted && rc.state() == G::accepted && !rc.t5_running());
  std::cout << "reception_end ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.7.4.10 step 1 a with table 11.2.3-1: C9 at its upper limit (<MaxSimultaneousVideoStreams>).
void c9_limit() {
  ReceptionControl rc(5000);
  rc.join("leg-b", 1, 0);
  rc.join("leg-c", 2, 0);
  assert(rc.may_request("leg-b")); // 'U: not permitted to receive': C9 0
  rc.granted("leg-b", alice, 10);
  // TS 24.581 6.3.7.4.10 1.a.: C9 at its upper limit (1): the request is rejected (cause #7 by the server).
  assert(rc.c9("leg-b") == 1 && !rc.may_request("leg-b"));
  rc.granted("leg-c", alice, 10);
  assert(rc.may_request("leg-c"));
  rc.notification("leg-c", carol, true, 20);
  assert(rc.c9("leg-c") == 2 && !rc.may_request("leg-c"));
  // C9 does not go above its limit (clause 6.3.7.3.3 5.a "if it has not reached its upper limit").
  rc.notification("leg-b", carol, true, 20);
  assert(rc.c9("leg-b") == 1);
  assert(!rc.may_request("unknown")); // no machine: no procedure
  std::cout << "c9_limit ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.5, 6.3.6.5.2 and 6.3.6.6.1: T5 (Reception Inactivity) and the release of the call.
void t5_and_release() {
  ReceptionControl rc(5000);
  std::vector<std::string> log;
  rc.on_state = [&log](const std::string &who, const char *state) { log.push_back(who + "=" + state); };
  rc.join("leg-b", 4, 0);
  rc.granted("leg-b", alice, 100);
  rc.reception_ended("leg-b", nullptr, 1000);
  assert(rc.state() == G::idle && rc.t5_running());
  // Clause 6.3.6.3.5 step 1: T5 expires (the server tells the signalling plane, event reception_inactivity_expired).
  assert(rc.t5_expired(6000));
  // Step 3 a and b: the call is not released: T5 restarts, 'Gr: Reception Idle' kept.
  rc.restart_t5(6000);
  // TS 24.581 6.3.6.3.5 3.b.: 'Gr: Reception Idle' kept (with T5 restarted, 3.a.).
  assert(rc.state() == G::idle && !rc.t5_expired(10999) && rc.t5_expired(11000));
  // Step 2 with clause 6.3.6.5.2: the call is released: 'Releasing', no more media (step 1).
  rc.granted("leg-b", alice, 11000);
  assert(rc.forwards("leg-b", alice.video_ssrc));
  rc.release_begin();
  assert(rc.state() == G::releasing && !rc.t5_running() && !rc.forwards("leg-b", alice.video_ssrc));
  assert(log.back() == "=Releasing"); // clause 6.3.6.5.2 step 2: the state is entered (and logged)
  // Nothing more is taken in 'Releasing'.
  rc.join("leg-x", 4, 11000);
  rc.notification("leg-b", carol, true, 11000);
  assert(!rc.joined("leg-x") && !rc.active_ssrcs("leg-b").contains(carol.video_ssrc));
  // Clause 6.3.6.6.1 (MCVideo call release - 2) steps 1 and 2, clauses 6.3.6.2.1 and 6.3.7.2.1: every machine
  // released, 'Start-stop'.
  rc.release_end();
  assert(rc.state() == G::start_stop && rc.state("leg-b") == U::start_stop && !rc.joined("leg-b"));
  assert(log.back() == "=Start-stop");
  // A T5 of 0: no T5.
  ReceptionControl none(0);
  none.join("leg-b", 4, 0);
  none.granted("leg-b", alice, 0);
  none.reception_ended("leg-b", nullptr, 0);
  assert(!none.t5_running() && !none.t5_expired(1'000'000));
  std::cout << "t5_and_release ok\n";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.4 p2 and 6.3.7.4.10 p2: the reception priority of a Receive Media Request.
void priority() {
  assert(reception_priority(7, 4) == 4);
  assert(reception_priority(2, 4) == 2);
  assert(reception_priority(std::nullopt, 4) == 0);
  assert(reception_priority(9, std::nullopt) == 0);
  std::cout << "priority ok\n";
}

} // namespace

int main() {
  start_and_join();
  manual_reception();
  automatic_reception();
  end_notify();
  reception_end();
  c9_limit();
  t5_and_release();
  priority();
  std::cout << "reception_control ok\n";
}
