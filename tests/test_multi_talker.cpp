//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The floor control server arbitration of a multi-talker group (TS 24.380 clause 6.3.4, 'multi-talker floor control'):
// MultiTalkerArbitrator.
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.481 V19.2.0 (Rel-19).

#ifdef NDEBUG
#undef NDEBUG
#endif
#include "mcx/multi_talker.hpp"

#include <algorithm>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>

namespace {
using namespace mcx;

FloorArbitratorOptions timers() {
  FloorArbitratorOptions options;
  options.max_talk_ms = 30000;
  options.media_idle_ms = 4000;
  options.revoke_grace_ms = 3000;
  options.revoke_retry_ms = 1000;
  options.queue_enabled = true;
  return options;
}

MultiTalkerArbitrator make(unsigned max = 2, std::vector<std::string> allowed = {"a", "b", "c"},
                           FloorArbitratorOptions options = timers()) {
  return MultiTalkerArbitrator({"a", "b", "c", "d"}, options, {max, std::move(allowed)});
}

std::size_t count(const std::vector<FloorNotice> &notices, FloorNoticeKind kind) {
  return static_cast<std::size_t>(
      std::count_if(notices.begin(), notices.end(), [&](const auto &notice) { return notice.kind == kind; }));
}

const FloorNotice *to(const std::vector<FloorNotice> &notices, FloorNoticeKind kind, const std::string &recipient) {
  for (const auto &notice : notices)
    if (notice.kind == kind && notice.recipient == recipient) return &notice;
  return nullptr;
}

std::vector<std::string> list(std::initializer_list<const char *> names) { return {names.begin(), names.end()}; }

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.2 step 6 and clause 6.3.4.4.7a steps 1b, 3a to 3f: below the maximum a second request is
// granted (Floor Granted with the I-bit, T2 in the Duration), the talker added, Floor Taken with the I-bit to every
// other participant, the state kept at 'G: Floor Taken'.
void second_talker_granted() {
  auto arbitrator = make();
  auto first = arbitrator.request("a", 0, 5, true);
  const auto *granted = to(first, FloorNoticeKind::Granted, "a");
  assert(granted && !granted->multi_talker && granted->duration_ms == 30000);
  assert(count(first, FloorNoticeKind::Taken) == 3);
  auto second = arbitrator.request("b", 10, 6, true);
  granted = to(second, FloorNoticeKind::Granted, "b");
  assert(granted && granted->multi_talker && granted->priority == 6 && granted->duration_ms == 30000);
  assert(count(second, FloorNoticeKind::Taken) == 3); // a (a talker, listening), c and d
  assert(to(second, FloorNoticeKind::Taken, "a")->multi_talker);
  assert(to(second, FloorNoticeKind::Taken, "c")->participant == "b");
  assert(arbitrator.talkers() == list({"a", "b"}));
  assert(arbitrator.state() == FloorState::Taken && arbitrator.owner() == "a");
  assert(arbitrator.is_talker("b") && !arbitrator.is_talker("c"));
  assert(arbitrator.request("b", 20, 6, true).empty()); // already a talker
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.7a step 1: at the maximum a request without pre-emptive priority is queued (clause
// 6.3.5.4.4), or denied with cause #1 without queueing.
void at_maximum_queued_or_denied() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 5, true);
  arbitrator.request("b", 0, 5, true);
  auto queued = arbitrator.request("c", 0, 5, true);
  assert(queued.size() == 1 && queued[0].kind == FloorNoticeKind::QueuePosition && queued[0].queue_position == 1);
  auto denied = arbitrator.request("d", 0, 5, false);
  assert(denied.size() == 1 && denied[0].kind == FloorNoticeKind::Denied && denied[0].reject_cause == 1);
  assert(arbitrator.talkers().size() == 2);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.7a steps 1a, 2a to 2f: at the maximum a pre-emptive request revokes the lowest-priority
// talker with cause #4 and is queued in front; the revoked talker's Floor Release (clause 6.3.4.5.4 p1 4. to 8.)
// sends Floor Release Multi Talker and grants the queued requester, which joins the remaining talker.
void preemptive_revokes_lowest() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 7, true);
  arbitrator.request("b", 0, 3, true);
  arbitrator.request("d", 0, 5, true); // queued (no multi-talker-allowed)
  auto notices = arbitrator.request("c", 10, 9, true, 1);
  const auto *revoke = to(notices, FloorNoticeKind::Revoke, "b");
  assert(revoke && revoke->reject_cause == 4);
  assert(!to(notices, FloorNoticeKind::Revoke, "a"));
  const auto *position = to(notices, FloorNoticeKind::QueuePosition, "c");
  assert(position && position->queue_position == 1);
  assert(arbitrator.state() == FloorState::PendingRevoke);
  auto released = arbitrator.release("b", 100);
  assert(count(released, FloorNoticeKind::ReleaseMultiTalker) == 3);
  assert(to(released, FloorNoticeKind::ReleaseMultiTalker, "a")->participant == "b");
  assert(!to(released, FloorNoticeKind::ReleaseMultiTalker, "b"));
  assert(to(released, FloorNoticeKind::Granted, "c"));
  assert(arbitrator.talkers() == list({"a", "c"}));
  assert(arbitrator.state() == FloorState::Taken);
  assert(arbitrator.queue_position("d").queue_position == 1); // d still waits: it may not join
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.5.5: T3 (Stop talking grace) expiry of the revoked talker removes it (Floor Release Multi
// Talker) without its Floor Release.
void t3_expiry_of_revoked_talker() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 7, true);
  arbitrator.request("b", 0, 3, true);
  arbitrator.request("c", 0, 9, true, 1);
  assert(arbitrator.tick(1000).size() == 1); // T8: the Floor Revoke resent
  auto expired = arbitrator.tick(3000);
  assert(count(expired, FloorNoticeKind::ReleaseMultiTalker) == 3 && to(expired, FloorNoticeKind::Granted, "c"));
  assert(arbitrator.talkers() == list({"a", "c"}));
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.5.4 second part and clause 6.3.4.5.6 (multi-talker, 'G: pending Floor Revoke'): another
// talker's Floor Release, or its T1 expiry, removes it with Floor Release Multi Talker and leaves the revoke pending:
// the pre-empting request is not granted before the revoked talker goes; that one's T1 expiry removes it too.
// req 24.380:6.3.4.5.6/p1/2.
// req 24.380:6.3.4.5.6/p1/2.#2
// req 24.380:6.3.4.5.6/p2/1.
// req 24.380:6.3.4.5.6/p2/2.
// req 24.380:6.3.4.5.6/p2/3.
// req 24.380:6.3.4.5.6/p2/4.
// req 24.380:6.3.4.5.6/p2/4.#2
// req 24.380:6.3.4.5.6/p2/5.
void other_talker_gone_while_revoke_pending() {
  auto long_grace = timers();
  long_grace.revoke_grace_ms = 8000; // T3 outlasts the T1 expiries below
  auto arbitrator = make(2, {"a", "b", "c"}, long_grace);
  arbitrator.request("a", 0, 7, true);
  arbitrator.request("b", 0, 3, true);
  arbitrator.request("c", 10, 9, true, 1); // b revoked, c queued in front
  arbitrator.media_received("b", 500);
  auto released = arbitrator.release("a", 600);
  assert(count(released, FloorNoticeKind::ReleaseMultiTalker) == 3 && !to(released, FloorNoticeKind::Granted, "c"));
  assert(arbitrator.talkers() == list({"b"}) && arbitrator.state() == FloorState::PendingRevoke);
  // b keeps sending until 1500, then nothing: its T1 (4 s) expires at 5500, before T3 would end the revoke
  arbitrator.media_received("b", 1500);
  auto gone = arbitrator.tick(5500);
  assert(count(gone, FloorNoticeKind::ReleaseMultiTalker) >= 1 && to(gone, FloorNoticeKind::Granted, "c"));
  assert(arbitrator.talkers() == list({"c"}));

  // T1 of a talker not revoked while another's revoke is pending
  auto second = make(2, {"a", "b", "c"}, long_grace);
  second.request("a", 0, 7, true);
  second.request("b", 0, 3, true);
  second.request("c", 10, 9, true, 1);
  second.media_received("b", 3900);
  auto expired = second.tick(4000); // a sent nothing: its T1 expires; b's revoke still pending
  assert(to(expired, FloorNoticeKind::ReleaseMultiTalker, "b") &&
         to(expired, FloorNoticeKind::ReleaseMultiTalker, "b")->participant == "a");
  assert(!to(expired, FloorNoticeKind::Granted, "c") && second.state() == FloorState::PendingRevoke);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.5.5 step 6 and clause 6.3.4.5.4 step 8: a talker revoked with no request queued (T2 expiry,
// cause #2) leaves with T3 expiry, or its Floor Release, and the floor stays taken by the other talker.
void revoked_with_empty_queue() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 5, true);
  arbitrator.request("b", 5000, 5, true);
  std::vector<FloorNotice> revoked;
  for (std::uint64_t t = 1000; t <= 31000; t += 1000) {
    arbitrator.media_received("a", t);
    if (t >= 5000) arbitrator.media_received("b", t);
    auto out = arbitrator.tick(t);
    revoked.insert(revoked.end(), out.begin(), out.end());
  }
  const auto *revoke = to(revoked, FloorNoticeKind::Revoke, "a");
  assert(revoke && revoke->reject_cause == 2 && arbitrator.state() == FloorState::PendingRevoke);
  std::vector<FloorNotice> gone;
  for (std::uint64_t t = 31500; t <= 34500; t += 500) {
    arbitrator.media_received("a", t);
    arbitrator.media_received("b", t);
    auto out = arbitrator.tick(t);
    gone.insert(gone.end(), out.begin(), out.end());
  }
  assert(to(gone, FloorNoticeKind::ReleaseMultiTalker, "b") && count(gone, FloorNoticeKind::Idle) == 0);
  assert(arbitrator.talkers() == list({"b"}) && arbitrator.state() == FloorState::Taken);

  auto second = make(); // the same with the revoked talker's Floor Release
  second.request("a", 0, 5, true);
  second.request("b", 5000, 5, true);
  for (std::uint64_t t = 1000; t <= 31000; t += 1000) {
    second.media_received("a", t);
    if (t >= 5000) second.media_received("b", t);
    (void)second.tick(t);
  }
  auto released = second.release("a", 31500);
  assert(to(released, FloorNoticeKind::ReleaseMultiTalker, "b") && count(released, FloorNoticeKind::Idle) == 0);
  assert(second.talkers() == list({"b"}) && second.state() == FloorState::Taken);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.4.6 step 5 and 6.3.4.4.3 step 5: a talker's Floor Release or T1 expiry sends Floor Release
// Multi Talker to the others and keeps 'G: Floor Taken' while a talker remains; the last one's makes the floor idle.
void release_and_t1_expiry() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 5, true);
  arbitrator.request("b", 0, 5, true);
  arbitrator.media_received("a", 3000);
  auto expired = arbitrator.tick(4000); // b sent nothing: its T1 expires; a's runs until 7000
  assert(count(expired, FloorNoticeKind::ReleaseMultiTalker) == 3);
  assert(to(expired, FloorNoticeKind::ReleaseMultiTalker, "a")->participant == "b");
  assert(count(expired, FloorNoticeKind::Idle) == 0);
  assert(arbitrator.talkers() == list({"a"}) && arbitrator.state() == FloorState::Taken);
  auto last = arbitrator.release("a", 5000);
  assert(count(last, FloorNoticeKind::ReleaseMultiTalker) == 3 && count(last, FloorNoticeKind::Idle) == 4);
  assert(arbitrator.state() == FloorState::Idle && arbitrator.talkers().empty());
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.11 step 2: a talker that leaves the call is removed (Floor Release Multi Talker to the
// others); clause 6.3.4.4.4: T2 (Stop talking) expiry revokes one talker with cause #2, the other keeps the floor.
void disconnect_and_t2_expiry() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 5, true);
  arbitrator.request("b", 0, 5, true);
  auto gone = arbitrator.remove("b", 10);
  assert(count(gone, FloorNoticeKind::ReleaseMultiTalker) == 3 && arbitrator.talkers() == list({"a"}));
  arbitrator.request("c", 20, 5, true);
  for (std::uint64_t t = 20; t <= 30020; t += 1000) {
    arbitrator.media_received("a", t);
    arbitrator.media_received("c", t + 500);
  }
  auto revoked = arbitrator.tick(30020);
  const auto *revoke = to(revoked, FloorNoticeKind::Revoke, "a");
  assert(revoke && revoke->reject_cause == 2);
  assert(!to(revoked, FloorNoticeKind::Revoke, "c"));
}

//------------------------------------------------------------------------------
// D3: a member without <multi-talker-allowed> is granted only when nobody talks, and nobody joins it; its
// pre-emptive request revokes every talker it pre-empts.
void member_without_multi_talker_allowed() {
  auto arbitrator = make(2, {"a", "b"});
  arbitrator.request("c", 0, 5, true); // c alone: granted
  auto joined = arbitrator.request("a", 0, 5, true);
  assert(joined.size() == 1 && joined[0].kind == FloorNoticeKind::QueuePosition);
  arbitrator.release("c", 10);
  assert(arbitrator.talkers() == list({"a"}));
  arbitrator.request("b", 10, 5, true);
  assert(arbitrator.talkers() == list({"a", "b"}));
  auto preempt = arbitrator.request("d", 20, 5, true, 1);
  assert(count(preempt, FloorNoticeKind::Revoke) == 2);
  arbitrator.release("a", 30);
  auto last = arbitrator.release("b", 40);
  assert(to(last, FloorNoticeKind::Granted, "d") && arbitrator.talkers() == list({"d"}));
}

//------------------------------------------------------------------------------
// A participant joining the call is told the talkers (Floor Taken with the I-bit while several talk); the queued
// request of a third participant joins when a talker leaves (T20 repeats its grant until its RTP).
void join_and_queued_grant() {
  auto arbitrator = make();
  arbitrator.request("a", 0, 5, true);
  arbitrator.request("b", 0, 5, true);
  arbitrator.request("c", 0, 5, true);
  auto added = MultiTalkerArbitrator({"a", "b"}, timers(), {2, {"a", "b", "e"}});
  added.request("a", 0, 5, true);
  added.request("b", 0, 5, true);
  auto told = added.add("e");
  assert(told.size() == 1 && told[0].kind == FloorNoticeKind::Taken && told[0].multi_talker);
  auto released = arbitrator.release("a", 100);
  assert(to(released, FloorNoticeKind::Granted, "c") && arbitrator.awaiting_grant_media());
  arbitrator.media_received("b", 1000);
  auto repeat = arbitrator.tick(1100);
  assert(to(repeat, FloorNoticeKind::Granted, "c"));
  arbitrator.media_received("c", 1200);
  assert(!arbitrator.awaiting_grant_media());
}

//------------------------------------------------------------------------------
// The maximum of one makes a multi-talker group arbitrate like a single-talker one.
void maximum_one() {
  auto arbitrator = make(1);
  arbitrator.request("a", 0, 5, true);
  auto queued = arbitrator.request("b", 0, 5, true);
  assert(queued.size() == 1 && queued[0].kind == FloorNoticeKind::QueuePosition);
}
} // namespace

int main() {
  second_talker_granted();
  at_maximum_queued_or_denied();
  preemptive_revokes_lowest();
  t3_expiry_of_revoked_talker();
  other_talker_gone_while_revoke_pending();
  revoked_with_empty_queue();
  release_and_t1_expiry();
  disconnect_and_t2_expiry();
  member_without_multi_talker_allowed();
  join_and_queued_grant();
  maximum_one();
  std::cout << "multi_talker tests passed\n";
  return 0;
}
