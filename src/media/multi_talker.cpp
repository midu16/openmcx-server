//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The floor control server arbitration of a multi-talker MCPTT group (TS 24.380 clause 6.3.4, 'multi-talker floor
// control').
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.481 V19.2.0 (Rel-19).
#include "mcx/multi_talker.hpp"

#include <algorithm>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace mcx {
namespace {
constexpr std::uint16_t cause_media_burst_too_long = 2; // TS 24.380 clause 8.2.3.4, Floor Revoke
constexpr std::uint16_t cause_preempted = 4;            // TS 24.380 clause 8.2.3.4, Media Burst pre-empted
} // namespace

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4 for a group with <multi-talker-control> (TS 24.481): the authorized participants, the timers
// of clause 11.1.3 (FloorArbitratorOptions) and at most max_talkers talkers at once.
MultiTalkerArbitrator::MultiTalkerArbitrator(std::vector<std::string> authorized, FloorArbitratorOptions options,
                                             MultiTalkerOptions multi)
    : options_(options), multi_(std::move(multi)), authorized_(std::move(authorized)) {
  if (options_.max_idle_transmissions == 0) throw std::runtime_error("invalid idle retry count");
  if (options_.grant_retry_ms == 0 || options_.max_grant_transmissions == 0)
    throw std::runtime_error("invalid queued grant retry configuration");
  if (options_.revoke_retry_ms == 0) throw std::runtime_error("revoke retry must be positive");
  if (options_.max_talk_ms == 0) throw std::runtime_error("maximum talk time must be positive");
  if (multi_.max_talkers == 0) multi_.max_talkers = 1;
  if (std::any_of(authorized_.begin(), authorized_.end(), [](const auto &id) { return id.empty(); }))
    throw std::runtime_error("empty authorized participant identity");
  std::sort(authorized_.begin(), authorized_.end());
  authorized_.erase(std::unique(authorized_.begin(), authorized_.end()), authorized_.end());
  std::sort(multi_.allowed.begin(), multi_.allowed.end());
}

//------------------------------------------------------------------------------
// Helper: whether the member has <multi-talker-allowed> (TS 24.481 clause 7.2.2).
bool MultiTalkerArbitrator::allowed(std::string_view participant) const {
  return std::binary_search(multi_.allowed.begin(), multi_.allowed.end(), participant);
}

//------------------------------------------------------------------------------
// Helper: whether the participant may talk at the same time as the current talkers: it and every one of them have
// <multi-talker-allowed>.
bool MultiTalkerArbitrator::may_join(std::string_view participant) const {
  return allowed(participant) &&
         std::all_of(talkers_.begin(), talkers_.end(), [&](const auto &talker) { return allowed(talker.participant); });
}

//------------------------------------------------------------------------------
// Helper: the talker entry of a participant, or null.
MultiTalkerArbitrator::Talker *MultiTalkerArbitrator::find(std::string_view participant) {
  const auto found = std::find_if(talkers_.begin(), talkers_.end(),
                                  [&](const auto &talker) { return talker.participant == participant; });
  return found == talkers_.end() ? nullptr : &*found;
}

const MultiTalkerArbitrator::Talker *MultiTalkerArbitrator::find(std::string_view participant) const {
  const auto found = std::find_if(talkers_.begin(), talkers_.end(),
                                  [&](const auto &talker) { return talker.participant == participant; });
  return found == talkers_.end() ? nullptr : &*found;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.2 (entering 'G: Floor Taken', step 6: the participant is added to the list of currently
// granted talkers) and clause 6.3.4.4.7a step 3 (a further talker): Floor Granted with T2 (Stop talking) in the Duration
// field (step 3a i) and the granted priority (step 3a ii) to the requester; Floor Taken with its identity to every other
// participant (step 3c; all of them listen, local policy). Both carry the I-bit (steps 3a iv and 3c iii) once more than
// one participant talks; the caller adds the Audio SSRC of the Granted Participant (step 3a v) and the lists of granted
// users and SSRCs (step 3c iv and v). T1 starts (step 3d); T20 and C20 for a request that was queued (step 3e).
std::vector<FloorNotice> MultiTalkerArbitrator::grant(const std::string &participant, std::uint64_t now_ms,
                                                      std::uint8_t priority, std::uint8_t preemptive, bool queued) {
  idle_sent_ms_.reset();
  Talker talker;
  talker.participant = participant;
  talker.priority = priority;
  talker.preemptive = preemptive;
  talker.last_media_ms = now_ms;
  talker.queued_grant = queued;
  talker.grant_transmissions = 1;
  talker.last_grant_ms = now_ms;
  talkers_.push_back(std::move(talker));
  const bool multi = talkers_.size() > 1;
  std::vector<FloorNotice> notices{
      {FloorNoticeKind::Granted, participant, participant, 0, priority, 254, options_.max_talk_ms, false, multi}};
  for (const auto &recipient : authorized_)
    if (recipient != participant)
      notices.push_back({FloorNoticeKind::Taken, recipient, participant, 0, priority, 254, 0, false, multi});
  return notices;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.5.2: the floor of one talker is revoked: Floor Revoke with the cause, T1 and T20 stopped
// (clause 6.3.4.4.7a steps 2a and 2b), T3 (Stop talking grace) started; with no grace the talker leaves at once
// (clause 6.3.4.5.5).
std::vector<FloorNotice> MultiTalkerArbitrator::start_revoke(Talker &talker, std::uint64_t now_ms,
                                                             std::uint16_t cause) {
  talker.media_supervised = false;
  talker.queued_grant = false;
  talker.revoked_at_ms = now_ms;
  talker.last_revoke_ms = now_ms;
  talker.revoke_cause = revoke_cause_ = cause;
  const auto participant = talker.participant;
  std::vector<FloorNotice> notices{{FloorNoticeKind::Revoke, participant, participant, cause, talker.priority}};
  if (options_.revoke_grace_ms == 0) {
    auto gone = drop(participant, now_ms);
    notices.insert(notices.end(), gone.begin(), gone.end());
  }
  return notices;
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.4.3 step 5, 6.3.4.4.6 step 5, 6.3.4.4.11 step 2, 6.3.4.5.4 (both paragraphs), 6.3.4.5.5 and
// 6.3.4.5.6: a talker leaves the list of currently granted talkers (Floor Release, T1 or T3 expiry, release from the
// call): Floor Release Multi Talker with its SSRC and MCPTT ID (the caller adds the SSRC) to every other participant;
// with the list empty 'G: Floor Idle' (clause 6.3.4.3.2: the top of the queue granted, or Floor Idle); else
// 'G: Floor Taken', where the top of the queue joins the talkers if it may (clause 6.3.4.5.4 steps 6 to 8).
std::vector<FloorNotice> MultiTalkerArbitrator::drop(std::string_view participant, std::uint64_t now_ms) {
  const std::string id(participant);
  std::erase_if(talkers_, [&](const auto &talker) { return talker.participant == id; });
  std::vector<FloorNotice> notices;
  for (const auto &recipient : authorized_)
    if (recipient != id) notices.push_back({FloorNoticeKind::ReleaseMultiTalker, recipient, id, 0, 0, 254, 0, false, true});
  // The talker gone, still in the call while others talk, leaves 'U: permitted' for 'U: not permitted and Floor Taken'
  // (TS 24.380 clauses 6.3.5.5.3 and 6.3.5.6.5): a Floor Taken naming the latest talker.
  if (!talkers_.empty() && is_authorized(id)) {
    const auto &latest = talkers_.back();
    notices.push_back(
        {FloorNoticeKind::Taken, id, latest.participant, 0, latest.priority, 254, 0, false, talkers_.size() > 1});
  }
  // TS 24.380 clause 6.3.4.5.4 second part step 5 b and clause 6.3.4.5.6 second part step 5: another talker gone while
  // a Floor Revoke is pending leaves the floor as it is; the pre-empting request waits for the revoked talker.
  const bool revoke_pending =
      std::any_of(talkers_.begin(), talkers_.end(), [](const auto &talker) { return talker.revoked_at_ms; });
  if (revoke_pending) return notices;
  auto next = serve_queue(now_ms);
  notices.insert(notices.end(), next.begin(), next.end());
  return notices;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.2 (and its use in clauses 6.3.4.5.4 and 6.3.4.5.5 for a multi-talker group): the queued
// requests are granted from the top while they may join the talkers below the maximum; with neither talkers nor a
// queue, Floor Idle to every participant and T7 started.
std::vector<FloorNotice> MultiTalkerArbitrator::serve_queue(std::uint64_t now_ms) {
  std::vector<FloorNotice> notices;
  while (!queue_.empty() && (talkers_.empty() || (may_join(queue_.front().participant) &&
                                                  talkers_.size() < multi_.max_talkers))) {
    const auto next = queue_.front();
    queue_.erase(queue_.begin());
    auto granted = grant(next.participant, now_ms, next.priority, next.preemptive, true);
    notices.insert(notices.end(), granted.begin(), granted.end());
  }
  if (talkers_.empty()) {
    start_idle(now_ms);
    auto idle = idle_notices();
    notices.insert(notices.end(), idle.begin(), idle.end());
  }
  return notices;
}

//------------------------------------------------------------------------------
// Helper: the requests of the queue in grant order: the pre-emptive ones first, then by floor priority, else first
// come first served (as FloorArbitrator).
void MultiTalkerArbitrator::sort_queue() {
  std::stable_sort(queue_.begin(), queue_.end(), [](const auto &left, const auto &right) {
    if (left.preemptive != right.preemptive) return left.preemptive > right.preemptive;
    return !left.preemptive && left.priority > right.priority;
  });
}

//------------------------------------------------------------------------------
// Helper: puts the request in the active floor request queue (or updates it there); front: in front of all queued
// requests (TS 24.380 clause 6.3.4.4.7a step 2e). Returns the Queue Position Info of the others whose position moved.
std::vector<FloorNotice> MultiTalkerArbitrator::enqueue(const std::string &participant, std::uint8_t priority,
                                                        std::uint8_t preemptive, bool front) {
  std::erase_if(queue_, [&](const auto &entry) { return entry.participant == participant; });
  if (front)
    queue_.insert(queue_.begin(), {participant, priority, preemptive});
  else {
    queue_.push_back({participant, priority, preemptive});
    sort_queue();
  }
  return moved_positions(participant);
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.3.3 and 6.3.4.4.7a: a Floor Request. With no talker, or while the requester may join the
// talkers and the maximum number of simultaneous talkers is not reached (step 1b), it is granted (step 3). At the
// maximum, a request with pre-emptive priority revokes the floor of the talker with the lowest priority (step 1a:
// Floor Revoke cause #4, step 2c) and is queued in front of all others (step 2e), with Floor Queue Position Info when
// queueing is negotiated (step 2f). A member without <multi-talker-allowed> needs the floor alone: its pre-emptive
// request revokes every talker it pre-empts, else it is arbitrated as in clause 6.3.4.4.7. Otherwise the request is
// queued (clause 6.3.5.4.4) or denied with cause #1; an unauthorized participant with cause #255.
std::vector<FloorNotice> MultiTalkerArbitrator::request(std::string_view participant, std::uint64_t now_ms,
                                                        std::uint8_t priority, bool queue_capable,
                                                        std::uint8_t preemptive) {
  const std::string id(participant);
  const auto current = owner().value_or("");
  if (!is_authorized(participant)) return {{FloorNoticeKind::Denied, id, current, 255}};
  // TS 24.380 clause 6.3.5.10.5: in 'G: Initialising' the request is queued (Floor Queue Position Info), or denied
  // with cause #1 without queueing.
  if (initialising_) {
    if (!queue_capable) return {{FloorNoticeKind::Denied, id, "", 1}};
    if (std::none_of(queue_.begin(), queue_.end(), [&](const auto &entry) { return entry.participant == id; }) &&
        queue_.size() >= std::clamp(options_.queue_depth, 1u, 253u))
      return {{FloorNoticeKind::Denied, id, "", 7}};
    enqueue(id, priority, preemptive, false);
    return {report_position(participant)};
  }
  if (find(participant)) return {};
  if (talkers_.empty() || (may_join(participant) && talkers_.size() < multi_.max_talkers)) {
    std::erase_if(queue_, [&](const auto &entry) { return entry.participant == id; });
    return grant(id, now_ms, priority, preemptive, false);
  }

  // The talkers this request pre-empts: the lowest-priority one (clause 6.3.4.4.7a step 1a) for a member that may
  // join; every talker for one that may not, when it pre-empts them all.
  std::vector<std::string> preempted;
  if (may_join(participant)) {
    const auto lowest = std::min_element(talkers_.begin(), talkers_.end(), [](const auto &left, const auto &right) {
      return std::tie(left.preemptive, left.priority) < std::tie(right.preemptive, right.priority);
    });
    if (preemptive > lowest->preemptive) preempted.push_back(lowest->participant);
  } else if (std::all_of(talkers_.begin(), talkers_.end(),
                         [&](const auto &talker) { return preemptive > talker.preemptive; })) {
    for (const auto &talker : talkers_) preempted.push_back(talker.participant);
  }
  const bool other_preemptive_queued = std::any_of(
      queue_.begin(), queue_.end(), [&](const auto &entry) { return entry.preemptive && entry.participant != id; });
  if (!preempted.empty()) {
    // TS 24.380 6.3.5.4.4 p6 6.: only the first pre-emptive request revokes; a later one without queueing is denied.
    if (!queue_capable && other_preemptive_queued) return {{FloorNoticeKind::Denied, id, current, 1}};
    std::vector<FloorNotice> notices;
    auto moved = enqueue(id, priority, preemptive, true);
    if (queue_capable) notices.push_back(report_position(participant));
    notices.insert(notices.end(), moved.begin(), moved.end());
    for (const auto &name : preempted)
      if (auto *talker = find(name); talker && !talker->revoked_at_ms) {
        auto revoked = start_revoke(*talker, now_ms, cause_preempted);
        notices.insert(notices.end(), revoked.begin(), revoked.end());
      }
    return notices;
  }
  if (options_.queue_enabled && queue_capable) {
    if (std::none_of(queue_.begin(), queue_.end(), [&](const auto &entry) { return entry.participant == id; }) &&
        queue_.size() >= std::clamp(options_.queue_depth, 1u, 253u))
      return {{FloorNoticeKind::Denied, id, current, 7}}; // cause #7 (Queue full)
    auto moved = enqueue(id, priority, preemptive, false);
    std::vector<FloorNotice> notices{report_position(participant)};
    notices.insert(notices.end(), moved.begin(), moved.end());
    return notices;
  }
  return {{FloorNoticeKind::Denied, id, current, 1}};
}

//------------------------------------------------------------------------------
// TS 24.380 clauses 6.3.4.4.6, 6.3.4.5.4 (both paragraphs): a Floor Release of a talker removes it from the list of
// currently granted talkers (drop); a queued participant's Floor Release removes its queued request.
std::vector<FloorNotice> MultiTalkerArbitrator::release(std::string_view participant, std::uint64_t now_ms) {
  std::erase_if(queue_, [&](const auto &entry) { return entry.participant == participant; });
  if (initialising_ || !find(participant)) return {};
  return drop(participant, now_ms);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.5.2.3.3 step 2: the queued floor requests in the order they would be granted.
std::vector<QueuedFloorRequest> MultiTalkerArbitrator::queued_requests() const {
  std::vector<QueuedFloorRequest> out;
  for (const auto &entry : queue_) out.push_back({entry.participant, entry.priority, entry.preemptive});
  return out;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.13: a Queued Floor Requests Cancel Request, as for a single-talker group
// (FloorArbitrator::cancel_queued).
QueuedRequestsCancellation
MultiTalkerArbitrator::cancel_queued(const std::optional<std::vector<std::string>> &users) {
  QueuedRequestsCancellation outcome;
  if (queue_.empty()) {
    outcome.result = static_cast<std::uint16_t>(QueuedRequestsResult::QueueEmpty);
    return outcome;
  }
  std::vector<std::string> before;
  for (const auto &entry : queue_) before.push_back(entry.participant);
  std::size_t missing = 0;
  if (!users) {
    outcome.removed = before;
    queue_.clear();
  } else {
    for (const auto &user : *users) {
      if (std::find(outcome.removed.begin(), outcome.removed.end(), user) != outcome.removed.end()) continue;
      const auto found =
          std::find_if(queue_.begin(), queue_.end(), [&](const auto &entry) { return entry.participant == user; });
      if (found == queue_.end()) {
        ++missing;
        continue;
      }
      outcome.removed.push_back(user);
      queue_.erase(found);
    }
  }
  outcome.result = static_cast<std::uint16_t>(outcome.removed.empty() ? QueuedRequestsResult::NoneQueued
                                              : missing               ? QueuedRequestsResult::SomeNotQueued
                                                                      : QueuedRequestsResult::Removed);
  for (std::size_t index = 0; index < queue_.size(); ++index) {
    const auto was = std::find(before.begin(), before.end(), queue_[index].participant) - before.begin();
    if (static_cast<std::size_t>(was) != index) outcome.positions.push_back(report_position(queue_[index].participant));
  }
  return outcome;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.16: a Floor Revoke Request against one talker revokes its floor (start_revoke); a
// participant that is not a talker, or one already being revoked, changes nothing.
std::vector<FloorNotice> MultiTalkerArbitrator::revoke(std::string_view participant, std::uint64_t now_ms,
                                                       std::uint16_t cause) {
  auto *talker = find(participant);
  if (!talker || talker->revoked_at_ms) return {};
  return start_revoke(*talker, now_ms, cause);
}

//------------------------------------------------------------------------------
// T20 (Floor Granted) stopped for every talker.
void MultiTalkerArbitrator::stop_grant_timer() {
  for (auto &talker : talkers_) talker.queued_grant = false;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.2: 'G: Initialising': nobody talks, no Floor Idle, no timer.
void MultiTalkerArbitrator::initialise() {
  initialising_ = true;
  constituent_requests_.clear();
  idle_sent_ms_.reset();
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.3: the floor request of a constituent group is cached in 'G: Initialising'.
void MultiTalkerArbitrator::cache_constituent_request(const ConstituentFloorRequest &request) {
  if (!initialising_ || request.participant.empty()) return;
  const auto found = std::find_if(constituent_requests_.begin(), constituent_requests_.end(), [&](const auto &cached) {
    return cached.participant == request.participant && cached.dual == request.dual;
  });
  if (found != constituent_requests_.end())
    *found = request;
  else
    constituent_requests_.push_back(request);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.8.4: leaving 'G: Initialising'. The general requests (the initiator's implicit one first)
// are granted by priority while they may join below the maximum; the cached ones not granted get Floor Revoke cause
// #4 (step 1b); "dual" ones are not acted on (step 2); without any, the queue or Floor Idle (step 3b).
std::vector<FloorNotice> MultiTalkerArbitrator::initialised(const std::optional<InitiatorFloorRequest> &initiator,
                                                            std::uint64_t now_ms) {
  if (!initialising_) return {};
  initialising_ = false;
  const auto cached = std::exchange(constituent_requests_, {});
  struct Candidate {
    std::string participant;
    std::uint8_t priority, preemptive;
    bool constituent;
  };
  std::vector<Candidate> candidates;
  if (initiator && is_authorized(initiator->participant))
    candidates.push_back({initiator->participant, initiator->priority, initiator->preemptive, false});
  for (const auto &request : cached)
    if (!request.dual) candidates.push_back({request.participant, request.priority, request.preemptive, true});
  if (candidates.empty()) return serve_queue(now_ms);
  std::stable_sort(candidates.begin(), candidates.end(), [](const auto &left, const auto &right) {
    return std::tie(left.preemptive, left.priority) > std::tie(right.preemptive, right.priority);
  });
  std::vector<FloorNotice> notices;
  for (const auto &candidate : candidates) {
    if (!talkers_.empty() && !(may_join(candidate.participant) && talkers_.size() < multi_.max_talkers)) {
      if (candidate.constituent)
        notices.push_back(
            {FloorNoticeKind::Revoke, candidate.participant, candidate.participant, cause_preempted, candidate.priority});
      continue;
    }
    if (!is_authorized(candidate.participant))
      authorized_.insert(std::lower_bound(authorized_.begin(), authorized_.end(), candidate.participant),
                         candidate.participant);
    std::erase_if(queue_, [&](const auto &entry) { return entry.participant == candidate.participant; });
    auto granted = grant(candidate.participant, now_ms, candidate.priority, candidate.preemptive, false);
    notices.insert(notices.end(), granted.begin(), granted.end());
  }
  return notices;
}

//------------------------------------------------------------------------------
// A participant joins the call and is told the floor state: Floor Taken naming the latest talker (the caller adds
// the lists when several talk), or Floor Idle.
std::vector<FloorNotice> MultiTalkerArbitrator::add(std::string_view participant) {
  if (participant.empty()) throw std::runtime_error("empty authorized participant identity");
  const auto found = std::lower_bound(authorized_.begin(), authorized_.end(), participant);
  if (found != authorized_.end() && *found == participant) return {};
  authorized_.insert(found, std::string(participant));
  if (initialising_) return {};
  if (!talkers_.empty()) {
    const auto &latest = talkers_.back();
    return {{FloorNoticeKind::Taken, std::string(participant), latest.participant, 0, latest.priority, 254, 0, false,
             talkers_.size() > 1}};
  }
  return {{FloorNoticeKind::Idle, std::string(participant), "", 0}};
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.11 step 2: a talker that disconnects from the call leaves the list of currently granted
// talkers (drop); a queued participant's request goes.
std::vector<FloorNotice> MultiTalkerArbitrator::remove(std::string_view participant, std::uint64_t now_ms) {
  const auto found = std::lower_bound(authorized_.begin(), authorized_.end(), participant);
  if (found == authorized_.end() || *found != participant) return {};
  authorized_.erase(found);
  return release(participant, now_ms);
}

//------------------------------------------------------------------------------
// Helper: the floor priority admitted for a talker or a queued participant.
std::optional<std::uint8_t> MultiTalkerArbitrator::admitted_priority(std::string_view participant) const {
  if (const auto *talker = find(participant)) return talker->priority;
  for (const auto &entry : queue_)
    if (entry.participant == participant) return entry.priority;
  return std::nullopt;
}

//------------------------------------------------------------------------------
// Helper: changes a participant's pre-emptive priority class and reorders the queue.
void MultiTalkerArbitrator::set_priority_class(std::string_view participant, std::uint8_t priority_class) {
  if (auto *talker = find(participant)) talker->preemptive = priority_class;
  for (auto &entry : queue_)
    if (entry.participant == participant) entry.preemptive = priority_class;
  sort_queue();
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.5: RTP media from a talker starts its T2 if not running and restarts its T1.
void MultiTalkerArbitrator::media_received(std::string_view participant, std::uint64_t now_ms) {
  auto *talker = find(participant);
  if (!talker) return;
  talker->media_supervised = true;
  if (!talker->first_media_ms) talker->first_media_ms = now_ms;
  talker->last_media_ms = now_ms;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.8 step 1a: T2 still running for the first talker / for the talker named.
std::uint64_t MultiTalkerArbitrator::talk_time_remaining(std::uint64_t now_ms) const {
  return talkers_.empty() ? options_.max_talk_ms : talk_time_remaining(talkers_.front().participant, now_ms);
}

std::uint64_t MultiTalkerArbitrator::talk_time_remaining(std::string_view participant, std::uint64_t now_ms) const {
  const auto *talker = find(participant);
  if (!talker || !talker->first_media_ms) return options_.max_talk_ms;
  const auto talked = now_ms >= *talker->first_media_ms ? now_ms - *talker->first_media_ms : 0;
  return talked >= options_.max_talk_ms ? 0 : options_.max_talk_ms - talked;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 8.2.3.5: the Queue Info of a participant (254: not queued).
FloorNotice MultiTalkerArbitrator::queue_position(std::string_view participant) const {
  for (std::size_t index = 0; index < queue_.size(); ++index)
    if (queue_[index].participant == participant)
      return {FloorNoticeKind::QueuePosition, std::string(participant), std::string(participant), 0,
              queue_[index].priority,         static_cast<std::uint8_t>(index + 1)};
  return {FloorNoticeKind::QueuePosition, std::string(participant), std::string(participant), 0, 0, 254};
}

//------------------------------------------------------------------------------
// A Floor Queue Position Request: the Queue Info, the participant marked as having requested its queue status.
FloorNotice MultiTalkerArbitrator::queue_status(std::string_view participant) {
  for (auto &entry : queue_)
    if (entry.participant == participant) entry.status_requested = true;
  return report_position(participant);
}

FloorNotice MultiTalkerArbitrator::report_position(std::string_view participant) {
  auto notice = queue_position(participant);
  for (auto &entry : queue_)
    if (entry.participant == participant) entry.reported_position = notice.queue_position;
  return notice;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.5.2.2 p1 3.b.iv.: the updated Queue Position Info to the queued participants that asked for
// their queue status and whose position moved.
std::vector<FloorNotice> MultiTalkerArbitrator::moved_positions(std::string_view requester) {
  std::vector<FloorNotice> notices;
  for (std::size_t index = 0; index < queue_.size(); ++index) {
    auto &entry = queue_[index];
    if (entry.participant == requester || !entry.status_requested) continue;
    if (entry.reported_position == static_cast<std::uint8_t>(index + 1)) continue;
    notices.push_back(report_position(entry.participant));
  }
  return notices;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.2: T7 (Floor Idle) and C7 start when the floor becomes idle.
void MultiTalkerArbitrator::start_idle(std::uint64_t now_ms) {
  if (talkers_.empty() && !idle_sent_ms_ && !initialising_) {
    idle_sent_ms_ = now_ms;
    idle_transmissions_ = 1;
  }
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4: 'G: Initialising', 'G: Floor Idle' (no talker), 'G: pending Floor Revoke' (a talker being
// revoked) or 'G: Floor Taken'.
FloorState MultiTalkerArbitrator::state() const {
  if (initialising_) return FloorState::Initialising;
  if (talkers_.empty()) return FloorState::Idle;
  return std::any_of(talkers_.begin(), talkers_.end(), [](const auto &talker) { return talker.revoked_at_ms; })
             ? FloorState::PendingRevoke
             : FloorState::Taken;
}

bool MultiTalkerArbitrator::awaiting_grant_media() const {
  return std::any_of(talkers_.begin(), talkers_.end(),
                     [](const auto &talker) { return talker.queued_grant && !talker.first_media_ms; });
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4, per talker: in 'G: Floor Taken' T1 expiry ends its floor (clause 6.3.4.4.3 step 5), T20
// resends its Floor Granted (clause 6.3.4.4.9) and T2 expiry revokes it with cause #2 (clause 6.3.4.4.4); while it is
// revoked T3 expiry (clause 6.3.4.5.5) and T1 expiry (clause 6.3.4.5.6) end its floor and T8 resends the Floor Revoke.
// With no talker, T7 resends Floor Idle (clause 6.3.4.3.4).
std::vector<FloorNotice> MultiTalkerArbitrator::tick(std::uint64_t now_ms) {
  const auto elapsed = [now_ms](std::uint64_t start, std::uint64_t interval) {
    return now_ms >= start && now_ms - start >= interval;
  };
  if (initialising_) return {};
  if (talkers_.empty()) {
    if (idle_sent_ms_ && options_.idle_retry_ms && idle_transmissions_ < options_.max_idle_transmissions &&
        elapsed(*idle_sent_ms_, options_.idle_retry_ms)) {
      idle_sent_ms_ = now_ms;
      ++idle_transmissions_;
      return idle_notices();
    }
    return {};
  }
  std::vector<FloorNotice> notices;
  const auto append = [&notices](std::vector<FloorNotice> more) {
    notices.insert(notices.end(), more.begin(), more.end());
  };
  std::vector<std::string> names;
  for (const auto &talker : talkers_) names.push_back(talker.participant);
  for (const auto &name : names) {
    auto *talker = find(name);
    if (!talker) continue;
    if (talker->revoked_at_ms) {
      if (elapsed(*talker->revoked_at_ms, options_.revoke_grace_ms) ||
          (talker->media_supervised && options_.media_idle_ms && elapsed(talker->last_media_ms, options_.media_idle_ms)))
        append(drop(name, now_ms));
      else if (elapsed(talker->last_revoke_ms, options_.revoke_retry_ms)) {
        talker->last_revoke_ms = now_ms;
        notices.push_back({FloorNoticeKind::Revoke, name, name, talker->revoke_cause, talker->priority});
      }
      continue;
    }
    if (options_.media_idle_ms && elapsed(talker->last_media_ms, options_.media_idle_ms)) {
      append(drop(name, now_ms));
      continue;
    }
    if (talker->queued_grant && !talker->first_media_ms &&
        talker->grant_transmissions < options_.max_grant_transmissions &&
        elapsed(talker->last_grant_ms, options_.grant_retry_ms)) {
      ++talker->grant_transmissions;
      talker->last_grant_ms = now_ms;
      notices.push_back({FloorNoticeKind::Granted, name, name, 0, talker->priority, 254,
                         talk_time_remaining(name, now_ms), false, talkers_.size() > 1});
      continue;
    }
    if (talker->first_media_ms && elapsed(*talker->first_media_ms, options_.max_talk_ms))
      append(start_revoke(*talker, now_ms, cause_media_burst_too_long));
  }
  return notices;
}

//------------------------------------------------------------------------------
// Helper: the first of the talkers (the one granted first), if any.
std::optional<std::string> MultiTalkerArbitrator::owner() const {
  if (talkers_.empty()) return std::nullopt;
  return talkers_.front().participant;
}

std::vector<std::string> MultiTalkerArbitrator::talkers() const {
  std::vector<std::string> out;
  for (const auto &talker : talkers_) out.push_back(talker.participant);
  return out;
}

bool MultiTalkerArbitrator::is_authorized(std::string_view participant) const {
  return std::binary_search(authorized_.begin(), authorized_.end(), participant);
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.4.7: the highest pre-emption level among the talkers.
std::uint8_t MultiTalkerArbitrator::owner_preemptive() const {
  std::uint8_t level = 0;
  for (const auto &talker : talkers_) level = std::max(level, talker.preemptive);
  return level;
}

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4.3.2: a Floor Idle to every participant.
std::vector<FloorNotice> MultiTalkerArbitrator::idle_notices() const {
  std::vector<FloorNotice> notices;
  for (const auto &recipient : authorized_) notices.push_back({FloorNoticeKind::Idle, recipient, "", 0});
  return notices;
}

} // namespace mcx
