//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The reception control of the MCVideo transmission control server (TS 24.581 clauses 6.3.6 and 6.3.7); see
// reception_control.hpp.
//
// Specifications: TS 24.581 V19.2.0 (Rel-19).

#include "reception_control.hpp"

#include <algorithm>

namespace mcx {

//------------------------------------------------------------------------------
const char *state_name(GeneralReception state) {
  switch (state) {
  case GeneralReception::start_stop: return "Start-stop";
  case GeneralReception::idle: return "Gr: Reception Idle";
  case GeneralReception::accepted: return "Gr: Reception accepted";
  case GeneralReception::releasing: return "Releasing";
  }
  return "";
}

const char *state_name(ParticipantReception state) {
  switch (state) {
  case ParticipantReception::start_stop: return "Start-stop";
  case ParticipantReception::not_permitted: return "U: not permitted to receive";
  case ParticipantReception::permitted: return "U: permitted to receive";
  }
  return "";
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.4 p2 and 6.3.7.4.10 p2: the lower of the requested and the negotiated reception priority.
std::uint8_t reception_priority(std::optional<std::uint8_t> requested, std::optional<std::uint8_t> negotiated) {
  if (!requested || !negotiated) return 0;
  return std::min(*requested, *negotiated);
}

//------------------------------------------------------------------------------
ReceptionControl::Participant *ReceptionControl::find(const std::string &participant) {
  const auto found = participants_.find(participant);
  return found == participants_.end() ? nullptr : &found->second;
}

const ReceptionControl::Participant *ReceptionControl::find(const std::string &participant) const {
  const auto found = participants_.find(participant);
  return found == participants_.end() ? nullptr : &found->second;
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.2 and 6.3.7.4.2: entering a state of the machine towards a participant. Entering 'U: not
// permitted to receive' sets the state (step 1), C9 (Reception Active) to 0 (step 2) and empties the Active SSRC List
// (step 3).
void ReceptionControl::enter(const std::string &name, Participant &participant, ParticipantReception state) {
  if (state == ParticipantReception::not_permitted) {
    participant.c9 = 0;
    participant.active.clear();
    participant.streams.clear();
  }
  if (participant.state == state) return;
  participant.state = state;
  if (on_state) on_state(name, state_name(state));
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.2 and 6.3.6.4.2: entering a general state. 'Gr: Reception Idle' entered from any state but
// 'Start-stop' starts T5 (Reception Inactivity) (clause 6.3.6.3.2 step 1; C7 is not kept, step 2); 'Gr: Reception
// accepted' stops it (clause 6.3.6.4.2 step 1). Each sets the general state (step 3 and step 2).
void ReceptionControl::enter_general(GeneralReception state, std::uint64_t now) {
  if (state == GeneralReception::idle && general_ != GeneralReception::start_stop && t5_ms_)
    t5_started_ = now;
  if (state != GeneralReception::idle) t5_started_.reset();
  if (general_ == state) return;
  general_ = state;
  if (on_state) on_state({}, state_name(state));
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.3 step 5, 6.3.7.3.6 steps 3 and 4, 6.3.7.4.5 step 4 and 6.3.7.4.11 steps 3 and 4: the
// transmitter's audio and video SSRCs are stored in the Active SSRC List and C9 is increased by 1 unless at its upper
// limit. A stream already in the list is not counted twice; a new one of the same transmitter replaces the old one.
void ReceptionControl::store(Participant &participant, const ReceptionStream &stream) {
  if (const auto old = participant.streams.find(stream.transmitter); old != participant.streams.end()) {
    participant.active.erase(old->second.audio_ssrc);
    participant.active.erase(old->second.video_ssrc);
  } else if (participant.c9 < participant.c9_limit) {
    ++participant.c9;
  }
  participant.streams[stream.transmitter] = stream;
  for (const auto ssrc : {stream.audio_ssrc, stream.video_ssrc})
    if (ssrc) participant.active.insert(ssrc);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.4.7 steps 3 to 6 and 6.3.7.4.9 steps 3 to 6: when the transmitter's SSRCs are in the Active
// SSRC List, C9 is decreased by 1 (not below 0) and they are removed; at C9 0 the participant enters 'U: not permitted
// to receive', else it stays in 'U: permitted to receive'.
void ReceptionControl::remove(const std::string &name, Participant &participant, const ReceptionStream &stream) {
  auto found = participant.streams.find(stream.transmitter);
  if (found == participant.streams.end())
    found = std::find_if(participant.streams.begin(), participant.streams.end(), [&stream](const auto &entry) {
      return (stream.video_ssrc && entry.second.video_ssrc == stream.video_ssrc) ||
             (stream.audio_ssrc && entry.second.audio_ssrc == stream.audio_ssrc);
    });
  if (found == participant.streams.end()) return;
  participant.active.erase(found->second.audio_ssrc);
  participant.active.erase(found->second.video_ssrc);
  participant.active.erase(0);
  participant.streams.erase(found);
  if (participant.c9) --participant.c9;
  if (!participant.c9 && participant.state == ParticipantReception::permitted)
    enter(name, participant, ParticipantReception::not_permitted);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6.3.6 step 2 g, 6.3.6.4.4 steps 5 to 7, 6.3.6.4.5 steps 5 to 7 and 6.3.6.4.11 steps 3 to 5: the
// general state follows C7 (Reception Accepted), the number of streams the participants receive: above its lower
// limit 'Gr: Reception accepted', at it 'Gr: Reception Idle'. 'Start-stop' and 'Releasing' have no such procedure.
void ReceptionControl::follow(std::uint64_t now) {
  if (general_ != GeneralReception::idle && general_ != GeneralReception::accepted) return;
  std::size_t c7 = 0;
  for (const auto &[name, participant] : participants_) c7 += participant.streams.size();
  if (general_ == GeneralReception::idle && c7) enter_general(GeneralReception::accepted, now);
  if (general_ == GeneralReception::accepted && !c7) enter_general(GeneralReception::idle, now);
}

//------------------------------------------------------------------------------
bool ReceptionControl::t5_expired(std::uint64_t now) const {
  return general_ == GeneralReception::idle && t5_started_ && now >= *t5_started_ && now - *t5_started_ >= t5_ms_;
}

void ReceptionControl::restart_t5(std::uint64_t now) {
  if (general_ == GeneralReception::idle && t5_ms_) t5_started_ = now;
}

void ReceptionControl::release_begin() {
  if (general_ == GeneralReception::start_stop || general_ == GeneralReception::releasing) return;
  t5_started_.reset();
  general_ = GeneralReception::releasing;
  if (on_state) on_state({}, state_name(general_));
}

void ReceptionControl::release_end() {
  for (auto &[name, participant] : participants_) {
    participant.state = ParticipantReception::start_stop;
    if (on_state) on_state(name, state_name(participant.state));
  }
  participants_.clear();
  t5_started_.reset();
  if (general_ == GeneralReception::start_stop) return;
  general_ = GeneralReception::start_stop;
  if (on_state) on_state({}, state_name(general_));
}

std::set<std::string> ReceptionControl::receivers(const std::string &transmitter) const {
  std::set<std::string> out;
  for (const auto &[name, participant] : participants_)
    if (participant.streams.contains(transmitter)) out.insert(name);
  return out;
}

//------------------------------------------------------------------------------
// TS 24.581 clause 6.3.7.2.2 (steps 1 b and 2 a i / b i): the machine is created in 'Start-stop' (clause 6.3.7.2.1)
// and enters 'U: not permitted to receive'. Step 1 a with clause 6.3.6.2.2: the call's general machine is created (one
// per call, clause 6.3.6.1) once a participant's machine is, and enters 'Gr: Reception Idle' (step 3 a).
void ReceptionControl::join(const std::string &participant, unsigned c9_limit, std::uint64_t now) {
  if (general_ == GeneralReception::releasing) return;
  if (general_ == GeneralReception::start_stop) enter_general(GeneralReception::idle, now);
  auto [entry, created] = participants_.try_emplace(participant);
  entry->second.c9_limit = std::max(c9_limit, 1u);
  if (created) enter(participant, entry->second, ParticipantReception::not_permitted);
}

void ReceptionControl::leave(const std::string &participant, std::uint64_t now) {
  if (participants_.erase(participant) && on_state) on_state(participant, state_name(ParticipantReception::start_stop));
  follow(now);
}

std::vector<std::string> ReceptionControl::participants() const {
  std::vector<std::string> out;
  for (const auto &[name, participant] : participants_) out.push_back(name);
  return out;
}

ParticipantReception ReceptionControl::state(const std::string &participant) const {
  const auto *found = find(participant);
  return found ? found->state : ParticipantReception::start_stop;
}

unsigned ReceptionControl::c9(const std::string &participant) const {
  const auto *found = find(participant);
  return found ? found->c9 : 0;
}

std::set<std::uint32_t> ReceptionControl::active_ssrcs(const std::string &participant) const {
  const auto *found = find(participant);
  return found ? found->active : std::set<std::uint32_t>{};
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.3 steps 5 and 6 and 6.3.7.4.5 steps 4 and 6; clauses 6.3.6.3.3 1.a.ii and iv, 1.b.iii and
// 6.3.6.4.10 1.a.ii and 2: the general state follows (accepted once a participant receives automatically).
void ReceptionControl::notification(const std::string &participant, const ReceptionStream &stream, bool automatic,
                                    std::uint64_t now) {
  auto *found = find(participant);
  if (!found || general_ == GeneralReception::releasing) return;
  if (automatic) {
    store(*found, stream);
    enter(participant, *found, ParticipantReception::permitted);
  }
  follow(now);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.7 step 3 (stays 'U: not permitted to receive'), 6.3.7.4.7 steps 3 to 6; clauses 6.3.6.3.8
// step 3 and 6.3.6.4.11 steps 3 to 5.
void ReceptionControl::end_notify(const std::string &participant, const ReceptionStream &stream, std::uint64_t now) {
  auto *found = find(participant);
  if (!found) return;
  if (found->state == ParticipantReception::permitted) remove(participant, *found, stream);
  follow(now);
}

bool ReceptionControl::may_request(const std::string &participant) const {
  const auto *found = find(participant);
  return found && !(found->state == ParticipantReception::permitted && found->c9 >= found->c9_limit);
}

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.6 steps 3 to 5 and 6.3.7.4.11 steps 3 to 5; clauses 6.3.6.3.6 2 a, d and g, 6.3.6.4.3 2 a,
// d and h.
void ReceptionControl::granted(const std::string &participant, const ReceptionStream &stream, std::uint64_t now) {
  auto *found = find(participant);
  if (!found || general_ == GeneralReception::releasing) return;
  store(*found, stream);
  enter(participant, *found, ParticipantReception::permitted);
  t5_started_.reset();
  follow(now);
}

bool ReceptionControl::may_end(const std::string &participant) const {
  return state(participant) == ParticipantReception::permitted;
}

void ReceptionControl::reception_ended(const std::string &participant, const ReceptionStream *stream,
                                       std::uint64_t now) {
  auto *found = find(participant);
  if (!found) return;
  if (!stream) {
    enter(participant, *found, ParticipantReception::not_permitted);
  } else if (found->state == ParticipantReception::permitted) {
    remove(participant, *found, *stream);
  }
  follow(now);
}

void ReceptionControl::reception_end_requested(const std::string &participant, std::uint64_t now) {
  if (auto *found = find(participant)) enter(participant, *found, ParticipantReception::not_permitted);
  follow(now);
}

bool ReceptionControl::forwards(const std::string &participant, std::uint32_t ssrc) const {
  if (general_ != GeneralReception::idle && general_ != GeneralReception::accepted) return false;
  const auto *found = find(participant);
  return found && found->state == ParticipantReception::permitted && found->active.contains(ssrc);
}

} // namespace mcx
