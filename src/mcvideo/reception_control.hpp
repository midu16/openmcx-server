//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The reception control of the MCVideo transmission control server (TS 24.581 clauses 6.3.6 and 6.3.7): the 'general
// reception control operation' state machine of a call (the reception control arbitration logic: 'Start-stop', 'Gr:
// Reception Idle', 'Gr: Reception accepted', 'Releasing', timer T5 (Reception Inactivity)) and, in it, one 'basic
// reception control operation towards the transmission participant' state machine per participant ('Start-stop', 'U:
// not permitted to receive', 'U: permitted to receive', counter C9 (Reception Active) and the Active SSRC List).
//
// The class is plain logic, without the server: McvideoServer (transmission_control.cpp) feeds it the messages it
// sends and receives and asks it whom the media goes to. The decision to grant a Receive Media Request is the
// server's (a transmission exists and is not the requester's own; the lab command tc-reject-receive), as are the
// messages themselves. T6, C6, C7, T11 and C11 are not kept (docs/LIMITATIONS.md); the general state follows the
// number of streams the participants receive, which is what C7 counts (clauses 6.3.6.3.3 1.a.iii and 6.3.6.4.11 3).
//
// Specifications: TS 24.581 V19.2.0 (Rel-19), TS 24.484 V19.6.0 (Rel-19), TS 24.481 V19.3.0 (Rel-19).
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.581 figure 6.3.6.1-1: the general reception operation states (Gr states).
enum class GeneralReception { start_stop, idle, accepted, releasing };

//------------------------------------------------------------------------------
// TS 24.581 figure 6.3.7.1-1: the states towards one transmission participant.
enum class ParticipantReception { start_stop, not_permitted, permitted };

//------------------------------------------------------------------------------
// The state names of TS 24.581 clauses 6.3.6 and 6.3.7, for the server's events.
const char *state_name(GeneralReception state);
const char *state_name(ParticipantReception state);

//------------------------------------------------------------------------------
// One transmission as the Media Transmission Notification and the Transmission End Notify name it: the transmitter
// and its audio and video SSRCs (0: none).
struct ReceptionStream {
  std::string transmitter;
  std::uint32_t audio_ssrc = 0, video_ssrc = 0;
};

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.7.3.4 and 6.3.7.4.10, last paragraph: the reception priority of a Receive Media Request is
// the lower of the one it includes and the maximum the participant negotiated in "mc_reception_priority" (clause
// 14); without a negotiated maximum the participant may ask for none above 0, and a request without the field has 0.
[[nodiscard]] std::uint8_t reception_priority(std::optional<std::uint8_t> requested,
                                              std::optional<std::uint8_t> negotiated);

//------------------------------------------------------------------------------
// TS 24.581 clauses 6.3.6 and 6.3.7: the reception control of one MCVideo call. Participants are named by the
// server's leg (dialog) identifiers. Times are monotonic milliseconds.
class ReceptionControl {
public:
  // t5_ms: timer T5 (Reception Inactivity), TS 24.581 table 11.1.3-1; 0: no T5.
  explicit ReceptionControl(std::uint64_t t5_ms = 30000) : t5_ms_(t5_ms) {}

  // Called on each state change: the participant (empty for the general state machine) and the new state's name.
  std::function<void(const std::string &participant, const char *state)> on_state;

  // ---- The general state machine (clause 6.3.6) ----
  [[nodiscard]] GeneralReception state() const { return general_; }
  [[nodiscard]] bool t5_running() const { return t5_started_.has_value(); }
  // Clause 6.3.6.3.5: T5 has expired (the server then releases the call, release_begin, or restarts T5,
  // restart_t5, as its policy says).
  [[nodiscard]] bool t5_expired(std::uint64_t now) const;
  // Clause 6.3.6.3.5 step 3: T5 started again, the state 'Gr: Reception Idle' kept.
  void restart_t5(std::uint64_t now);
  // Clause 6.3.6.5.2 (MCVideo call release - 1): the media distributor stops sending media; 'Releasing'.
  void release_begin();
  // Clause 6.3.6.6.1 (MCVideo call release - 2): every instance and timer released; 'Start-stop'. Clauses 6.3.6.2.1 and
  // 6.3.7.2.1: so are the participants' machines.
  void release_end();
  // Clause 6.3.6.3.3 1.a.ii and 6.3.6.4.10 1.a.ii: the participants receiving the transmitter's media.
  [[nodiscard]] std::set<std::string> receivers(const std::string &transmitter) const;

  // ---- The state machines towards the participants (clause 6.3.7) ----
  // Clause 6.3.7.2.2: the participant's SIP session is established: its machine is created and enters 'U: not
  // permitted to receive' (clause 6.3.7.3.2); with the first participant the general machine is created and enters
  // 'Gr: Reception Idle' (clause 6.3.6.2.2). c9_limit: the upper limit of C9, <MaxSimultaneousVideoStreams>
  // (TS 24.581 table 11.2.3-1, default 4). Nothing happens for a participant that has its machine.
  void join(const std::string &participant, unsigned c9_limit, std::uint64_t now);
  // Clause 6.3.7.2.1: the participant left the call: its machine is released.
  void leave(const std::string &participant, std::uint64_t now);
  [[nodiscard]] bool joined(const std::string &participant) const { return participants_.contains(participant); }
  [[nodiscard]] std::vector<std::string> participants() const;
  [[nodiscard]] ParticipantReception state(const std::string &participant) const;
  [[nodiscard]] unsigned c9(const std::string &participant) const;
  [[nodiscard]] std::set<std::uint32_t> active_ssrcs(const std::string &participant) const;

  // Clauses 6.3.7.3.3 and 6.3.7.4.5 (S: Media Transmission Notification), with clauses 6.3.6.3.3 and 6.3.6.4.10:
  // automatic reception (Reception Mode '0') stores the stream in the Active SSRC List, raises C9 and permits the
  // participant to receive; manual reception ('1') changes nothing.
  void notification(const std::string &participant, const ReceptionStream &stream, bool automatic, std::uint64_t now);
  // Clauses 6.3.7.3.7 and 6.3.7.4.7 (S: Transmission End Notify), with clauses 6.3.6.3.8 and 6.3.6.4.11: the stream
  // leaves the Active SSRC List, C9 falls, and at 0 the participant is no longer permitted to receive.
  void end_notify(const std::string &participant, const ReceptionStream &stream, std::uint64_t now);
  // Clause 6.3.7.4.10 step 1: false when the participant's Receive Media Request is rejected without the reception
  // control arbitration logic, C9 having reached its upper limit (cause #7, Max no of simultaneous stream to receive is
  // reached).
  [[nodiscard]] bool may_request(const std::string &participant) const;
  // Clauses 6.3.7.3.6 and 6.3.7.4.11 (S: Receive Media Response (Granted)), with clauses 6.3.6.3.6 step 2 and
  // 6.3.6.4.3 step 2: the stream joins the Active SSRC List, C9 rises, 'U: permitted to receive'; T5 stops.
  void granted(const std::string &participant, const ReceptionStream &stream, std::uint64_t now);
  // Clause 6.3.7.4.4: a Media Reception End Request from the participant has a procedure only in 'U: permitted to
  // receive' (in 'U: not permitted to receive' it is discarded, clause 6.3.7.1).
  [[nodiscard]] bool may_end(const std::string &participant) const;
  // Clause 6.3.7.4.9 (S: Media Reception End Response): the server stops sending the stream (all of them when stream
  // is null) to the participant: it leaves the Active SSRC List, C9 falls, at 0 'U: not permitted to receive'.
  void reception_ended(const std::string &participant, const ReceptionStream *stream, std::uint64_t now);
  // Clause 6.3.7.4.8 (S: Media Reception End Request): the server ends sending media to the participant, which
  // enters 'U: not permitted to receive' (C9 0, the Active SSRC List emptied).
  void reception_end_requested(const std::string &participant, std::uint64_t now);
  // Clause 6.3.7.4.3: whether RTP media with this SSRC goes to the participant: in 'U: permitted to receive' with the
  // SSRC in its Active SSRC List, while the call is not being released (clause 6.3.6.5.2 step 1).
  [[nodiscard]] bool forwards(const std::string &participant, std::uint32_t ssrc) const;

private:
  struct Participant {
    ParticipantReception state = ParticipantReception::start_stop;
    unsigned c9 = 0, c9_limit = 4;
    std::set<std::uint32_t> active;               // the Active SSRC List
    std::map<std::string, ReceptionStream> streams; // the streams received, by transmitter
  };
  std::uint64_t t5_ms_;
  GeneralReception general_ = GeneralReception::start_stop;
  std::optional<std::uint64_t> t5_started_;
  std::map<std::string, Participant> participants_;

  Participant *find(const std::string &participant);
  const Participant *find(const std::string &participant) const;
  void enter(const std::string &name, Participant &participant, ParticipantReception state);
  void enter_general(GeneralReception state, std::uint64_t now);
  void store(Participant &participant, const ReceptionStream &stream);
  void remove(const std::string &name, Participant &participant, const ReceptionStream &stream);
  void follow(std::uint64_t now);
};

} // namespace mcx
