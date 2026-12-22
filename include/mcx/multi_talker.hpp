//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The floor control server arbitration of a multi-talker MCPTT group: several participants may have permission to send
// media at once.
//
// Specifications: TS 24.380 V19.2.0 (Rel-19), TS 24.481 V19.2.0 (Rel-19).
#pragma once

#include "mcx/floor.hpp"
#include "mcx/media_control.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mcx {

//------------------------------------------------------------------------------
// TS 24.481 clause 7.2.2 (<multi-talker-control>, <max-number-simultaneous-talkers>, <multi-talker-allowed>): the
// multi-talker configuration of a group.
struct MultiTalkerOptions {
  unsigned max_talkers{2};
  // The members with <multi-talker-allowed>: only they may talk at the same time as another talker. A member without
  // it is arbitrated as in a single-talker group: granted only when nobody talks.
  std::vector<std::string> allowed;
};

//------------------------------------------------------------------------------
// TS 24.380 clause 6.3.4 with its 'multi-talker floor control' steps (clauses 6.3.4.4.2 step 6, 6.3.4.4.3 step 5,
// 6.3.4.4.6 step 5, 6.3.4.4.7a, 6.3.4.4.11 step 2, 6.3.4.5.4, 6.3.4.5.5 and 6.3.4.5.6): the list of currently granted
// talkers, each with its own T1 (End of RTP media), T2 (Stop talking), T20 (Floor Granted) with C20 and, while its
// floor is being revoked, T3 (Stop talking grace). The general state is 'G: Floor Taken' while the list is not empty,
// 'G: pending Floor Revoke' while one of them is revoked. The audio mixing is the UE's (TS 23.379 clause 7.4.2.3.6):
// the media of every talker is forwarded unchanged.
class MultiTalkerArbitrator final : public MediaPlaneController {
public:
  MultiTalkerArbitrator(std::vector<std::string> authorized, FloorArbitratorOptions options,
                        MultiTalkerOptions multi);

  std::vector<FloorNotice> request(std::string_view participant, std::uint64_t now_ms, std::uint8_t priority = 0,
                                   bool queue_capable = false, std::uint8_t preemptive = 0) override;
  void media_received(std::string_view participant, std::uint64_t now_ms) override;
  void set_priority_class(std::string_view participant, std::uint8_t priority_class) override;
  [[nodiscard]] std::optional<std::uint8_t> admitted_priority(std::string_view participant) const override;
  void start_idle(std::uint64_t now_ms) override;
  [[nodiscard]] FloorNotice queue_position(std::string_view participant) const override;
  FloorNotice queue_status(std::string_view participant) override;
  [[nodiscard]] FloorState state() const override;
  [[nodiscard]] std::uint16_t revoke_cause() const override { return revoke_cause_; }
  [[nodiscard]] bool awaiting_grant_media() const override;
  [[nodiscard]] std::uint64_t talk_time_remaining(std::uint64_t now_ms) const override;
  [[nodiscard]] std::uint64_t talk_time_remaining(std::string_view participant, std::uint64_t now_ms) const override;
  std::vector<FloorNotice> release(std::string_view participant, std::uint64_t now_ms) override;
  QueuedRequestsCancellation cancel_queued(const std::optional<std::vector<std::string>> &users) override;
  [[nodiscard]] std::vector<QueuedFloorRequest> queued_requests() const override;
  std::vector<FloorNotice> revoke(std::string_view participant, std::uint64_t now_ms, std::uint16_t cause) override;
  void stop_grant_timer() override;
  void initialise() override;
  void cache_constituent_request(const ConstituentFloorRequest &request) override;
  std::vector<FloorNotice> initialised(const std::optional<InitiatorFloorRequest> &initiator,
                                       std::uint64_t now_ms) override;
  std::vector<FloorNotice> add(std::string_view participant) override;
  std::vector<FloorNotice> remove(std::string_view participant, std::uint64_t now_ms) override;
  std::vector<FloorNotice> tick(std::uint64_t now_ms) override;
  [[nodiscard]] std::optional<std::string> owner() const override;
  [[nodiscard]] std::vector<std::string> talkers() const override;
  [[nodiscard]] bool is_authorized(std::string_view participant) const override;
  [[nodiscard]] std::uint8_t owner_preemptive() const override;
  [[nodiscard]] unsigned max_talkers() const { return multi_.max_talkers; }

private:
  struct Talker {
    std::string participant;
    std::uint8_t priority{};
    std::uint8_t preemptive{};
    std::optional<std::uint64_t> first_media_ms; // T2 runs from it
    std::uint64_t last_media_ms{};               // T1 runs from it
    bool media_supervised{true};                 // T1 running
    bool queued_grant{false};                    // T20 running
    unsigned grant_transmissions{};              // C20
    std::uint64_t last_grant_ms{};
    std::optional<std::uint64_t> revoked_at_ms; // 'G: pending Floor Revoke' for this talker: T3 from it
    std::uint64_t last_revoke_ms{};              // T8 (Floor Revoke resend) from it
    std::uint16_t revoke_cause{};
  };

  struct Queued {
    std::string participant;
    std::uint8_t priority{};
    std::uint8_t preemptive{};
    bool status_requested{false};
    std::uint8_t reported_position{0};
  };

  [[nodiscard]] bool allowed(std::string_view participant) const;
  [[nodiscard]] bool may_join(std::string_view participant) const;
  Talker *find(std::string_view participant);
  [[nodiscard]] const Talker *find(std::string_view participant) const;
  std::vector<FloorNotice> grant(const std::string &participant, std::uint64_t now_ms, std::uint8_t priority,
                                 std::uint8_t preemptive, bool queued);
  std::vector<FloorNotice> start_revoke(Talker &talker, std::uint64_t now_ms, std::uint16_t cause);
  std::vector<FloorNotice> drop(std::string_view participant, std::uint64_t now_ms);
  std::vector<FloorNotice> serve_queue(std::uint64_t now_ms);
  std::vector<FloorNotice> enqueue(const std::string &participant, std::uint8_t priority, std::uint8_t preemptive,
                                   bool front);
  void sort_queue();
  FloorNotice report_position(std::string_view participant);
  std::vector<FloorNotice> moved_positions(std::string_view requester);
  [[nodiscard]] std::vector<FloorNotice> idle_notices() const;

  FloorArbitratorOptions options_;
  MultiTalkerOptions multi_;
  std::vector<std::string> authorized_;
  std::vector<Talker> talkers_;
  std::vector<Queued> queue_;
  std::uint16_t revoke_cause_{2};
  std::optional<std::uint64_t> idle_sent_ms_;
  unsigned idle_transmissions_{};
  bool initialising_{false};
  std::vector<ConstituentFloorRequest> constituent_requests_;
};

} // namespace mcx
