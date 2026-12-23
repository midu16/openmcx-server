//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Unit tests of the MCData controlling function's decisions on emergency and imminent peril indications
// (src/mcdata/priority_rules.hpp): TS 24.282 clauses 6.3.7.1.9, 6.3.7.1.19, 6.3.7.1.20 and 16.2.3.2.
#undef NDEBUG
#include "priority_rules.hpp"

#include <cassert>
#include <iostream>

using namespace mcx;

namespace {
constexpr std::nullopt_t none = std::nullopt;

void Clause_6_3_7_1_9_ValidCombinations() {
  assert(valid_priority_indications(true, none, true) && valid_priority_indications(true, none, false));
  assert(!valid_priority_indications(true, none, none));
  assert(!valid_priority_indications(true, false, true));
  assert(valid_priority_indications(false, none, none) && valid_priority_indications(false, none, false));
  assert(!valid_priority_indications(false, true, none));
  assert(valid_priority_indications(none, true, none) && valid_priority_indications(none, false, none));
  assert(!valid_priority_indications(none, true, false) && !valid_priority_indications(none, true, true));
  assert(valid_priority_indications(none, none, none));
}

void Clause_6_3_7_1_19_Upgrade() {
  auto decision = private_priority_decision(true, true, {}, false);
  assert(decision.refused && decision.refused_emergency == false && decision.refused_alert == false);
  decision = private_priority_decision(true, true, {.initiate = true, .alert = true}, true);
  assert(!decision.refused && decision.relay_alert == true && !decision.info_pending);
  decision = private_priority_decision(true, true, {.initiate = true}, true);
  assert(!decision.refused && decision.relay_alert == false && decision.info_pending);
  assert(decision.info_emergency == true && decision.info_alert == false);
  decision = private_priority_decision(true, false, {.initiate = true, .alert = true}, true);
  assert(decision.relay_alert == false && !decision.info_pending);
}

void Clause_6_3_7_1_20_Cancellation() {
  auto decision = private_priority_decision(false, none, {}, false);
  assert(decision.refused && decision.refused_emergency == true && !decision.refused_alert);
  decision = private_priority_decision(false, false, {}, false);
  assert(decision.refused && decision.refused_emergency == true && decision.refused_alert == true);
  decision = private_priority_decision(false, false, {.alert_cancel = true}, false);
  assert(decision.refused && !decision.refused_alert);
  decision = private_priority_decision(false, none, {.cancel = true}, true); // the emergency Resource-Priority
  assert(decision.refused && !decision.refused_emergency);
  decision = private_priority_decision(false, false, {.cancel = true, .alert_cancel = true}, false);
  assert(!decision.refused && decision.relay_alert == false && !decision.info_pending);
  decision = private_priority_decision(false, false, {.cancel = true}, false);
  assert(!decision.refused && !decision.relay_alert && decision.info_pending);
  assert(!decision.info_emergency && decision.info_alert == true);
}

void Clause_16_2_3_2_AlertCancellation() {
  // the alert only
  auto decision = alert_cancel_decision(none, true, true, true);
  assert(!decision.refused && decision.cancels_alert && !decision.cancels_emergency && !decision.emergency);
  // 2) d), j) i): both
  decision = alert_cancel_decision(false, true, true, true);
  assert(decision.cancels_alert && decision.cancels_emergency && decision.emergency == false);
  // 2) j) ii): the emergency cancellation unauthorised
  decision = alert_cancel_decision(false, true, false, true);
  assert(decision.cancels_alert && !decision.cancels_emergency && decision.emergency == true);
  // 1) b): the alert cancellation unauthorised
  decision = alert_cancel_decision(false, false, true, true);
  assert(!decision.refused && !decision.cancels_alert && decision.cancels_emergency && decision.emergency == false);
  // 1) a), ii)
  decision = alert_cancel_decision(false, false, false, true);
  assert(decision.refused && decision.emergency == true);
  decision = alert_cancel_decision(none, false, true, true);
  assert(decision.refused && !decision.emergency);
  // nothing it may cancel
  decision = alert_cancel_decision(false, false, true, false);
  assert(decision.refused && !decision.emergency);
}

void Clause_9_2_4_4_2_AnswerSetup() {
  const std::string offer = "m=message 40000 TCP/MSRP *\r\na=setup:actpass\r\na=path:msrp://h/1;tcp\r\n";
  assert(answer_setup(offer, false).find("a=setup:passive\r\n") != std::string::npos);
  assert(answer_setup(offer, true).find("a=setup:active\r\n") != std::string::npos);
  const std::string answer = "m=message 40000 TCP/MSRP *\r\na=setup:passive\r\n";
  assert(answer_setup(answer, true) == answer);
  // RFC 3264 6.1: an offer of one direction is answered with the other
  const std::string both = answer + "a=sendrecv\r\n";
  assert(answer_setup(both, true, "sendrecv") == both);
  assert(answer_setup(both, true, "sendonly") == answer + "a=recvonly\r\n");
  assert(answer_setup(both, true, "recvonly") == answer + "a=sendonly\r\n");
  assert(answer_setup(both, true, "inactive") == answer + "a=inactive\r\n");
}
} // namespace

int main() {
  Clause_6_3_7_1_9_ValidCombinations();
  Clause_6_3_7_1_19_Upgrade();
  Clause_6_3_7_1_20_Cancellation();
  Clause_16_2_3_2_AlertCancellation();
  Clause_9_2_4_4_2_AnswerSetup();
  std::cout << "priority rules: all tests passed\n";
  return 0;
}
