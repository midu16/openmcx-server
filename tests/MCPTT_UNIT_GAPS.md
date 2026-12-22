# MCPTT server: requirements a unit test showed unmet (MP-UNIT-n)

The MCPTT server checks of TS 24.379 and TS 24.380 (stage 1, the `unit` route of the suite's
`docs/mcptt/server-triage/*.csv`) found three items not met by the server, each kept as a failing assertion in a
program of `tests/gaps/` (not in ctest). All three are fixed now and their assertions are ordinary tests:

- MP-UNIT-1 (488 for an offer without the MCPTT speech codec) and MP-UNIT-2 (the users of a group regroup notice
  stored): tests/test_mcptt_services.cpp `OfferWithoutSpeechCodecNotAcceptable`, `GroupRegroupNoticeUsersStored`.
- MP-UNIT-3 (TS 24.380 6.5.5.5.3 p1 6.: 'P: Releasing' at the non-controlling function's floor participant interface
  once the BYE of a client is decided, NonControllingRelay::release_step1): tests/test_floor_control.cpp
  `ParticipantReleasingState`.

No gap program is left (tests/gaps/ removed, 2026-12-20).

Observed outside the unit rows (no gap id, for the floor family to judge): in 'Releasing' (after `bye()`) the controlling
function still sends floor control messages to the leg (`send_notice`) and handles those it sends (`floor_packet`),
against TS 24.380 6.3.5.8.2 steps 1 and 3.
