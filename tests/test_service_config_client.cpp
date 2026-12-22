//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The MC server as a client of its service configuration document (src/server/parts/service_config_client.hpp): the
// values it applies from the MCPTT, MCVideo and MCData documents, the Request-URI of its SUBSCRIBE, the NOTIFYs that
// name the document, and the CMS side's reading of that Request-URI (src/server/request_values.hpp).
//
// Specifications: TS 24.484 V19.6.0 (Rel-19), RFC 5875, RFC 3261.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "parts/service_config_client.hpp"
#include "request_values.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
using namespace mcx;

namespace {
//------------------------------------------------------------------------------
// Helper: a service configuration document of the namespace "<service>ServiceConfig" with the <on-network> content.
std::string document(const std::string &service, const std::string &on_network) {
  return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><service-configuration-info xmlns=\"urn:3gpp:ns:" + service +
         "ServiceConfig:1.0\"><service-configuration-params domain=\"example.org\"><on-network>" + on_network +
         "</on-network></service-configuration-params></service-configuration-info>";
}

//------------------------------------------------------------------------------
// Helper: the three resource priority elements.
std::string priorities(const std::string &emergency = "15", const std::string &normal = "0") {
  const auto one = [](const char *name, const std::string &level) {
    return std::string("<") + name + "><resource-priority-namespace>mcpttp</resource-priority-namespace>" +
           "<resource-priority-priority>" + level + "</resource-priority-priority></" + name + ">";
  };
  return one("emergency-resource-priority", emergency) + one("imminent-peril-resource-priority", "10") +
         one("normal-resource-priority", normal);
}

//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.1 with TS 24.379 clauses 6.6.2.3.2 and 6.6.3.3.2: the MCPTT document as the CMS writes it
// (services/internal/common/service_config.go): the Resource-Priority values, the protection flags (an absent one
// enabled), and the floor control values in milliseconds.
void McpttDocumentValues() {
  const auto xml = document(
      "mcptt", "<transmit-time><time-limit>PT45S</time-limit></transmit-time><floor-control-queue><depth>4</depth>"
               "</floor-control-queue><fc-timers-counters><T1-end-of-rtp-media>PT4S</T1-end-of-rtp-media>"
               "<T3-stop-talking-grace>PT1M2.5S</T3-stop-talking-grace><T20-floor-granted>PT0.25S</T20-floor-granted>"
               "<C20-floor-granted>5</C20-floor-granted></fc-timers-counters><signalling-protection>"
               "<confidentiality-protection>false</confidentiality-protection></signalling-protection>"
               "<protection-between-mcptt-servers><allow-floor-control-protection>0</allow-floor-control-protection>"
               "</protection-between-mcptt-servers>" +
                   priorities("14", "2") +
                   "<anyExt><max-simultaneous-authorizations>1</max-simultaneous-authorizations>"
                   "<max-immediate-forwardings>3</max-immediate-forwardings></anyExt>");
  const auto values = service_config_values(xml, mcptt_service);
  assert(values.at("resource_priority").at("emergency") == "mcpttp.14");
  assert(values.at("resource_priority").at("imminent") == "mcpttp.10");
  assert(values.at("resource_priority").at("imminent_peril") == "mcpttp.10");
  assert(values.at("resource_priority").at("normal") == "mcpttp.2");
  assert(values.at("signalling_protection").at("confidentiality") == false);
  assert(values.at("signalling_protection").at("integrity") == true);
  assert(values.at("protection_between_servers").at("allow_signalling") == true);
  assert(values.at("protection_between_servers").at("allow_floor_control") == false);
  assert(values.at("transmit_time_limit_ms") == 45000);
  assert(values.at("floor_queue") == true && values.at("floor_queue_depth") == 4);
  const auto &timers = values.at("fc_timers_counters");
  assert(timers.at("t1") == 4000 && timers.at("t3") == 62500 && timers.at("t20") == 250 && timers.at("c20") == 5);
  assert(!timers.contains("t8"));
  assert(values.at("max_immediate_forwardings") == 3);

  // Without the optional elements: T2 30 s, no queue, one immediate forwarding.
  const auto bare = service_config_values(
      document("mcptt", "<fc-timers-counters/>" + priorities() + "<anyExt/>"), mcptt_service);
  assert(bare.at("transmit_time_limit_ms") == 30000 && bare.at("floor_queue") == false);
  assert(bare.at("max_immediate_forwardings") == 1);
  assert(bare.at("signalling_protection").at("confidentiality") == true);
}

//------------------------------------------------------------------------------
// TS 24.484 clauses 9.4.2.1 and 10.4.2.1: the MCVideo document's transmission control protection; the MCData
// document's resource priorities in the <anyExt> and its file availability (no <max-file-availability>: no limit).
void VideoAndDataDocumentValues() {
  const auto video = service_config_values(
      document("mcvideo", "<protection-between-mcvideo-servers><allow-signalling-protection>false"
                          "</allow-signalling-protection><allow-transmission-control-protection>false"
                          "</allow-transmission-control-protection></protection-between-mcvideo-servers>" +
                              priorities()),
      mcvideo_service);
  assert(video.at("protection_between_servers").at("allow_signalling") == false);
  assert(video.at("protection_between_servers").at("allow_transmission_control") == false);
  assert(!video.contains("transmit_time_limit_ms"));

  const auto data = service_config_values(
      document("mcdata", "<file-availability><default-file-availability>90</default-file-availability>"
                         "</file-availability><anyExt>" +
                             priorities("13") + "</anyExt>"),
      mcdata_service);
  assert(data.at("resource_priority").at("emergency") == "mcpttp.13");
  assert(data.at("default_file_availability_s") == 90);
  assert(data.at("max_file_availability_s") == 4294967295ULL);
  assert(!data.at("protection_between_servers").contains("allow_floor_control"));
}

//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.7 items 1 to 6 of <on-network> and clause 9.4.2.7 item 18: the call settings a document has
// (private call hang time and duration, emergency time limits, ad hoc call limits, priority levels, MCVideo timers); one
// it does not have is absent, so that the server's own value stands, and an emergency time limit of zero is not set.
void CallSettings() {
  const auto settings = [](const std::string &xml, const ServiceProfile &svc) {
    return service_config_values(xml, svc).at("call_settings");
  };
  const auto mcptt = settings(
      document("mcptt",
               "<emergency-call><private-cancel-timeout>PT2M</private-cancel-timeout><group-time-limit>P1DT1H"
               "</group-time-limit></emergency-call><private-call><hang-time>PT20S</hang-time>"
               "<max-duration-with-floor-control>PT1H</max-duration-with-floor-control></private-call>"
               "<num-levels-priority-hierarchy>7</num-levels-priority-hierarchy><fc-timers-counters/>" +
                   priorities() +
                   "<anyExt><adhoc-group-call><allow-adhoc-group-call-support>true</allow-adhoc-group-call-support>"
                   "<max-no-participants>5</max-no-participants><hang-time>PT15S</hang-time><max-duration-of-call>PT30M"
                   "</max-duration-of-call></adhoc-group-call></anyExt>"),
      mcptt_service);
  assert((mcptt == Json{{"private_hang_ms", 20000},
                        {"private_max_ms", 3600000},
                        {"private_emergency_ms", 120000},
                        {"group_emergency_ms", 90000000},
                        {"adhoc_hang_ms", 15000},
                        {"adhoc_max_ms", 1800000},
                        {"priority_levels", 7}}));
  assert(settings(document("mcptt", "<fc-timers-counters/>" + priorities()), mcptt_service).empty());
  assert(settings(document("mcptt", "<emergency-call><group-time-limit>PT0S</group-time-limit></emergency-call>"
                                    "<fc-timers-counters/>" + priorities()), mcptt_service).empty());

  const auto video = settings(
      document("mcvideo", priorities() +
                              "<anyExt><tc-timers-counters-R14><T100-transmission-request>2</T100-transmission-request>"
                              "<private-call-hang-timer>PT25S</private-call-hang-timer><T2-transmission-idle>PT0S"
                              "</T2-transmission-idle><T3-transmission-revoke>PT2S</T3-transmission-revoke>"
                              "<T4-transmission-granted>PT0S</T4-transmission-granted><C4-transmission-granted>5"
                              "</C4-transmission-granted></tc-timers-counters-R14></anyExt>"),
      mcvideo_service);
  assert(video.at("private_hang_ms") == 25000 && video.size() == 2);
  assert((video.at("transmission_timers") == Json{{"t100", 2000}, {"t2", 0}, {"t3", 2000}, {"c4", 5}}));
}

//------------------------------------------------------------------------------
// TS 24.581 14.3.3 p1 2.a.iii.: the <num-levels-priority-hierarchy> of the MCVideo document, which the clause 9.4.2.3
// schema has only in <off-network>, bounds the "mc_priority" of the answer (call_settings priority_levels).
// TS 24.281 22.4.2.2 p2 5): whether ad hoc group calls are supported is the document's <allow-adhoc-group-call-support>
// (with <max-no-participants>) when it has <adhoc-group-call>; without it the server's own setting stands (no
// "adhoc_call").
void VideoLevelsAndAdhocSupport() {
  const auto xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><service-configuration-info xmlns=\"urn:3gpp:ns:"
                   "mcvideoServiceConfig:1.0\"><service-configuration-params domain=\"example.org\"><on-network>" +
                   priorities() +
                   "<anyExt><adhoc-group-call><allow-adhoc-group-call-support>false</allow-adhoc-group-call-support>"
                   "<max-no-participants>4</max-no-participants></adhoc-group-call></anyExt></on-network><off-network>"
                   "<num-levels-priority-hierarchy>6</num-levels-priority-hierarchy></off-network>"
                   "</service-configuration-params></service-configuration-info>";
  const auto values = service_config_values(xml, mcvideo_service);
  assert(values.at("call_settings").at("priority_levels") == 6);
  assert((values.at("adhoc_call") == Json{{"enabled", false}, {"max_participants", 4}}));
  const auto bare = service_config_values(document("mcvideo", priorities()), mcvideo_service);
  assert(!bare.contains("adhoc_call") && !bare.at("call_settings").contains("priority_levels"));
  // The MCPTT document: the element of <on-network> only (an <off-network> one is the off-network value).
  const auto supported = service_config_values(
      document("mcptt", "<fc-timers-counters/>" + priorities() +
                            "<anyExt><adhoc-group-call><allow-adhoc-group-call-support>true"
                            "</allow-adhoc-group-call-support><max-no-participants>9</max-no-participants>"
                            "</adhoc-group-call></anyExt>"),
      mcptt_service);
  assert((supported.at("adhoc_call") == Json{{"enabled", true}, {"max_participants", 9}}));
}

//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.7 p6 13), 21), 27) and 29) and clause 9.4.2.7 p6 18)i): the floor control server applies the
// <fc-timers-counters> of the MCPTT document and the T4 and C4 of the MCVideo document (TS 24.380 clauses 6.3.4.5.5,
// 6.3.4.4.9 and 6.3.4.3.4, TS 24.581 clause 11.1.3): document, values, arbitration options, then the arbitrator's timing.
void FloorTimersApplied() {
  const auto mcptt = service_config_values(
      document("mcptt", "<transmit-time><time-limit>PT1S</time-limit></transmit-time><floor-control-queue><depth>4"
                        "</depth></floor-control-queue><fc-timers-counters><T3-stop-talking-grace>PT0.5S"
                        "</T3-stop-talking-grace><T7-floor-idle>PT0.1S</T7-floor-idle><T20-floor-granted>PT0.1S"
                        "</T20-floor-granted><C7-floor-idle>2</C7-floor-idle><C20-floor-granted>2</C20-floor-granted>"
                        "</fc-timers-counters>" +
                            priorities()),
      mcptt_service);
  const auto options = floor_arbitrator_options("mcptt", Json::object(), mcptt);
  assert(options.revoke_grace_ms == 500 && options.grant_retry_ms == 100 && options.max_grant_transmissions == 2);
  assert(options.idle_retry_ms == 100 && options.max_idle_transmissions == 2);
  // T3 (8.4.2.7 p6 13)): the queued request is granted when the grace after the Floor Revoke ends.
  {
    FloorArbitrator floor({"a", "b"}, options);
    (void)floor.request("a", 0, 3);
    floor.media_received("a", 0);
    (void)floor.request("b", 10, 3, true);
    assert(floor.tick(1000)[0].kind == FloorNoticeKind::Revoke);
    assert(floor.tick(1499).empty());
    const auto granted = floor.tick(1500);
    assert(!granted.empty() && granted[0].kind == FloorNoticeKind::Granted && granted[0].recipient == "b");
    assert(floor.owner() == "b");
  }
  // T20 and C20 (8.4.2.7 p6 21) and 29)): the Floor Granted to a queued participant is sent twice, T20 apart.
  {
    FloorArbitrator floor({"a", "b"}, options);
    (void)floor.request("a", 0);
    (void)floor.request("b", 1, 3, true);
    (void)floor.release("a", 10);
    assert(floor.tick(109).empty());
    const auto again = floor.tick(110);
    assert(again.size() == 1 && again[0].kind == FloorNoticeKind::Granted);
    assert(floor.tick(210).empty() && floor.tick(310).empty());
  }
  // C7 (8.4.2.7 p6 27)): the Floor Idle is sent C7 times in all, T7 apart.
  {
    FloorArbitrator floor({"a", "b"}, options);
    floor.start_idle(0);
    assert(floor.tick(100).size() == 2);
    assert(floor.tick(200).empty() && floor.tick(300).empty());
  }
  // Without the timers: the defaults of TS 24.380 (T3 3 s, T20 1 s, C20 3, C7 10).
  const auto bare = floor_arbitrator_options(
      "mcptt", Json::object(),
      service_config_values(document("mcptt", "<fc-timers-counters/>" + priorities()), mcptt_service));
  assert(bare.revoke_grace_ms == 3000 && bare.grant_retry_ms == 1000 && bare.max_grant_transmissions == 3);
  assert(bare.max_idle_transmissions == 10);

  // MCVideo T4 and C4 (9.4.2.7 p6 18)i)): the Transmission Granted is sent C4 times, T4 apart.
  const auto video = service_config_values(
      document("mcvideo", priorities() +
                              "<anyExt><tc-timers-counters-R14><T4-transmission-granted>PT0.1S"
                              "</T4-transmission-granted><C4-transmission-granted>2</C4-transmission-granted>"
                              "</tc-timers-counters-R14></anyExt>"),
      mcvideo_service);
  const auto transmission = floor_arbitrator_options("mcvideo", Json{{"floor_queue", true}}, video);
  assert(transmission.grant_retry_ms == 100 && transmission.max_grant_transmissions == 2);
  {
    FloorArbitrator floor({"a", "b"}, transmission);
    (void)floor.request("a", 0);
    (void)floor.request("b", 1, 3, true);
    (void)floor.release("a", 10);
    assert(floor.tick(110).size() == 1 && floor.tick(210).empty());
  }
}

//------------------------------------------------------------------------------
// TS 24.484 clause 8.4.2.7 p6 18) to 20) and 28): the MBMS conversations take T15, T16, T17 and C17 from the
// <fc-timers-counters> of the MCPTT document (TS 24.380 clause 10.2), and MCVideo T300, T301 and T303 from its
// <tc-timers-counters-R15> (clause 9.4.2.3); a new document gives new values, one without them the defaults.
void MbmsTimersApplied() {
  const auto mcptt = [](const std::string &c17) {
    return service_config_values(
        document("mcptt", "<fc-timers-counters><T15-conversation>PT10S</T15-conversation><T16-map-group-to-bearer>"
                          "PT0.25S</T16-map-group-to-bearer><T17-unmap-group-to-bearer>PT0.3S"
                          "</T17-unmap-group-to-bearer><C17-unmap-group-to-bearer>" +
                              c17 + "</C17-unmap-group-to-bearer></fc-timers-counters>" + priorities()),
        mcptt_service);
  };
  const auto timers = mbms_timers("mcptt", mcptt("5"));
  assert(timers.t15 == 10000 && timers.t16 == 250 && timers.t17 == 300 && timers.c17 == 5);
  // A changed document: the new C17 (the server reads the timers from its current values, McServer::mbms_timers).
  assert(mbms_timers("mcptt", mcptt("1")).c17 == 1);
  // Without the elements, or zero: the defaults of TS 24.380 (T15 30 s, T16 500 ms, T17 200 ms, C17 3).
  const auto bare = mbms_timers(
      "mcptt", service_config_values(document("mcptt", "<fc-timers-counters/>" + priorities()), mcptt_service));
  assert(bare.t15 == 30000 && bare.t16 == 500 && bare.t17 == 200 && bare.c17 == 3);
  assert(mbms_timers("mcptt", mcptt("0")).c17 == 3);
  assert(mbms_timers("mcptt", Json::object()).c17 == 3);
  const auto video = mbms_timers(
      "mcvideo",
      service_config_values(document("mcvideo", priorities() +
                                                    "<anyExt><tc-timers-counters-R15><T300-transmission>PT20S"
                                                    "</T300-transmission><T301-map-group-to-bearer>PT0.4S"
                                                    "</T301-map-group-to-bearer><T303-unmap-group-to-bearer>PT0.1S"
                                                    "</T303-unmap-group-to-bearer></tc-timers-counters-R15></anyExt>"),
                            mcvideo_service));
  assert(video.t15 == 20000 && video.t16 == 400 && video.t17 == 100 && video.c17 == 3);
  // The MCVideo document's values are not the MCPTT ones: an MCPTT document leaves MCVideo at the defaults.
  assert(mbms_timers("mcvideo", mcptt("5")).c17 == 3 && mbms_timers("mcvideo", mcptt("5")).t15 == 30000);
}

//------------------------------------------------------------------------------
// TS 24.484 clauses 8.4.2.1, 9.4.2.1 and 10.4.2.1: <on-network> is optional, and so is the <anyExt> with the MCData
// resource priorities: such a document is read, with the default values and no resource priorities.
void DocumentsWithoutOptionalParts() {
  for (const auto *svc : {&mcptt_service, &mcvideo_service, &mcdata_service}) {
    const std::string name(svc->name);
    const auto values = service_config_values("<service-configuration-info xmlns=\"urn:3gpp:ns:" + name +
                                                  "ServiceConfig:1.0\"><service-configuration-params domain=\"x\">"
                                                  "<common/></service-configuration-params></service-configuration-info>",
                                              *svc);
    assert(values.at("resource_priority").is_object() && values.at("resource_priority").empty());
    assert(values.at("signalling_protection").at("confidentiality") == true);
    assert(values.at("signalling_protection").at("integrity") == true);
    assert(values.at("protection_between_servers").at("allow_signalling") == true);
    assert(!values.contains("default_file_availability_s"));
    if (name == "mcptt") {
      assert(values.at("transmit_time_limit_ms") == 30000 && values.at("floor_queue") == false);
      assert(values.at("fc_timers_counters").empty() && values.at("max_immediate_forwardings") == 1);
    }
  }
  const auto data = service_config_values(
      document("mcdata", "<file-availability><default-file-availability>90</default-file-availability>"
                         "</file-availability>"),
      mcdata_service);
  assert(data.at("resource_priority").empty() && data.at("default_file_availability_s") == 90);
}

//------------------------------------------------------------------------------
// Helper: whether reading the document fails.
bool refused(const std::string &xml, const ServiceProfile &svc) {
  try {
    (void)service_config_values(xml, svc);
  } catch (const std::exception &) {
    return true;
  }
  return false;
}

//------------------------------------------------------------------------------
// A document of another service, an invalid duration and an invalid priority are not applied.
void InvalidDocumentsRefused() {
  const auto video = document("mcvideo", priorities());
  assert(refused(video, mcptt_service) && refused(video, mcdata_service));
  assert(refused(document("mcptt", "<fc-timers-counters/>" + priorities()), mcvideo_service));
  for (const char *duration : {"4S", "PT", "PTS", "PT4", "PT1S2M", "PT1.5M", "PT0.0001S", "P", "P1M", "P1Y", "PT1H1H", "P1DT", "P1H",
                               "-PT1S"})
    assert(refused(document("mcptt", std::string("<fc-timers-counters><T1-end-of-rtp-media>") + duration +
                                         "</T1-end-of-rtp-media></fc-timers-counters>" + priorities()),
                   mcptt_service));
  assert(refused(document("mcptt", "<fc-timers-counters/>" + priorities("16")), mcptt_service));
  assert(refused("<not-xml", mcptt_service));
}

//------------------------------------------------------------------------------
// TS 24.484 clause 6.3.13.2.3 a): the CMS PSI with the "auid" parameter; clause 6.3.13.3.2.4 b): the CMS reads the
// parameter and the base URI back, also among other parameters.
void SubscriptionRequestUri() {
  const auto uri = service_config_subscription_uri("sip:mcptt@example.org", mcvideo_service);
  assert(uri == "sip:mcptt@example.org;auid=org.3gpp.mcvideo.service-config");
  assert(request_uri_auid(uri) == "org.3gpp.mcvideo.service-config");
  assert(request_uri_base(uri) == "sip:mcptt@example.org");
  assert(request_uri_auid("sip:mcptt@example.org;transport=tls;auid=org.3gpp.mcdata.service-config?x=y") ==
         "org.3gpp.mcdata.service-config");
  assert(!request_uri_auid("sip:mcptt@example.org"));
  assert(!request_uri_auid("sip:mcptt@example.org;auid="));
  assert(!request_uri_auid("sip:mcptt@example.org;auid=%zz"));
  assert(!request_uri_auid("sip:mcptt@example.org;xauid=org.3gpp.mcptt.service-config"));
  assert(request_uri_base("sip:mcptt@example.org?a=b") == "sip:mcptt@example.org");
  assert(service_config_auid(mcdata_service) == "org.3gpp.mcdata.service-config");
  // Clause 6.3.13.2.3 p3 a): the CMS's Contact in that dialog, the re-SUBSCRIBE's Request-URI, is the same URI.
  assert(config_subscription_contact("sip:mcptt@example.org", "org.3gpp.mcvideo.service-config") == uri);
  assert(config_subscription_contact("sip:mcptt@example.org;transport=tls", "org.3gpp.mcdata.service-config") ==
         service_config_subscription_uri("sip:mcptt@example.org", mcdata_service));
}

//------------------------------------------------------------------------------
// RFC 5875 section 4.1 as the MCPTT server's notifier writes it (src/server/configuration.cpp): a <document> whose
// "sel" is the service's document in the global tree names it; another service's or a user's document does not.
void NotifyNamesTheDocument() {
  const auto diff = [](const std::string &documents) {
    return "<?xml version=\"1.0\" encoding=\"UTF-8\"?><xcap-diff xmlns=\"urn:ietf:params:xml:ns:xcap-diff\" "
           "xcap-root=\"https://cms:8443/xcap-root/\">" +
           documents + "</xcap-diff>";
  };
  assert(xcap_diff_names_service_config(
      diff("<document sel=\"org.3gpp.mcvideo.service-config/global/mcvideo-service-config.xml\" new-etag=\"a\"/>"),
      mcvideo_service));
  assert(xcap_diff_names_service_config(
      diff("<document new-etag=\"b\" sel=\"/org.3gpp.mcptt.service-config/global/service%2Dconfig.xml\"/>"),
      mcptt_service));
  assert(!xcap_diff_names_service_config(
      diff("<document sel=\"org.3gpp.mcptt.service-config/global/service-config.xml\"/>"), mcvideo_service));
  assert(!xcap_diff_names_service_config(
      diff("<document sel=\"org.3gpp.mcdata.user-profile/users/sip:a@x/service-config.xml\"/>"), mcdata_service));
  assert(!xcap_diff_names_service_config(
      diff("<document sel=\"xorg.3gpp.mcdata.service-config/global/mcdata-service-config.xml\"/>"), mcdata_service));
  assert(!xcap_diff_names_service_config(diff(""), mcdata_service));
}

//------------------------------------------------------------------------------
// TS 24.484 clauses 8.2.2.3 and 8.2.2.7: the limits, group priorities and IP version of an MCPTT UE configuration
// document; an absent element is no setting, and another root, a limit of 0 or a group without a priority is refused.
void UeConfigurationDocument() {
  const auto with = [](const std::string &content) {
    return "<mcptt-UE-configuration xmlns=\"urn:3gpp:mcptt:mcpttUEConfig:1.0\" domain=\"mcx.test\">" + content +
           "</mcptt-UE-configuration>";
  };
  const auto group_call = [&](const std::string &limit, const std::string &priority) {
    return with("<common><private-call><Max-Simul-Call-N10>4</Max-Simul-Call-N10></private-call><MCPTT-Group-Call>"
                "<Max-Simul-Call-N4>3</Max-Simul-Call-N4><Max-Simul-Trans-N5>" +
                limit + "</Max-Simul-Trans-N5><Prioritized-MCPTT-Group><MCPTT-Group-Priority><MCPTT-Group-ID>" +
                "sip:a@mcx.test</MCPTT-Group-ID>" + priority + "</MCPTT-Group-Priority></Prioritized-MCPTT-Group>" +
                "</MCPTT-Group-Call></common><on-network><IPv6Preferred>1</IPv6Preferred></on-network>");
  };
  const std::string priority = "<group-priority-hierarchy>7</group-priority-hierarchy>";
  const auto read = mcx::parse_ue_configuration(group_call("2", priority));
  assert(read.max_private_calls == 4u && read.max_group_calls == 3u && read.max_transmissions == 2u);
  assert(read.group_priorities.at("sip:a@mcx.test") == 7 && read.ipv6_preferred);
  const auto empty = mcx::parse_ue_configuration(with(""));
  assert(!empty.max_transmissions && empty.group_priorities.empty() && !empty.ipv6_preferred);
  for (const auto &bad : {group_call("0", priority), group_call("2", ""), std::string("<mcptt-UE-configuration/>")}) {
    bool refused = false;
    try {
      (void)mcx::parse_ue_configuration(bad);
    } catch (const std::exception &) {
      refused = true;
    }
    assert(refused);
  }
}

//------------------------------------------------------------------------------
// TS 24.484 clauses 9.2.2.3, 9.2.2.7, 10.2.2.3 and 10.2.2.7: the limits, group priorities and IP version of the MCVideo
// and MCData UE configuration documents.
void ServiceUeConfigurationDocuments() {
  const auto priority = [](const std::string &name, const std::string &value) {
    return "<" + name + "-Group-Priority><" + name + "-Group-ID>sip:a@mcx.test</" + name +
           "-Group-ID><group-priority-hierarchy>" + value + "</group-priority-hierarchy></" + name + "-Group-Priority>";
  };
  const auto video = [&](const std::string &limit) {
    return "<mcvideo-UE-configuration xmlns=\"urn:3gpp:mcvideo:mcvideoUEConfig:1.0\" domain=\"mcx.test\"><common>"
           "<MCVIDEO-Private-Call><Max-Simul-Call-Nc10>2</Max-Simul-Call-Nc10></MCVIDEO-Private-Call>"
           "<MCVIDEO-Group-Call><Max-Simul-Call-Nc4>3</Max-Simul-Call-Nc4><Max-Simul-Trans-Nc5>" +
           limit + "</Max-Simul-Trans-Nc5><Prioritized-MCVIDEO-Group>" + priority("MCVIDEO", "7") +
           "</Prioritized-MCVIDEO-Group></MCVIDEO-Group-Call></common><on-network><IPv6Preferred>true</IPv6Preferred>"
           "<Relay-Service>false</Relay-Service></on-network><anyExt/></mcvideo-UE-configuration>";
  };
  const auto read = mcx::parse_service_ue_configuration(video("5"));
  assert(read.service == "mcvideo" && read.limits.at("Max-Simul-Call-Nc10") == 2 && read.ipv6_preferred);
  assert(read.limits.at("Max-Simul-Call-Nc4") == 3 && read.limits.at("Max-Simul-Trans-Nc5") == 5);
  assert(read.priorities.at("Prioritized-MCVIDEO-Group").at("sip:a@mcx.test") == 7);
  const auto data = mcx::parse_service_ue_configuration(
      "<mcdata-UE-configuration xmlns=\"urn:3gpp:mcdata:mcdataUEConfig:1.0\" domain=\"mcx.test\"><common>"
      "<short-data-service><Max-Simul-SDS-Txns-Nc4>4</Max-Simul-SDS-Txns-Nc4><SDS-Presentation-Priority>" +
      priority("MCData", "255") + "</SDS-Presentation-Priority></short-data-service></common><on-network>"
      "<IPv6Preferred>false</IPv6Preferred></on-network></mcdata-UE-configuration>");
  assert(data.service == "mcdata" && data.limits.at("Max-Simul-SDS-Txns-Nc4") == 4 && !data.ipv6_preferred);
  assert(data.priorities.at("SDS-Presentation-Priority").at("sip:a@mcx.test") == 255);
  for (const auto &bad : {video("0"), video("x"), std::string("<mcptt-UE-configuration/>")}) {
    bool refused = false;
    try {
      (void)mcx::parse_service_ue_configuration(bad);
    } catch (const std::exception &) {
      refused = true;
    }
    assert(refused);
  }
}
} // namespace

//------------------------------------------------------------------------------
int main() {
  ServiceUeConfigurationDocuments();
  McpttDocumentValues();
  VideoAndDataDocumentValues();
  CallSettings();
  VideoLevelsAndAdhocSupport();
  FloorTimersApplied();
  MbmsTimersApplied();
  UeConfigurationDocument();
  DocumentsWithoutOptionalParts();
  InvalidDocumentsRefused();
  SubscriptionRequestUri();
  NotifyNamesTheDocument();
  std::cout << "service configuration client tests passed\n";
  return 0;
}
