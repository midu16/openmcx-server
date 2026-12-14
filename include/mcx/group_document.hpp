//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// The group document as the MC service servers read it (src/protocol/group_document.cpp).
//
// Specifications: TS 24.481 V19.3.0 (Rel-19).

#pragma once

#include <nlohmann/json.hpp>
#include <string_view>

namespace mcx {
//------------------------------------------------------------------------------
// TS 24.481 clause 7.2: the settings of a group document, with the key names of a group of the site configuration
// (services/internal/common/config.go, Group); a setting the document does not give is absent, except "members",
// "protect_media" and "protect_floor". Throws for a document that cannot be read.
nlohmann::json parse_group_document(std::string_view xml);
} // namespace mcx
