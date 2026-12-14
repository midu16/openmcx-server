//
// OpenMCS Licence Information : AGPL-3.0-or-later
//

// Tests of the reading of group documents (src/protocol/group_document.cpp; TS 24.481 clause 7.2): each NAME.xml of
// tests/group_documents is read as NAME.json, as the GMS reads it (TestSharedGroupDocuments of
// services/internal/common/group_reader_test.go), and the "bad-" ones are refused.

#include "mcx/group_document.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace {
//------------------------------------------------------------------------------
// Helper: the content of a file.
std::string read(const std::filesystem::path &path) {
  std::ifstream file(path);
  std::ostringstream out;
  out << file.rdbuf();
  return out.str();
}
} // namespace

//------------------------------------------------------------------------------
int main(int argc, char **argv) {
  int documents = 0, failed = 0;
  for (const auto &entry : std::filesystem::directory_iterator(argc > 1 ? argv[1] : "tests/group_documents")) {
    auto path = entry.path();
    if (path.extension() != ".xml") continue;
    ++documents;
    const bool bad = path.stem().string().starts_with("bad-");
    try {
      const auto group = mcx::parse_group_document(read(path));
      const auto expected = bad ? nlohmann::json{} : nlohmann::json::parse(read(path.replace_extension(".json")));
      if (group == expected) continue;
      std::cerr << path << ": read as " << group.dump() << "\ndifference: "
                << nlohmann::json::diff(expected, group).dump() << '\n';
      ++failed;
    } catch (const std::exception &error) {
      if (bad) continue;
      std::cerr << path << ": " << error.what() << '\n';
      ++failed;
    }
  }
  std::cout << documents << " group documents, " << failed << " failed\n";
  return documents == 0 || failed ? 1 : 0;
}
