// Binary reproduce map (what RC_PARAMS "reproduce=" carries after base64):
// rc::detail::deserialize into unordered_map<string, Reproduce>, re-serialize,
// then replay every entry against the properties (reproduceProperty / walkPath
// with the attacker's shrink path).
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <string>
#include <vector>

#include "common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  using Map = std::unordered_map<std::string, rc::detail::Reproduce>;
  Map m;
  try {
    rc::detail::deserialize(data, data + size, m);
  } catch (const rc::detail::SerializationException &) {
    return -1;
  }

  // serialize/deserialize must round trip.
  std::vector<uint8_t> out;
  rc::detail::serialize(m, std::back_inserter(out));
  Map m2;
  try {
    rc::detail::deserialize(out.begin(), out.end(), m2);
  } catch (const rc::detail::SerializationException &e) {
    fprintf(stderr, "re-deserialize failed: %s\n", e.what());
    abort();
  }
  if (m2 != m) {
    fprintf(stderr, "reproduce map round trip mismatch\n");
    abort();
  }

  // Replay each entry under every property id (checkProperty only replays the
  // entry whose key is the test id).
  static const char *ids[] = {"strings", "ints", "map"};
  rc::detail::TestParams params;
  params.maxSuccess = 5;
  params.maxSize = 50;
  size_t n = 0;
  for (auto &kv : m) {
    if (++n > 3) break;
    rc::detail::Reproduce r = kv.second;
    fuzzrc::clampReproduce(r);
    Map repro;
    for (const char *id : ids) repro[id] = r;
    fuzzrc::runProperties(params, repro, fuzzrc::printResult);
  }
  return 0;
}
