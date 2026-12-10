// RC_PARAMS configuration string -> rc::detail::configFromString (map parser,
// integer parsing, base64, compact deserialization of the reproduce map), then
// the configToString / configToMinimalString round trip.
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <string>

#include <rapidcheck.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const std::string s(reinterpret_cast<const char *>(data), size);
  rc::detail::Configuration c;
  try {
    c = rc::detail::configFromString(s);
  } catch (const rc::detail::ConfigurationException &) {
    return -1;
  }
  const std::string full = rc::detail::configToString(c);
  const std::string minimal = rc::detail::configToMinimalString(c);
  try {
    // configToString is documented to produce a string configFromString parses
    // back to the same Configuration; a mismatch is a serializer bug.
    if (rc::detail::configFromString(full) != c ||
        rc::detail::configFromString(minimal) != c) {
      fprintf(stderr, "config round trip mismatch: %s\n", full.c_str());
      abort();
    }
  } catch (const rc::detail::ConfigurationException &e) {
    fprintf(stderr, "re-parse of configToString output failed: %s\n", e.what());
    abort();
  }
  return 0;
}
