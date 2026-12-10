// End to end: RC_PARAMS-style configuration string drives property search,
// shrinking and (via reproduce=) failure reproduction through
// rc::detail::checkTestable, then the result printers.
#include <cstdint>
#include <string>

#include "common.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const std::string s(reinterpret_cast<const char *>(data), size);
  rc::detail::Configuration c;
  try {
    c = rc::detail::configFromString(s);
  } catch (const rc::detail::ConfigurationException &) {
    return -1;
  }
  fuzzrc::clampParams(c.testParams);
  for (auto &kv : c.reproduce) fuzzrc::clampReproduce(kv.second);

  fuzzrc::runProperties(c.testParams, c.reproduce, fuzzrc::printResult);
  return 0;
}
