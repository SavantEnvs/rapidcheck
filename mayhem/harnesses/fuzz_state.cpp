// State-machine testing: rc::state::check over a key/value model with
// Put/Get/Del commands. The input sets the seed, the size limits and a
// capacity bug in the system under test, so command-sequence generation,
// precondition filtering and command-sequence shrinking all run.
#include <cstdint>
#include <map>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>
#include <rapidcheck.h>
#include <rapidcheck/state.h>

#include "common.h"

namespace {

using Model = std::map<std::string, int>;

struct Store {
  size_t cap;
  std::map<std::string, int> data;
  void put(const std::string &k, int v) {
    if (data.size() >= cap && !data.count(k)) data.erase(data.begin());
    data[k] = v;
  }
};

using Cmd = rc::state::Command<Model, Store>;

std::string key() { return *rc::gen::element<std::string>("a", "b", "c", "d", "e", "f"); }

struct Put : Cmd {
  std::string k = key();
  int v = *rc::gen::arbitrary<int>();
  void apply(Model &m) const override { m[k] = v; }
  void run(const Model &, Store &s) const override { s.put(k, v); }
  void show(std::ostream &os) const override { os << "Put(" << k << "," << v << ")"; }
};

struct Get : Cmd {
  std::string k = key();
  void checkPreconditions(const Model &m) const override { RC_PRE(m.count(k) > 0u); }
  void run(const Model &m, Store &s) const override {
    RC_ASSERT(s.data.count(k) > 0u);
    RC_ASSERT(s.data.at(k) == m.at(k));
  }
};

struct Del : Cmd {
  std::string k = key();
  void checkPreconditions(const Model &m) const override { RC_PRE(m.count(k) > 0u); }
  void apply(Model &m) const override { m.erase(k); }
  void run(const Model &, Store &s) const override { s.data.erase(k); }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider p(data, size);
  rc::detail::TestParams params;
  params.seed = p.ConsumeIntegral<uint64_t>();
  params.maxSuccess = p.ConsumeIntegralInRange<int>(1, 20);
  params.maxSize = p.ConsumeIntegralInRange<int>(0, 60);
  params.disableShrinking = p.ConsumeBool();
  const size_t cap = p.ConsumeIntegralInRange<size_t>(1, 10);

  fuzzrc::NullListener listener;
  rc::detail::TestMetadata md;
  md.id = "store";
  const auto result = rc::detail::checkTestable(
      [cap] {
        Store sut{cap, {}};
        rc::state::check(Model(), sut,
                         rc::state::gen::execOneOfWithArgs<Put, Get, Del>());
      },
      md, params, listener);
  fuzzrc::printResult(result);
  return 0;
}
