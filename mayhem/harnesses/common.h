// Shared pieces for the rapidcheck harnesses.
#pragma once
#include <rapidcheck.h>

#include <sstream>
#include <string>
#include <unordered_map>

namespace fuzzrc {

// rc::detail::TestListener is abstract; the harnesses only care about results.
struct NullListener : rc::detail::TestListener {
  void onTestCaseFinished(const rc::detail::CaseDescription &) override {}
  void onShrinkTried(const rc::detail::CaseDescription &, bool) override {}
  void onTestFinished(const rc::detail::TestMetadata &,
                      const rc::detail::TestResult &) override {}
};

// Bound the work an input can ask for. maxSuccess/maxSize/maxDiscardRatio and
// Reproduce.size are plain ints up to INT_MAX; unbounded they only produce
// timeouts/OOM in the fuzzer, never a different code path.
inline void clampParams(rc::detail::TestParams &p) {
  auto clamp = [](int v, int mod) { return v < 0 ? -(v % mod) : v % mod; };
  p.maxSuccess = clamp(p.maxSuccess, 30);
  p.maxSize = clamp(p.maxSize, 60);
  p.maxDiscardRatio = clamp(p.maxDiscardRatio, 20);
}

inline void clampReproduce(rc::detail::Reproduce &r) {
  if (r.size < 0 || r.size > 100) r.size = static_cast<int>(
      static_cast<unsigned>(r.size) % 101u);
  if (r.shrinkPath.size() > 64) r.shrinkPath.resize(64);
  for (auto &i : r.shrinkPath) i %= 256;
}

// A handful of properties over different generator families. Some of them
// fail for some inputs so that shrinking and reproduction run.
template <typename F>
inline void runProperties(const rc::detail::TestParams &params,
                          const std::unordered_map<std::string,
                                                   rc::detail::Reproduce> &repro,
                          F &&onResult) {
  NullListener listener;
  rc::detail::TestMetadata md;

  md.id = "strings";
  onResult(rc::detail::checkTestable(
      [](const std::vector<std::string> &v, double x, int k) {
        RC_PRE(k != 7);
        RC_CLASSIFY(v.empty(), "empty");
        RC_TAG(k % 3);
        RC_ASSERT(v.size() < 6 || x < 1000.0);
      },
      md, params, listener, repro));

  md.id = "ints";
  onResult(rc::detail::checkTestable(
      []() {
        const auto n = *rc::gen::inRange(0, 50);
        const auto xs = *rc::gen::container<std::vector<int>>(
            n, rc::gen::arbitrary<int>());
        const auto m = *rc::gen::maybe(rc::gen::element<char>('a', 'b', 'c'));
        auto s = *rc::gen::unique<std::vector<unsigned>>(
            rc::gen::inRange<unsigned>(0, 1000));
        RC_ASSERT(xs.size() < 20 || !m || s.size() > 3);
      },
      md, params, listener, repro));

  md.id = "map";
  onResult(rc::detail::checkTestable(
      [](const std::map<std::string, std::pair<bool, uint64_t>> &m,
         const std::tuple<char, int16_t, float> &t) {
        RC_ASSERT(m.size() < 4 || std::get<0>(t) != 'x');
      },
      md, params, listener, repro));
}

inline void printResult(const rc::detail::TestResult &r) {
  std::ostringstream os;
  rc::detail::printResultMessage(r, os);
  os << r;
}

} // namespace fuzzrc
