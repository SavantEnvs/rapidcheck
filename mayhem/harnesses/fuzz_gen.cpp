// Generators + shrinking: rc::gen::* produce a Shrinkable<T> from a Random
// and a size taken from the input; the input then picks a path through the
// shrink tree. Every value is rendered with rc::toString (Show.hpp).
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>
#include <rapidcheck.h>

namespace {

template <typename T> void exercise(const rc::Gen<T> &g, FuzzedDataProvider &p) {
  const rc::Random random(p.ConsumeIntegral<uint64_t>());
  const int size = p.ConsumeIntegralInRange<int>(0, 200);
  try {
    auto sh = g(random, size);
    (void)rc::toString(sh.value());
    for (int depth = 0; depth < 40 && p.remaining_bytes() > 0; depth++) {
      auto shrinks = sh.shrinks();
      const size_t k = p.ConsumeIntegralInRange<size_t>(0, 15);
      rc::Maybe<rc::Shrinkable<T>> pick;
      for (size_t i = 0; i <= k; i++) {
        auto next = shrinks.next();
        if (!next) break;
        pick = std::move(next);
      }
      if (!pick) break;
      sh = *pick;
      (void)rc::toString(sh.value());
    }
  } catch (const rc::GenerationFailure &) {
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  using namespace rc;
  FuzzedDataProvider p(data, size);
  switch (p.ConsumeIntegralInRange<int>(0, 21)) {
  case 0: exercise(gen::arbitrary<int>(), p); break;
  case 1: exercise(gen::arbitrary<int64_t>(), p); break;
  case 2: exercise(gen::arbitrary<double>(), p); break;
  case 3: exercise(gen::arbitrary<std::string>(), p); break;
  case 4: exercise(gen::arbitrary<std::wstring>(), p); break;
  case 5: exercise(gen::arbitrary<std::vector<std::string>>(), p); break;
  case 6: exercise(gen::arbitrary<std::map<int, std::string>>(), p); break;
  case 7: exercise(gen::arbitrary<std::set<uint16_t>>(), p); break;
  case 8: exercise(gen::arbitrary<std::tuple<char, bool, uint64_t, float>>(), p); break;
  case 9: exercise(gen::arbitrary<Maybe<std::pair<int, std::string>>>(), p); break;
  case 10: {
    const int a = p.ConsumeIntegral<int>(), b = p.ConsumeIntegral<int>();
    if (a < b) exercise(gen::inRange(a, b), p);
    break;
  }
  case 11: exercise(gen::nonEmpty(gen::arbitrary<std::vector<int8_t>>()), p); break;
  case 12: exercise(gen::suchThat(gen::arbitrary<int>(), [](int x) { return x % 2 == 0; }), p); break;
  case 13: exercise(gen::oneOf(gen::just(1), gen::inRange(10, 20), gen::positive<int>()), p); break;
  case 14: exercise(gen::weightedOneOf<int>({{1, gen::negative<int>()}, {3, gen::nonNegative<int>()}}), p); break;
  case 15: {
    const size_t n = p.ConsumeIntegralInRange<size_t>(0, 64);
    exercise(gen::container<std::vector<unsigned>>(n, gen::arbitrary<unsigned>()), p);
    break;
  }
  case 16: exercise(gen::unique<std::vector<int>>(gen::inRange(0, 100)), p); break;
  case 17: exercise(gen::uniqueBy<std::vector<std::string>>(gen::string<std::string>(), [](const std::string &s) { return s.size(); }), p); break;
  case 18: exercise(gen::mapcat(gen::inRange(0, 10), [](int n) { return gen::container<std::vector<char>>(n, gen::character<char>()); }), p); break;
  case 19: exercise(gen::tuple(gen::arbitrary<std::vector<bool>>(), gen::maybe(gen::arbitrary<long double>())), p); break;
  case 20: exercise(gen::exec([] { return *gen::inRange(0, 5) + *gen::arbitrary<int>(); }), p); break;
  default: {
    // Show.hpp string escaping on raw bytes.
    const std::string rest = p.ConsumeRemainingBytesAsString();
    (void)rc::toString(rest);
    (void)rc::toString(std::vector<std::string>{rest, rest});
    break;
  }
  }
  return 0;
}
