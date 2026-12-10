// Seq<T> / Shrinkable<T> public operations driven by a byte-code program:
// build shrinkables and sequences, call next(), copy / move / assign them and
// read value() / shrinks() of whatever results, including moved-from objects.
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>
#include <rapidcheck.h>

using rc::Seq;
using rc::Shrinkable;
namespace seq = rc::seq;
namespace shrinkable = rc::shrinkable;

namespace {

const size_t kMax = 16;

Shrinkable<int> makeShrinkable(FuzzedDataProvider &p) {
  const int v = p.ConsumeIntegralInRange<int>(-1000, 1000);
  switch (p.ConsumeIntegralInRange<int>(0, 2)) {
  case 0: return shrinkable::just(v);
  case 1: return shrinkable::shrinkRecur(v, [](int x) { return rc::shrink::towards(x, 0); });
  default:
    return shrinkable::just(v, seq::just(shrinkable::just(v / 2), shrinkable::just(0)));
  }
}

template <typename T> T &pick(std::vector<T> &v, FuzzedDataProvider &p) {
  return v[p.ConsumeIntegralInRange<size_t>(0, v.size() - 1)];
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider p(data, size);
  std::vector<Seq<Shrinkable<int>>> seqs;
  std::vector<Shrinkable<int>> held;
  int64_t sink = 0;

  for (int step = 0; step < 256 && p.remaining_bytes() > 0; step++) {
    const int op = p.ConsumeIntegralInRange<int>(0, 17);
    try {
      switch (op) {
      case 0:
        if (held.size() < kMax) held.push_back(makeShrinkable(p));
        break;
      case 1:
        if (seqs.size() < kMax) {
          auto a = makeShrinkable(p), b = makeShrinkable(p);
          seqs.push_back(seq::just(std::move(a), std::move(b)));
        }
        break;
      case 2:
        if (seqs.size() < kMax) {
          std::vector<Shrinkable<int>> v;
          const size_t n = p.ConsumeIntegralInRange<size_t>(0, 5);
          for (size_t i = 0; i < n; i++) v.push_back(makeShrinkable(p));
          seqs.push_back(seq::fromContainer(std::move(v)));
        }
        break;
      case 3: // next()
        if (!seqs.empty()) {
          auto n = pick(seqs, p).next();
          if (n && held.size() < kMax) held.push_back(std::move(*n));
        }
        break;
      case 4: // copy-construct a Seq
        if (!seqs.empty() && seqs.size() < kMax) {
          Seq<Shrinkable<int>> c(pick(seqs, p));
          seqs.push_back(c);
        }
        break;
      case 5: // copy-assign a Seq
        if (!seqs.empty()) pick(seqs, p) = pick(seqs, p);
        break;
      case 6: // value()
        if (!held.empty()) sink += pick(held, p).value();
        break;
      case 7: // shrinks()
        if (!held.empty() && seqs.size() < kMax) seqs.push_back(pick(held, p).shrinks());
        break;
      case 8: // move a Shrinkable out, leaving a moved-from one behind
        if (!held.empty()) {
          Shrinkable<int> moved(std::move(pick(held, p)));
          if (held.size() < kMax) held.push_back(std::move(moved));
        }
        break;
      case 9: // copy-construct / copy-assign a Shrinkable
        if (!held.empty()) {
          Shrinkable<int> c(pick(held, p));
          pick(held, p) = c;
        }
        break;
      case 10: // map over a Seq
        if (!seqs.empty()) {
          auto &s = pick(seqs, p);
          s = seq::map(s, [](const Shrinkable<int> &x) {
            return shrinkable::map(x, [](int v) { return v + 1; });
          });
        }
        break;
      case 11: {
        if (seqs.empty()) break;
        auto &s = pick(seqs, p);
        const size_t n = p.ConsumeIntegralInRange<size_t>(0, 8);
        s = p.ConsumeBool() ? seq::take(n, s) : seq::drop(n, s);
        break;
      }
      case 12:
        if (seqs.size() >= 2) {
          auto &a = pick(seqs, p);
          a = seq::concat(a, pick(seqs, p));
        }
        break;
      case 13:
        if (!seqs.empty()) {
          auto &s = pick(seqs, p);
          const int m = p.ConsumeIntegralInRange<int>(1, 4);
          s = seq::filter(s, [m](const Shrinkable<int> &x) { return x.value() % m == 0; });
        }
        break;
      case 14:
        if (!held.empty()) {
          const int t = p.ConsumeIntegralInRange<int>(-1000, 1000);
          auto r = shrinkable::findLocalMin(pick(held, p), [t](int v) { return v >= t; });
          sink += r.first + static_cast<int64_t>(r.second);
        }
        break;
      case 15:
        if (!held.empty()) {
          std::vector<size_t> path;
          const size_t n = p.ConsumeIntegralInRange<size_t>(0, 8);
          for (size_t i = 0; i < n; i++) path.push_back(p.ConsumeIntegralInRange<size_t>(0, 8));
          auto w = shrinkable::walkPath(pick(held, p), path);
          if (w && held.size() < kMax) held.push_back(*w);
        }
        break;
      case 16:
        if (!seqs.empty()) sink += static_cast<int64_t>(seq::length(seq::take(32, pick(seqs, p))));
        break;
      default:
        if (!held.empty()) {
          auto m = shrinkable::mapShrinks(pick(held, p), [](const Seq<Shrinkable<int>> &s) {
            return seq::concat(s, seq::just(shrinkable::just(0)));
          });
          if (held.size() < kMax) held.push_back(std::move(m));
        }
        break;
      }
    } catch (const std::runtime_error &) {
      // value()/shrinks() of a moved-from Shrinkable throw (documented).
    }
  }
  (void)sink;
  return 0;
}
