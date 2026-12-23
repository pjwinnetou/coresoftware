#include "InttStrobeRepairRaw.h"

#include <algorithm>
#include <fstream>
#include <iostream>
#include <limits>

namespace
{
  constexpr uint32_t HEADER_MASK = 0xff00ffffU;
  constexpr uint32_t HEADER = 0xad00cadeU;
  constexpr uint32_t FOOTER = 0xcafeff80U;
  constexpr uint64_t BCO_MASK = (1ULL << 40U) - 1;
  // a strobe whose BCO is this far ahead of the latest strobe of the server, or this far behind the latest
  // strobe of its half-ladder, has a bad header (seen: BCO 0xfb00000001 in run 79516). It does not go into
  // the repair; its words are passed on unchanged.
  constexpr uint64_t BAD_JUMP = 1ULL << 24U;

  bool is_header(const uint32_t w) { return (w & HEADER_MASK) == HEADER; }

  // same as intt_pool::calcBCO
  uint64_t calc_bco(const uint32_t hdr, const uint32_t bcow)
  {
    uint64_t b = 0;
    b |= ((uint64_t) ((hdr >> 16U) & 0xffU)) << 32U;
    b |= ((uint64_t) (bcow & 0xffffU)) << 16U;
    b |= (bcow >> 16U) & 0xffffU;
    return b;
  }
  uint32_t make_hdr(const uint64_t bco) { return HEADER | (uint32_t) (((bco >> 32U) & 0xffU) << 16U); }
  uint32_t make_bcow(const uint64_t bco) { return (uint32_t) (((bco & 0xffffU) << 16U) | ((bco >> 16U) & 0xffffU)); }
}  // namespace

InttStrobeRepairRaw::~InttStrobeRepairRaw()
{
  if (m_dump)
  {
    fclose(m_dump);
  }
}

void InttStrobeRepairRaw::SetLog(const std::string &file)
{
  m_log.open(file);
}

void InttStrobeRepairRaw::SetDump(const int packet, const std::string &file, const int ncalls)
{
  m_dump_packet = packet;
  m_dump_calls = ncalls;
  m_dump = fopen(file.c_str(), "wb");
}

InttStrobeRepairRaw::Strobe *InttStrobeRepairRaw::find(HalfLadder &h, const uint64_t bco)
{
  // the strobes are in BCO order: the last strobe with this BCO
  auto it = std::upper_bound(h.q.begin(), h.q.end(), bco, [](const uint64_t b, const Strobe &s) { return b < s.bco; });
  if (it == h.q.begin())
  {
    return nullptr;
  }
  --it;
  return (it->bco == bco) ? &(*it) : nullptr;
}

InttStrobeRepairRaw::Strobe &InttStrobeRepairRaw::find_or_make(HalfLadder &h, const uint64_t bco, const Strobe &like)
{
  Strobe *st = find(h, bco);
  if (st)
  {
    return *st;
  }
  Strobe n;
  n.bco = bco;
  n.hdr = make_hdr(bco & BCO_MASK);
  n.bcow = make_bcow(bco & BCO_MASK);
  n.evc = like.evc;
  n.s1 = true;
  n.complete = true;
  n.made = true;
  auto it = std::lower_bound(h.q.begin(), h.q.end(), bco, [](const Strobe &s, const uint64_t b) { return s.bco < b; });
  return *h.q.insert(it, std::move(n));
}

// split the words of one half-ladder into strobes: header, BCO word, event counter word, hit words,
// footer (or the next header). Words outside a strobe are dropped, as the decoder drops them before
// the first header. ref: latest strobe BCO of the server before this call (0: none yet).
void InttStrobeRepairRaw::parse(HalfLadder &h, const uint64_t ref)
{
  const size_t n = h.buf.size();
  size_t i = 0;
  size_t keep_from = n;
  while (i < n)
  {
    if (!is_header(h.buf[i]))
    {
      h.n_skip++;
      i++;
      continue;
    }
    if (i + 3 > n)
    {
      keep_from = i;
      break;
    }
    size_t j = i + 3;
    while (j < n && h.buf[j] != FOOTER && !is_header(h.buf[j]))
    {
      j++;
    }
    if (j >= n)
    {
      keep_from = i;
      break;
    }
    Strobe st;
    st.hdr = h.buf[i];
    st.bcow = h.buf[i + 1];
    st.evc = h.buf[i + 2];
    const uint64_t raw = calc_bco(st.hdr, st.bcow);
    uint64_t wrap = h.wrap;
    if (h.active && raw < h.last_raw && h.last_raw - raw > (1ULL << 39U))
    {
      wrap += (1ULL << 40U);
    }
    const uint64_t bco = raw + wrap;
    const uint64_t r = std::max(ref, h.last_bco);
    if ((r > 0 && bco > r + BAD_JUMP) || (h.active && bco + BAD_JUMP < h.last_bco))
    {
      h.n_badbco++;
      h.n_badbco_words += (long) (j - i - 3);
      h.bad_out.insert(h.bad_out.end(), h.buf.begin() + (long) i, h.buf.begin() + (long) j);
      h.bad_out.push_back(FOOTER);
      if (m_log.is_open())
      {
        // B <packet> <fee> <bad strobe BCO> <hit words>
        m_log << "B " << m_log_packet << " " << m_log_fee << " " << (unsigned long long) raw << " " << (long) (j - i - 3) << "\n";
      }
      i = (h.buf[j] == FOOTER) ? j + 1 : j;
      continue;
    }
    h.wrap = wrap;
    h.last_raw = raw;
    st.bco = bco;
    st.raw.assign(h.buf.begin() + (long) i + 3, h.buf.begin() + (long) j);
    h.n_strobe++;
    h.n_empty += st.raw.empty();
    if (h.buf[j] == FOOTER)
    {
      i = j + 1;
    }
    else
    {
      h.n_endhdr++;
      i = j;
    }
    h.active = true;
    h.last_bco = std::max(h.last_bco, st.bco);
    h.q.push_back(std::move(st));
  }
  h.buf.erase(h.buf.begin(), h.buf.begin() + (long) std::min(keep_from, n));
}

// end of the start hold: the held strobes find the first state of each half-ladder, as the learning
// pass of InttRepairReco. The repeated FPHX_BCO of step 3 is counted on them too.
void InttStrobeRepairRaw::learn(Server &s) const
{
  // the first m_learn strobe BCOs of the server, so that the result does not depend on the size of the decode calls
  uint64_t cut = std::numeric_limits<uint64_t>::max();
  if (m_learn > 0 && (int) s.learn_bcos.size() >= m_learn)
  {
    auto it = s.learn_bcos.begin();
    std::advance(it, m_learn - 1);
    cut = *it;
  }
  for (auto &h : s.hl)
  {
    std::vector<uint32_t> all;
    for (const Strobe &st : h.q)
    {
      if (st.bco > cut)
      {
        break;
      }
      if (!st.raw.empty())
      {
        h.rfphx.add_strobe(st.raw);
        h.rfphx_any = true;
        h.rfphx_last = st.bco;
        h.rel.add_strobe(st.raw);
        h.rel_any = true;
        h.rel_last = st.bco;
      }
      all.insert(all.end(), st.raw.begin(), st.raw.end());
    }
    inttrepair::StateTracker t;
    for (const inttrepair::Pair &p : inttrepair::find_pairs(all, h.rfphx.value()))
    {
      t.add(p);
      if (h.first_state == 9 && t.known())
      {
        h.first_state = t.state();
      }
    }
    h.tracker = inttrepair::StateTracker();
    if (h.first_state != 9)
    {
      h.tracker.set_state(h.first_state);
    }
  }
  s.learned = true;
  s.learn_bcos.clear();
}

// strobe k can go through step 1 when the half-ladder has 2 hit words after it within m_wait strobes,
// or when the half-ladder is past m_wait strobes after it.
bool InttStrobeRepairRaw::step1_ready(const Server &s, const HalfLadder &h, const size_t k, std::vector<uint32_t> &after) const
{
  after.clear();
  const Strobe &st = h.q[k];
  if (st.raw.empty())
  {
    return true;
  }
  const uint64_t limit = st.bco + 120ULL * (uint64_t) m_wait;
  for (size_t i = k + 1; i < h.q.size() && after.size() < 2; i++)
  {
    if (h.q[i].bco > limit)
    {
      break;
    }
    for (const uint32_t w : h.q[i].raw)
    {
      if (after.size() < 2)
      {
        after.push_back(w);
      }
    }
  }
  if (after.size() == 2)
  {
    return true;
  }
  uint64_t pos = h.last_bco;
  const uint64_t fb = 120ULL * (uint64_t) m_fallback;
  if (m_fallback > 0 && s.max_bco > fb)
  {
    pos = std::max(pos, s.max_bco - fb);
  }
  return pos > limit;
}

void InttStrobeRepairRaw::step1(const int packet, const int fee, Server &s, HalfLadder &h, const size_t k, const std::vector<uint32_t> &after, const bool timeout)
{
  (void) s;
  Strobe &S = h.q[k];
  const size_t m = S.raw.size();
  h.n_done++;
  if (m == 0)
  {
    S.s1 = true;
    S.complete = true;
    return;
  }
  h.n_done_nonempty++;
  h.n_in += (long) m;

  // busy channels and repeated FPHX_BCO (step 3) are counted on the words before step 1
  for (const uint32_t w : S.raw)
  {
    h.hot.add(w);
  }
  if (!h.rfphx_any || S.bco > h.rfphx_last)
  {
    h.rfphx.add_strobe(S.raw);
    h.rfphx_any = true;
    h.rfphx_last = S.bco;
  }

  // pairs whose first word is in this strobe: the word before, the strobe, 2 words after
  std::vector<uint32_t> win;
  long off = 0;
  if (h.have_prev)
  {
    win.push_back(h.prev_word);
    off = 1;
  }
  win.insert(win.end(), S.raw.begin(), S.raw.end());
  win.insert(win.end(), after.begin(), after.end());
  for (const inttrepair::Pair &p : inttrepair::find_pairs(win, h.rfphx.value()))
  {
    if (p.word < off || p.word >= off + (long) m)
    {
      continue;
    }
    h.tracker.add(p);
    h.m2.add(p);
    if (h.m2_strobe < 0 && h.m2.known())
    {
      h.m2_strobe = h.n_done;
      h.m2_nonempty = h.n_done_nonempty;
      h.m2_state = h.m2.state();
    }
  }

  int state = h.tracker.known() ? h.tracker.state() : 9;
  const auto fx = m_fixed.find(packet * 100 + fee);
  if (fx != m_fixed.end())
  {
    state = fx->second;
  }
  h.state = state;
  if (state == 9)
  {
    h.n_unknown += (long) m;
  }
  if (m_log.is_open() && state != h.logged_state)
  {
    // S <packet> <fee> <strobe BCO> <state>: state from this strobe on
    m_log << "S " << packet << " " << fee << " " << (unsigned long long) (S.bco & BCO_MASK) << " " << state << "\n";
    h.logged_state = state;
  }

  // first word after a strobe change: repeated old chip/channel part
  bool lost0 = false;
  if (h.have_prev)
  {
    const uint32_t w0 = S.raw[0];
    const bool old = h.repeat.recent(w0) || (!after.empty() && ((after[0] ^ w0) & inttrepair::MASK_C) == 0);
    h.repeat.add(w0);
    lost0 = (state == -1 && h.repeat.repeated() && old);
  }

  Strobe *P = h.have_prev ? find(h, h.prev_bco) : nullptr;
  if (m_do_step1 && (state == 1 || state == -1))
  {
    for (size_t j = 0; j < m; j++)
    {
      if (state == 1)
      {
        uint32_t nxt = 0;
        if (j + 1 < m)
        {
          nxt = S.raw[j + 1];
        }
        else if (!after.empty())
        {
          nxt = after[0];
        }
        else
        {
          h.n_nopartner_wait++;
          continue;
        }
        const uint32_t x = (S.raw[j] & inttrepair::MASK_C) | (nxt & inttrepair::MASK_T);
        h.n_retimed += (inttrepair::fphx(x) != inttrepair::fphx(S.raw[j]));
        S.w.push_back(x);
        S.hot.push_back(h.hot.hot(x));
        continue;
      }
      // state -1
      if (j == 0 && lost0)
      {
        h.n_lost++;
        if (m_log.is_open())
        {
          // L <packet> <fee> <strobe BCO> <word>: first word dropped as a repeated old chip/channel part
          m_log << "L " << packet << " " << fee << " " << (unsigned long long) (S.bco & BCO_MASK) << " " << S.raw[0] << "\n";
        }
        continue;
      }
      if (j == 0)
      {
        if (!h.have_prev)
        {
          h.n_nopartner_start++;
          continue;
        }
        if (!P || P->complete)
        {
          h.n_nopartner_wait++;
          continue;
        }
        // belongs to the strobe of the word before
        P->w.push_back((S.raw[0] & inttrepair::MASK_C) | (h.prev_word & inttrepair::MASK_T));
        P->hot.push_back(h.hot.hot(S.raw[0]));
        h.n_retimed++;
        continue;
      }
      const uint32_t x = (S.raw[j] & inttrepair::MASK_C) | (S.raw[j - 1] & inttrepair::MASK_T);
      h.n_retimed += (inttrepair::fphx(x) != inttrepair::fphx(S.raw[j]));
      S.w.push_back(x);
      S.hot.push_back(h.hot.hot(x));
    }
  }
  else
  {
    for (const uint32_t x : S.raw)
    {
      S.w.push_back(x);
      S.hot.push_back(h.hot.hot(x));
    }
  }

  if (P)
  {
    P->complete = true;
  }
  h.prev_word = S.raw[m - 1];
  h.prev_bco = S.bco;
  h.have_prev = true;
  if (after.empty() && timeout)
  {
    // no hit word within m_wait strobes: the word stream starts again after this strobe
    S.complete = true;
    h.have_prev = false;
  }
  S.s1 = true;
}

// all strobes up to the returned BCO are complete after step 1
uint64_t InttStrobeRepairRaw::frontier(const Server &s, const HalfLadder &h) const
{
  for (const Strobe &st : h.q)
  {
    if (!st.complete)
    {
      return st.bco - 1;
    }
  }
  uint64_t pos = h.last_bco;
  const uint64_t fb = 120ULL * (uint64_t) m_fallback;
  if (m_fallback > 0 && s.max_bco > fb)
  {
    pos = std::max(pos, s.max_bco - fb);
  }
  return pos;
}

void InttStrobeRepairRaw::step2(Server &s, const uint64_t b)
{
  // half-ladders with a word at each FPHX_BCO in strobe b, after step 1 and before step 2
  bool any = false;
  std::array<std::bitset<NFEE>, 128> set{};
  for (int f = 0; f < NFEE; f++)
  {
    HalfLadder &h = s.hl[f];
    Strobe *st = find(h, b);
    if (st && !st->w.empty())
    {
      any = true;
      for (size_t k = 0; k < st->w.size(); k++)
      {
        if (!st->hot[k])
        {
          set[inttrepair::fphx(st->w[k])][f] = true;
        }
      }
    }
  }
  if (!any)
  {
    return;
  }
  s.seen[b] = set;
  const auto itp = (b >= 120) ? s.seen.find(b - 120) : s.seen.end();
  const bool have_p = (itp != s.seen.end());

  static const std::vector<uint32_t> none;
  for (int f = 0; f < NFEE; f++)
  {
    HalfLadder &h = s.hl[f];
    Strobe *st = find(h, b);
    if (!st || st->w.empty() || !m_do_step2)
    {
      continue;
    }
    inttrepair::Context ctx;
    if (have_p)
    {
      const auto &P = itp->second;
      for (int g = 0; g < 128; g++)
      {
        ctx.prev[g] = P[g].count();
        ctx.prev2[g] = (g > 0) ? (P[g] | P[g - 1]).count() : ctx.prev[g];
        ctx.cur[g] = set[g].count() - (set[g][f] ? 1 : 0);
      }
      ctx.valid = true;
    }
    const bool adjacent = h.have_stay && h.stay_bco + 120 == b;
    const std::vector<inttrepair::Moved> mv = inttrepair::step2(adjacent ? h.stay : none, st->w, ctx, st->hot);
    std::vector<uint32_t> stay;
    std::vector<char> stay_hot;
    std::vector<uint32_t> moved;
    std::vector<char> moved_hot;
    for (size_t k = 0; k < st->w.size(); k++)
    {
      if (mv[k].kind == inttrepair::STAYS || (b & BCO_MASK) < 120)
      {
        stay.push_back(st->w[k]);
        stay_hot.push_back(st->hot[k]);
        continue;
      }
      moved.push_back(mv[k].w);
      moved_hot.push_back(st->hot[k]);
      h.n_moved++;
      h.n_restored += (mv[k].kind == inttrepair::MOVED_RESTORED);
      h.n_rule[mv[k].rule]++;
    }
    h.stay = stay;
    h.stay_bco = b;
    h.have_stay = true;
    st->w = stay;
    st->hot = stay_hot;
    if (!moved.empty())
    {
      const Strobe like = *st;
      Strobe &pv = find_or_make(h, b - 120, like);
      pv.w.insert(pv.w.end(), moved.begin(), moved.end());
      pv.hot.insert(pv.hot.end(), moved_hot.begin(), moved_hot.end());
    }
  }
  // the counts of strobes older than b - 120 are not needed any more
  s.seen.erase(s.seen.begin(), s.seen.lower_bound(b >= 120 ? b - 120 : 0));
}

void InttStrobeRepairRaw::release(Server &s, HalfLadder &h, const uint64_t upto, std::vector<unsigned int> &out)
{
  if (!h.bad_out.empty())
  {
    out.insert(out.end(), h.bad_out.begin(), h.bad_out.end());
    h.bad_out.clear();
  }
  while (!h.q.empty())
  {
    Strobe &st = h.q.front();
    if (!st.complete || st.bco + 120 > upto)
    {
      break;
    }
    if (!st.raw.empty() && (!h.rel_any || st.bco > h.rel_last))
    {
      h.rel.add_strobe(st.raw);
      h.rel_any = true;
      h.rel_last = st.bco;
    }
    if (m_do_step3)
    {
      const int v = h.rel.value();
      if (v < 0 && m_log.is_open() && h.logged_v >= 0)
      {
        m_log << "R " << m_log_packet << " " << m_log_fee << " " << (unsigned long long) (st.bco & BCO_MASK) << " " << v << " " << 0 << "\n";
        h.logged_v = v;
        h.logged_all = 0;
      }
      if (v >= 0)
      {
        std::vector<uint32_t> others;
        for (const uint32_t x : st.w)
        {
          if (inttrepair::fphx(x) != v)
          {
            others.push_back(x);
          }
        }
        for (size_t j = 0; j + 1 < others.size(); j++)
        {
          if (inttrepair::neighbours(others[j], others[j + 1]))
          {
            h.rel.add_pair(inttrepair::fphx(others[j]) == inttrepair::fphx(others[j + 1]));
          }
        }
        const bool all = h.rel.remove_all();
        if (m_log.is_open() && (v != h.logged_v || (int) all != h.logged_all))
        {
          // R <packet> <fee> <strobe BCO> <repeated FPHX_BCO> <all removed>: from this strobe on
          m_log << "R " << m_log_packet << " " << m_log_fee << " " << (unsigned long long) (st.bco & BCO_MASK) << " " << v << " " << (int) all << "\n";
          h.logged_v = v;
          h.logged_all = all;
        }
        std::vector<uint32_t> keep;
        for (const uint32_t x : st.w)
        {
          if (all)
          {
            h.n_rm_all++;
          }
          else if (inttrepair::fphx(x) == v)
          {
            h.n_rm_value++;
          }
          else
          {
            keep.push_back(x);
          }
        }
        st.w = keep;
      }
    }
    out.push_back(st.hdr);
    out.push_back(st.bcow);
    out.push_back(st.evc);
    out.insert(out.end(), st.w.begin(), st.w.end());
    out.push_back(FOOTER);
    h.n_out += (long) st.w.size();
    s.hold[(long) ((s.max_bco - std::min(s.max_bco, st.bco)) / 120)]++;
    h.q.pop_front();
  }
}

void InttStrobeRepairRaw::Process(const int packet_id, std::vector<unsigned int> *words, const int nfee)
{
  process_words(packet_id, words, nfee);
  if (m_log.is_open())
  {
    m_log.flush();  // the log is complete also when a job ends without deleting the repair
  }
}

void InttStrobeRepairRaw::process_words(const int packet_id, std::vector<unsigned int> *words, const int nfee)
{
  Server &s = m_servers[packet_id];
  s.n_calls++;

  if (m_dump && packet_id == m_dump_packet && m_dump_done < m_dump_calls)
  {
    const int32_t nf = nfee;
    fwrite(&nf, sizeof(nf), 1, m_dump);
    for (int f = 0; f < nfee; f++)
    {
      const uint32_t nw = words[f].size();
      fwrite(&nw, sizeof(nw), 1, m_dump);
      if (nw)
      {
        fwrite(words[f].data(), sizeof(unsigned int), nw, m_dump);
      }
    }
    m_dump_done++;
  }

  const int nf = std::min(nfee, NFEE);
  for (int f = 0; f < nf; f++)
  {
    HalfLadder &h = s.hl[f];
    h.buf.insert(h.buf.end(), words[f].begin(), words[f].end());
    words[f].clear();
    const size_t before = h.q.size();
    m_log_packet = packet_id;
    m_log_fee = f;
    parse(h, s.max_bco);
    if (!s.learned)
    {
      for (size_t i = before; i < h.q.size(); i++)
      {
        s.learn_bcos.insert(h.q[i].bco);
      }
    }
    s.max_bco = std::max(s.max_bco, h.last_bco);
  }

  // how far apart the half-ladders are
  {
    uint64_t lo = std::numeric_limits<uint64_t>::max();
    uint64_t hi = 0;
    for (const auto &h : s.hl)
    {
      if (h.active)
      {
        lo = std::min(lo, h.last_bco);
        hi = std::max(hi, h.last_bco);
      }
    }
    if (hi > 0)
    {
      s.lag[(long) ((hi - lo) / 120)]++;
    }
  }

  if (!s.learned)
  {
    if (m_learn > 0 && (int) s.learn_bcos.size() < m_learn)
    {
      return;
    }
    learn(s);
  }

  // step 1
  for (int f = 0; f < nf; f++)
  {
    HalfLadder &h = s.hl[f];
    std::vector<uint32_t> after;
    for (size_t k = 0; k < h.q.size(); k++)
    {
      if (h.q[k].s1)
      {
        continue;
      }
      if (!step1_ready(s, h, k, after))
      {
        break;
      }
      const bool own = (after.size() == 2) || (h.last_bco > h.q[k].bco + 120ULL * (uint64_t) m_wait);
      if (!own && !h.q[k].raw.empty())
      {
        h.n_fallback++;
      }
      step1(packet_id, f, s, h, k, after, after.size() < 2);
    }
  }

  // step 2, for every strobe BCO that is complete on all half-ladders
  uint64_t F = std::numeric_limits<uint64_t>::max();
  bool any = false;
  for (const auto &h : s.hl)
  {
    if (h.active)
    {
      F = std::min(F, frontier(s, h));
      any = true;
    }
  }
  if (!any)
  {
    return;
  }
  std::set<uint64_t> todo;
  for (const auto &h : s.hl)
  {
    for (const Strobe &st : h.q)
    {
      if (st.bco <= F && (!s.any_s2 || st.bco > s.s2_done))
      {
        todo.insert(st.bco);
      }
    }
  }
  for (const uint64_t b : todo)
  {
    step2(s, b);
  }
  if (!s.any_s2 || F > s.s2_done)
  {
    s.s2_done = F;
    s.any_s2 = true;
  }

  // step 3 and release
  for (int f = 0; f < nf; f++)
  {
    m_log_packet = packet_id;
    m_log_fee = f;
    release(s, s.hl[f], s.s2_done, words[f]);
  }
}

void InttStrobeRepairRaw::Print() const
{
  long in = 0;
  long out = 0;
  long ret = 0;
  long nps = 0;
  long npw = 0;
  long lost = 0;
  long mov = 0;
  long res = 0;
  long rmv = 0;
  long rma = 0;
  long unk = 0;
  long fb = 0;
  long skip = 0;
  long endh = 0;
  long nstr = 0;
  long nemp = 0;
  long nbad = 0;
  long nbadw = 0;
  std::array<long, 5> rule{};
  int nstate[4] = {};
  int nfirst = 0;
  for (const auto &[packet, s] : m_servers)
  {
    for (const auto &h : s.hl)
    {
      in += h.n_in;
      out += h.n_out;
      ret += h.n_retimed;
      nps += h.n_nopartner_start;
      npw += h.n_nopartner_wait;
      lost += h.n_lost;
      mov += h.n_moved;
      res += h.n_restored;
      rmv += h.n_rm_value;
      rma += h.n_rm_all;
      unk += h.n_unknown;
      fb += h.n_fallback;
      nbad += h.n_badbco;
      nbadw += h.n_badbco_words;
      skip += h.n_skip;
      endh += h.n_endhdr;
      nstr += h.n_strobe;
      nemp += h.n_empty;
      for (int r = 0; r < 5; r++)
      {
        rule[r] += h.n_rule[r];
      }
      if (h.active)
      {
        nstate[h.state == 9 ? 3 : h.state + 1]++;
        nfirst += (h.first_state != 9);
      }
    }
  }
  std::cout << "InttStrobeRepairRaw: steps " << m_do_step1 << m_do_step2 << m_do_step3 << ", start hold " << m_learn << " strobes, wait " << m_wait << ", fallback " << m_fallback << std::endl;
  std::cout << "InttStrobeRepairRaw: strobes " << nstr << " (no hit word " << nemp << ", ended by a header " << endh << "), words outside a strobe " << skip << std::endl;
  std::cout << "InttStrobeRepairRaw: first state found for " << nfirst << " half-ladders; last state -1: " << nstate[0] << ", 0: " << nstate[1] << ", +1: " << nstate[2] << ", not known: " << nstate[3] << std::endl;
  std::cout << "InttStrobeRepairRaw: hit words in " << in << ", out " << out << ", in state not known " << unk << std::endl;
  std::cout << "InttStrobeRepairRaw: step 1 changed FPHX_BCO or strobe of " << ret << ", dropped without partner at the start " << nps << ", after the wait " << npw << ", repeated chip/channel part " << lost << std::endl;
  std::cout << "InttStrobeRepairRaw: step 2 moved " << mov << " (FPHX_BCO restored " << res << "), by rule 1-4: " << rule[1] << " " << rule[2] << " " << rule[3] << " " << rule[4] << std::endl;
  std::cout << "InttStrobeRepairRaw: step 3 removed " << rmv << " at a repeated FPHX_BCO and " << rma << " with all hits of their half-ladder" << std::endl;
  std::cout << "InttStrobeRepairRaw: strobes done with the fallback rule " << fb << std::endl;
  std::cout << "InttStrobeRepairRaw: strobes with a bad header BCO (passed on unchanged) " << nbad << ", their hit words " << nbadw << std::endl;
}

void InttStrobeRepairRaw::WriteText(const std::string &file) const
{
  std::ofstream o(file);
  o << "# packet fee strobes empty endhdr skip first_state last_state m2_strobe m2_nonempty m2_state in out retimed np_start np_wait lost moved restored r1 r2 r3 r4 rm_value rm_all unknown fallback badbco badbco_words\n";
  for (const auto &[packet, s] : m_servers)
  {
    for (int f = 0; f < NFEE; f++)
    {
      const auto &h = s.hl[f];
      o << packet << " " << f << " " << h.n_strobe << " " << h.n_empty << " " << h.n_endhdr << " " << h.n_skip << " " << h.first_state << " " << h.state << " "
        << h.m2_strobe << " " << h.m2_nonempty << " " << h.m2_state << " " << h.n_in << " " << h.n_out << " " << h.n_retimed << " " << h.n_nopartner_start << " "
        << h.n_nopartner_wait << " " << h.n_lost << " " << h.n_moved << " " << h.n_restored << " " << h.n_rule[1] << " " << h.n_rule[2] << " " << h.n_rule[3] << " "
        << h.n_rule[4] << " " << h.n_rm_value << " " << h.n_rm_all << " " << h.n_unknown << " " << h.n_fallback << " " << h.n_badbco << " "
        << h.n_badbco_words << "\n";
    }
  }
  for (const auto &[packet, s] : m_servers)
  {
    o << "# lag packet " << packet << " calls " << s.n_calls << ":";
    for (const auto &[k, v] : s.lag)
    {
      o << " " << k << ":" << v;
    }
    o << "\n# hold packet " << packet << ":";
    for (const auto &[k, v] : s.hold)
    {
      o << " " << k << ":" << v;
    }
    o << "\n";
  }
}
