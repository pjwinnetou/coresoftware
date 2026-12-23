// InttStrobeRepairRaw: INTT raw-hit repair (steps 1, 2, 3 of InttStrobeRepair.h) inside the decoder.
// intt_pool::intt_decode calls Process once per decode call with the words of the 14 half-ladders
// (FELIX channels) of one server. The repair keeps the words it cannot finish yet and gives back
// only whole strobes that are ready.
//
// Order of work for each half-ladder and strobe S:
//   step 1  when the half-ladder has 2 hit words after S (or has sent no hit word for m_wait strobes):
//           busy channels, repeated FPHX_BCO counts, pairs -> state, repeated first word, step 1.
//           S is complete when the next strobe with hit words of the half-ladder is done (state -1
//           puts the first word of that strobe into S).
//   step 2  for a strobe BCO b, when b is complete on all half-ladders of the server.
//           Counts of other half-ladders: the 13 others of the same server.
//   step 3  and release of strobe c when step 2 is done for c + 120.
// Start of the job: the first m_learn strobes of the server are held. They find the first state of
// each half-ladder (as the 50-event learning pass of InttRepairReco), then they are repaired.
//
// Switch it on in a macro (one object serves all servers; the decoder is unchanged without it):
//   auto repair = std::make_shared<InttStrobeRepairRaw>();
//   for each server s:
//     auto *intt = new SingleInttPoolInput("INTT_" + std::to_string(s));
//     intt->SetRawRepair(repair);
//   ...
//   se->run(nevents);
//   repair->Print();  // counters
#ifndef FUN4ALLRAW_INTTSTROBEREPAIRRAW_H
#define FUN4ALLRAW_INTTSTROBEREPAIRRAW_H

#include "InttRawRepair.h"
#include "InttStrobeRepair.h"

#include <array>
#include <bitset>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

class InttStrobeRepairRaw : public InttRawRepair
{
 public:
  static const int NFEE = 14;

  InttStrobeRepairRaw() = default;
  ~InttStrobeRepairRaw() override;
  InttStrobeRepairRaw(const InttStrobeRepairRaw &) = delete;
  InttStrobeRepairRaw &operator=(const InttStrobeRepairRaw &) = delete;
  InttStrobeRepairRaw(InttStrobeRepairRaw &&) = delete;
  InttStrobeRepairRaw &operator=(InttStrobeRepairRaw &&) = delete;

  void Process(int packet_id, std::vector<unsigned int> *words, int nfee) override;

  void SetDoStep1(const bool b) { m_do_step1 = b; }
  void SetDoStep2(const bool b) { m_do_step2 = b; }
  void SetDoStep3(const bool b) { m_do_step3 = b; }
  void SetLearnStrobes(const int n) { m_learn = n; }
  void SetWaitStrobes(const int n) { m_wait = n; }
  void SetFallbackStrobes(const int n) { m_fallback = n; }  // 0: no fallback
  // for tests: the state of one half-ladder is fixed (packet 3001..3008, fee 0..13, state -1, 0, +1)
  void SetFixedState(const int packet, const int fee, const int state) { m_fixed[packet * 100 + fee] = state; }
  // for tests: write the words given to Process for one packet, for the first ncalls calls
  void SetDump(int packet, const std::string &file, int ncalls);

  void Print() const;
  void WriteText(const std::string &file) const;  // counters per half-ladder, and how long strobes are held
  // log of state changes, dropped first words and step 3 changes, one line each
  void SetLog(const std::string &file);

 private:
  struct Strobe
  {
    uint64_t bco{0};  // unwrapped 40-bit BCO
    uint32_t hdr{0};
    uint32_t bcow{0};
    uint32_t evc{0};
    std::vector<uint32_t> raw;  // hit words as read
    std::vector<uint32_t> w;    // hit words of this strobe after steps 1 and 2
    std::vector<char> hot;      // same size as w: busy channel, as known when the word was put in w
    bool s1{false};             // step 1 of its own words done
    bool complete{false};       // no step-1 hit can come into it any more
    bool made{false};           // made by step 2, not in the data
  };

  struct HalfLadder
  {
    std::vector<uint32_t> buf;  // words not parsed yet
    bool active{false};
    uint64_t last_bco{0};  // latest parsed strobe
    uint64_t last_raw{0};
    uint64_t wrap{0};
    std::deque<Strobe> q;  // parsed strobes not released, in BCO order

    bool have_prev{false};  // last hit word before the strobes not yet done (step 1, pairs)
    uint32_t prev_word{0};
    uint64_t prev_bco{0};

    inttrepair::StateTracker tracker;
    inttrepair::StateTracker m2;  // state finder from the first strobe, never reset (only counted)
    inttrepair::HotFinder hot;
    inttrepair::RepeatFinder repeat;
    inttrepair::RepeatedFphx rfphx;  // repeated FPHX_BCO for the pairs of step 1, counted at step 1
    bool rfphx_any{false};
    uint64_t rfphx_last{0};
    inttrepair::RepeatedFphx rel;  // step 3, counted at the release of each strobe
    bool rel_any{false};
    uint64_t rel_last{0};
    int first_state{9};
    int state{9};
    int logged_state{99};
    int logged_v{-2};
    int logged_all{-1};

    bool have_stay{false};  // step 2: words that stayed in the last strobe with hits
    uint64_t stay_bco{0};
    std::vector<uint32_t> stay;

    // counters
    long n_strobe{0};
    long n_empty{0};
    long n_endhdr{0};
    long n_skip{0};
    long n_done{0};          // strobes done by step 1
    long m2_strobe{-1};      // strobes done by step 1 when m2 first knew the state
    long m2_nonempty{-1};
    long n_done_nonempty{0};
    int m2_state{9};
    long n_in{0};
    long n_out{0};
    long n_retimed{0};
    long n_nopartner_start{0};
    long n_nopartner_wait{0};
    long n_lost{0};
    long n_moved{0};
    long n_restored{0};
    std::array<long, 5> n_rule{};
    long n_rm_value{0};
    long n_rm_all{0};
    long n_unknown{0};  // hit words done in state 9
    long n_fallback{0};
    long n_badbco{0};        // strobes with a BCO far from the server (bad header): words passed on unchanged
    long n_badbco_words{0};
    std::vector<uint32_t> bad_out;  // words of those strobes, put out at the next release
  };

  struct Server
  {
    std::array<HalfLadder, NFEE> hl;
    bool learned{false};
    std::set<uint64_t> learn_bcos;
    bool any_s2{false};
    uint64_t s2_done{0};
    // per strobe BCO: half-ladders with a word at each FPHX_BCO after step 1 (busy channels not counted)
    std::map<uint64_t, std::array<std::bitset<NFEE>, 128>> seen;
    uint64_t max_bco{0};
    long n_calls{0};
    std::map<long, long> lag;   // latest strobe of the most advanced half-ladder minus the least, in strobes, at the end of each call
    std::map<long, long> hold;  // strobes between the latest parsed strobe of the server and each released strobe
  };

  void process_words(int packet_id, std::vector<unsigned int> *words, int nfee);
  void parse(HalfLadder &h, uint64_t ref);
  void learn(Server &s) const;
  bool step1_ready(const Server &s, const HalfLadder &h, size_t k, std::vector<uint32_t> &after) const;
  void step1(int packet, int fee, Server &s, HalfLadder &h, size_t k, const std::vector<uint32_t> &after, bool timeout);
  uint64_t frontier(const Server &s, const HalfLadder &h) const;
  void step2(Server &s, uint64_t b);
  void release(Server &s, HalfLadder &h, uint64_t upto, std::vector<unsigned int> &out);
  Strobe *find(HalfLadder &h, uint64_t bco);
  Strobe &find_or_make(HalfLadder &h, uint64_t bco, const Strobe &like);

  bool m_do_step1{true};
  bool m_do_step2{true};
  bool m_do_step3{true};
  int m_learn{300};
  int m_wait{10};
  int m_fallback{40};
  std::map<int, int> m_fixed;
  std::map<int, Server> m_servers;

  std::ofstream m_log;
  int m_log_packet{0};
  int m_log_fee{0};
  int m_dump_packet{-1};
  int m_dump_calls{0};
  int m_dump_done{0};
  FILE *m_dump{nullptr};
};

#endif  // FUN4ALLRAW_INTTSTROBEREPAIRRAW_H
