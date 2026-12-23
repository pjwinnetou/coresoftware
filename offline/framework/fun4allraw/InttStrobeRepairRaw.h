// InttStrobeRepairRaw: repair of the raw INTT words of one server inside the decoder, with the
// steps 1, 2 and 3 of InttStrobeRepair.h. intt_pool gives it the words of the 14 half-ladders
// (FELIX channels) of its server before they are decoded. The repair keeps the words it cannot
// finish yet and gives back only whole strobes.
//
// Switch it on in a macro, for each input (it is off by default):
//   auto *intt = new SingleInttPoolInput("INTT_0");
//   intt->SetStrobeRepair(true);
//
// Order of work for each half-ladder and strobe:
//   step 1  when the half-ladder has 2 hit words after the strobe, or has sent none for WAIT_STROBES
//           strobes. The strobe is complete when the next strobe with hit words has done step 1:
//           in state -1 the first word of that strobe belongs to this one.
//   step 2  for all half-ladders together, when the strobe is complete on all of them. The other
//           half-ladders that step 2 looks at are the 13 others of the same server.
//   step 3  when step 2 is done for the next strobe. Then the strobe goes to the decoder.
// At the start the first LEARN_STROBES strobes are held. They give the first state of each half-ladder.
// At the end of the data Flush gives back the strobes that are still held.
#ifndef FUN4ALLRAW_INTTSTROBEREPAIRRAW_H
#define FUN4ALLRAW_INTTSTROBEREPAIRRAW_H

#include "InttStrobeRepair.h"

#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <vector>

class InttStrobeRepairRaw
{
 public:
  static constexpr int NFEE = 14;  // half-ladders of one server

  // words: NFEE vectors, words[fee] has the new words of half-ladder fee. On return it has only whole
  // strobes that are ready to decode (header, BCO word, event counter word, hit words, footer).
  void Process(std::vector<unsigned int> *words);
  // end of the data: words gets all strobes that are still held
  void Flush(std::vector<unsigned int> *words);

  // step 3 must be off for runs with only a few filled bunches (see InttStrobeRepair.h)
  void SetDoStep3(const bool b) { m_do_step3 = b; }

  void Print(const std::string &name) const;

 private:
  static constexpr uint64_t STROBE = 120;  // length of a strobe in BCOs
  static constexpr size_t LEARN_STROBES = 300;
  static constexpr uint64_t WAIT_STROBES = 10;
  // a half-ladder this many strobes behind the latest strobe of the server is not waited for
  static constexpr uint64_t MAX_LAG_STROBES = 40;

  struct Strobe
  {
    uint64_t bco{0};  // 40-bit BCO plus the rollovers
    uint32_t event_counter{0};
    std::vector<uint32_t> raw_words;  // hit words as read
    std::vector<uint32_t> words;      // hit words after steps 1 and 2
    std::vector<char> hot;            // for each of words: 1 for a busy channel
    bool learned{false};              // learn has counted its raw words for the repeated FPHX_BCO
    bool step1_done{false};
    bool complete{false};  // step 1 of the next strobe cannot add a word any more
  };

  struct HalfLadder
  {
    std::vector<uint32_t> buffer;       // words of a strobe that is not whole yet
    std::vector<uint32_t> bad_strobes;  // strobes with a bad BCO, given back unchanged
    std::deque<Strobe> strobes;         // whole strobes that are held, in BCO order

    bool active{false};  // a strobe was read
    uint64_t last_bco{0};
    uint64_t last_raw_bco{0};
    uint64_t rollover{0};

    // step 1
    inttrepair::StateTracker state;
    inttrepair::HotFinder hot_channels;
    inttrepair::RepeatFinder first_words;
    inttrepair::RepeatedFphx repeated_step1;  // repeated FPHX_BCO, counted when a strobe does step 1
    bool have_last_word{false};               // the last hit word before the next strobe that does step 1
    uint32_t last_word{0};

    // step 2: the words that stayed in the last strobe with hit words
    std::vector<uint32_t> stay_words;
    uint64_t stay_bco{0};

    // step 3
    inttrepair::RepeatedFphx repeated_step3;  // repeated FPHX_BCO, counted when a strobe goes to the decoder
  };

  struct Counters
  {
    long strobes{0};
    long bad_strobes{0};
    long words_in{0};
    long words_out{0};
    long step1_changed{0};
    long step1_no_partner{0};
    long step1_repeated{0};
    std::array<long, 5> step2_moved{};  // by rule 1-4
    long step2_restored{0};
    long step3_value{0};
    long step3_all{0};
  };

  // for each FPHX_BCO the half-ladders that have a hit word with it
  using FphxMap = std::array<std::bitset<NFEE>, 128>;

  void read_strobes(HalfLadder &hl);
  void add_strobe(HalfLadder &hl, size_t begin, size_t end);
  void learn();
  void repair(std::vector<unsigned int> *words, bool end_of_data);

  void step1_ready_strobes(HalfLadder &hl, bool end_of_data);
  void step1(HalfLadder &hl, size_t index, const std::vector<uint32_t> &next_words);
  static void update_state(HalfLadder &hl, const std::vector<uint32_t> &raw_words, const std::vector<uint32_t> &next_words);
  void step1_late_timing(Strobe &strobe, const std::vector<uint32_t> &next_words);
  void step1_early_timing(HalfLadder &hl, Strobe &strobe, Strobe *previous, bool first_word_repeated);

  void step2(uint64_t bco);
  void move_words(HalfLadder &hl, Strobe &strobe, const inttrepair::Context &context);

  void step3(HalfLadder &hl, Strobe &strobe);
  void release(HalfLadder &hl, std::vector<unsigned int> &out);

  uint64_t reached_bco(const HalfLadder &hl) const;
  uint64_t complete_bco() const;

  bool m_do_step3{true};
  bool m_learned{false};
  std::set<uint64_t> m_learn_bcos;
  uint64_t m_max_bco{0};    // latest strobe of the server
  uint64_t m_step2_bco{0};  // step 2 is done up to this BCO
  std::map<uint64_t, FphxMap> m_fphx_maps;
  std::array<HalfLadder, NFEE> m_half_ladders;
  Counters m_counters;
};

#endif  // FUN4ALLRAW_INTTSTROBEREPAIRRAW_H
