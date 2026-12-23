// InttRawRepair: base class for a repair of the raw INTT words inside the decoder (intt_pool).
// intt_pool::intt_decode calls Process once per decode call, after the words are split per
// half-ladder (FELIX channel) and before they are decoded.
#ifndef FUN4ALLRAW_INTTRAWREPAIR_H
#define FUN4ALLRAW_INTTRAWREPAIR_H

#include <vector>

class InttRawRepair
{
 public:
  InttRawRepair() = default;
  virtual ~InttRawRepair() = default;
  InttRawRepair(const InttRawRepair &) = delete;
  InttRawRepair &operator=(const InttRawRepair &) = delete;
  InttRawRepair(InttRawRepair &&) = delete;
  InttRawRepair &operator=(InttRawRepair &&) = delete;

  // words[fee]: the words of half-ladder fee that are not decoded yet, for fee = 0 .. nfee-1.
  // On return, words[fee] must hold only whole strobes that are ready to decode
  // (header, BCO word, event counter word, hit words, footer 0xcafeff80).
  // The repair keeps every other word and gives it back in a later call.
  virtual void Process(int packet_id, std::vector<unsigned int> *words, int nfee) = 0;
};

#endif
