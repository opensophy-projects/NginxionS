#ifndef __NUMERIC_FEATURES_H__
#define __NUMERIC_FEATURES_H__

#include <string>
#include <vector>

// NginxionS: the numerical features of a value (model/, docs/MODEL.md).
//
// The words of the signatures say what an attack looks like, but a value of a fuzzing list often holds no
// word of them ("or 1=1", "whoami"): the model sees nothing of it and lets it through. The features of a
// value are what it sees instead: the length of the value, the number of its words, the number of its
// special characters, its entropy, the longest run of the same character and the share of the digits.
//
// The names of them are the words of the model: the model learns the weight of every bucket from the
// traffic of the organization. They do not go into the number of the words of the value (the calibration
// of the model would shift), so they are the columns of their own.
//
// NginxionS: the names of the buckets end with the separator, so that one name is not a part of another
// ("len_16" was a part of "len_160", and the agent threw it away when it chose the words of the value).

namespace Waap {
namespace NumericFeatures {

// the features of a value: the names of them, in the order of the buckets
std::vector<std::string> ofValue(const std::string &value, unsigned int wordsCount);

}
}

#endif // __NUMERIC_FEATURES_H__
