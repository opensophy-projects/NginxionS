#ifndef __NUMERIC_FEATURES_H__
#define __NUMERIC_FEATURES_H__

#include <string>
#include <vector>

// NginxionS: the numerical features of a value (model/, docs/MODEL.md).
//
// The words of the signatures say what an attack looks like, but a value of a fuzzing list often holds no word
// of them ("or 1=1", "whoami"): the model sees nothing and the request passes. These features describe the
// value itself — how long it is, how many words it has, how many of its characters are special — and the model
// learns their weight from the traffic of the organization, the same way it learns the weight of a word.
//
// The name of a feature is its kind and its bucket: "len_4_16" is a value of 4 to 16 characters. The buckets are
// coarse on purpose: the model must not learn the length of one site.
//
// The features are counted apart from the words of the signatures (model/train.py): the number of the words is
// what the agent weighs, and a value with three numerical features must not look richer than a value with three
// words of an attack.
namespace Waap {
namespace NumericFeatures {

// the features of a value: the names of them, in the order of the buckets
std::vector<std::string> ofValue(const std::string &value, unsigned int wordsCount);

}
}

#endif // __NUMERIC_FEATURES_H__
