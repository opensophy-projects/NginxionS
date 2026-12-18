#include "NumericFeatures.h"

#include <cctype>
#include <cmath>
#include <cstddef>
#include <map>

using namespace std;

namespace Waap {
namespace NumericFeatures {

// The buckets of the features: the coarse ones on purpose. The model learns the weight of every bucket from
// the traffic of the organization, and the buckets are few, so the model does not run out of the training part.
static const size_t lenBuckets[] = {4, 8, 16, 32, 64, 128, 256, 512, 1024};
static const size_t wordBuckets[] = {1, 2, 4, 8, 16, 32, 64};
static const size_t specialBuckets[] = {5, 10, 20, 35, 50, 70, 90};
static const size_t entropyBuckets[] = {8, 12, 16, 20, 24, 28, 32, 40};
static const size_t runBuckets[] = {4, 8, 16, 32, 64, 128, 256};
static const size_t digitBuckets[] = {5, 15, 30, 50, 70, 90};

// the size of a bucket: the smallest one that holds the value (the value itself, if it is a size of a bucket)
static size_t bucketOf(const size_t *buckets, size_t count, size_t value)
{
    size_t i = 0;
    while (i + 1 < count && value > buckets[i]) {
        i++;
    }
    return i;
}

static size_t countOf(const size_t *buckets, size_t count, size_t value)
{
    return buckets[bucketOf(buckets, count, value)];
}

static size_t shareOf(size_t part, size_t whole)
{
    return whole == 0 ? 0 : part * 100 / whole;
}

std::vector<std::string> ofValue(const std::string &value, unsigned int wordsCount)
{
    std::vector<std::string> features;

    // an empty value tells nothing about anything
    if (value.empty()) {
        return features;
    }

    // the length of the value (a value of the "or 1=1" kind is short, but a value of the
    // "and 1=0 UNION ALL SELECT ..." kind is not, and the length alone does not tell them apart)
    features.push_back("len_" + to_string(countOf(lenBuckets,
        sizeof(lenBuckets) / sizeof(lenBuckets[0]), value.size())) + "_");

    // the number of the words: a value of the normal traffic has many words, a payload of a list is one
    if (wordsCount > 0) {
        features.push_back("words_" + to_string(countOf(wordBuckets,
            sizeof(wordBuckets) / sizeof(wordBuckets[0]), wordsCount)) + "_");
    }

    // the share of the special characters: the payloads of the lists are full of them, the values of the sites
    // are not. The share, not the number: a long value of a site has many special characters too.
    size_t specials = 0;
    for (unsigned char c : value) {
        if (!isalnum(c) && !isspace(c)) {
            specials++;
        }
    }
    features.push_back("specials_" + to_string(countOf(specialBuckets,
        sizeof(specialBuckets) / sizeof(specialBuckets[0]), shareOf(specials, value.size()))) + "_");

    // the entropy of the value: the payloads of the lists are random, the normal traffic is not. The buckets
    // are the quarters of a bit per character
    if (!value.empty()) {
        map<unsigned char, size_t> counts;
        for (unsigned char c : value) {
            counts[c]++;
        }
        double entropy = 0.0;
        for (const auto &entry : counts) {
            double p = static_cast<double>(entry.second) / static_cast<double>(value.size());
            entropy -= p * log2(p);
        }
        size_t quarter = static_cast<size_t>(entropy * 4);
        features.push_back("entropy_" + to_string(countOf(entropyBuckets,
            sizeof(entropyBuckets) / sizeof(entropyBuckets[0]), quarter)) + "_");
    }

    // the longest run of the same character: the payloads of the overflows and of the lists of the repeated
    // characters are long runs of them
    size_t longest = 0;
    size_t current = 0;
    unsigned char prev = 0;
    for (unsigned char c : value) {
        if (c == prev) {
            current++;
        } else {
            current = 1;
            prev = c;
        }
        if (current > longest) {
            longest = current;
        }
    }
    if (longest >= 4) {
        features.push_back("run_" + to_string(countOf(runBuckets,
            sizeof(runBuckets) / sizeof(runBuckets[0]), longest)) + "_");
    }

    // the digits: the payloads of the SQL injections are full of them ("or 1=1", "1=0 UNION")
    size_t digits = 0;
    for (unsigned char c : value) {
        if (isdigit(c)) {
            digits++;
        }
    }
    if (!value.empty()) {
        features.push_back("digits_" + to_string(countOf(digitBuckets,
            sizeof(digitBuckets) / sizeof(digitBuckets[0]), shareOf(digits, value.size()))) + "_");
    }

    return features;
}

}
}
