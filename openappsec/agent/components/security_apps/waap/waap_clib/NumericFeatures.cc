#include "NumericFeatures.h"

#include <cctype>
#include <cstddef>

using namespace std;

namespace Waap {
namespace NumericFeatures {

// the buckets of the features: the coarse ones on purpose (see the header)
static const size_t lenBuckets[] = {4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096};
static const size_t wordBuckets[] = {1, 2, 4, 8, 16, 32, 64, 128};
static const size_t specialBuckets[] = {1, 2, 4, 8, 16, 32, 64};

vector<string>
ofValue(const string &value, unsigned int wordsCount)
{
    vector<string> features;

    if (value.empty()) {
        return features;
    }

    // the length of the value
    size_t bucket = 0;
    while (bucket < sizeof(lenBuckets) / sizeof(lenBuckets[0]) - 1 && value.size() > lenBuckets[bucket]) {
        bucket++;
    }
    features.push_back("len_" + to_string(lenBuckets[bucket]));

    // the number of the words of the value
    size_t wordBucket = 0;
    while (wordBucket < sizeof(wordBuckets) / sizeof(wordBuckets[0]) - 1 && wordsCount > wordBuckets[wordBucket]) {
        wordBucket++;
    }
    features.push_back("words_" + to_string(wordBuckets[wordBucket]));

    // the number of the special characters of the value (the quotes, the brackets, the semicolons): a value of a
    // fuzzing list is mostly of them, an ordinary word of a site is not
    size_t specials = 0;
    for (unsigned char c : value) {
        if (!isalnum(c) && !isspace(c)) {
            specials++;
        }
    }
    if (specials > 0) {
        size_t specialBucket = 0;
        while (specialBucket < sizeof(specialBuckets) / sizeof(specialBuckets[0]) - 1 &&
               specials > specialBuckets[specialBucket]) {
            specialBucket++;
        }
        features.push_back("specials_" + to_string(specialBuckets[specialBucket]));
    }

    return features;
}

}
}
