#ifndef __NUMERIC_FEATURES_H__
#define __NUMERIC_FEATURES_H__

#include <string>
#include <vector>

// NginxionS: the numerical features of a value (model/, docs/MODEL.md).
//
// The words of the signatures say what an attack looks like, but a value ...
// the features of a value: the names of them, in the order of the buckets
std::vector<std::string> ofValue(const std::string &value, unsigned int wordsCount);

}
}

#endif // __NUMERIC_FEATURES_H__
