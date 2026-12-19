#include "ModelFeatures.h"

#include <cstddef>

namespace Waap {
namespace ModelFeatures {

// the word of the feature "the value holds a call of a function" (WaapScanner.cc)
const char CODE_CALL[] = "code_call";

static bool
startsWith(const std::string &name, const char *prefix)
{
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (i >= name.size() || name[i] != prefix[i]) return false;
    }
    return true;
}

static bool
isDigit(const char c)
{
    return c >= '0' && c <= '9';
}

bool
isAddedByAgent(const std::string &name)
{
    // the indicators of the window of the behavior: bhw_paths_*, bhw_values_*, bhw_notfound_*, bhw_nostatic,
    // bhw_scan, bhw_one_endpoint*, and the words the agent adds to them
    if (startsWith(name, "bhw_")) return true;

    // the feature of a call of a function (the value holds code, not a word of a dictionary)
    if (name == CODE_CALL) return true;

    // the numerical features of a value: the kind of the feature, the bucket and the separator at the end
    // (len_16_, words_8_, specials_50_, entropy_12_, run_32_, digits_30_)
    if (name.size() < 3 || name[name.size() - 1] != '_') return false;
    static const char *kinds[] = {"len_", "words_", "specials_", "entropy_", "run_", "digits_"};
    for (const char *kind : kinds) {
        if (!startsWith(name, kind)) continue;
        size_t i = 0;
        while (kind[i] != '\0') ++i;
        size_t digits = 0;
        while (i < name.size() && isDigit(name[i])) {
            ++i;
            ++digits;
        }
        // the bucket is a number, and the separator ends the name ("len_16_" yes, "len_" and "len_16" no)
        if (digits > 0 && i == name.size() - 1) return true;
    }
    return false;
}

}
}
