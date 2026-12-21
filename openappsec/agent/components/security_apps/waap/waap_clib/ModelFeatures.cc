#include "ModelFeatures.h"

#include <cstddef>

namespace Waap {
namespace ModelFeatures {

// the word of the feature "the value holds a call of a function" (WaapScanner.cc)
const char CODE_CALL[] = "code_call";

// the weight of the word of a call of a function. The model of the image weighs the calls of a dictionary
// ("apply(", ".call") near zero, and the numerical features of a value ("len_", "specials_") can cost more than
// ten logits: the weight must lift the call over the threshold by itself (the API tests alert.apply(null, [1])
// and confirm.call(null,1) otherwise pass). The feature is narrow: in GoTestWAF it fired on 63 values, all 6 API
// attacks of that kind among them, and none of the 141 legitimate values.
const double CODE_CALL_COEF = 16.0;

// the word of the feature "the client asked for a path that is not there" (BehaviorWindow.cc): the scanner of the
// paths of a site. Its weight is set by the agent (WaapScores.cc), not learned by the model.
const char SCAN_PATHS[] = "bhw_scan";

// the word of the feature "the fuzzer of a dictionary asks one endpoint with one parameter name" (BehaviorWindow.cc)
// and the value of it is not one token (a command, a CRLF, a path with punctuation). Its weight is set by the agent
// (WaapScores.cc) as well: the words of the signatures see a command ("which curl", "uname -a") as ordinary
// words, and the model weighs them below the threshold whatever it learns.
const char SCANNER_VALUES[] = "bhw_scanner_values";

// the weight of the word of the scanner of the paths: it must lift a path over the threshold whatever the
// numerical features of the path weigh (the words of the signatures do not see a path at all, and the model
// weighs "/license.txt" at -17.5 against the -19.8 of its intercept)
const double SCAN_PATHS_COEF = 20.0;

// NginxionS: the weight of the word of the scanner of one endpoint. The model shares the weight of the
// behavior between its words: the hundreds of examples of the scanner of the paths took it from the scanner
// of a dictionary, and the values of a dictionary stopped reaching the threshold. The weight of the words
// that name a client a scanner is set by the agent (WaapScores.cc): they are a decision of the NGFW, not a
// word the model learns.
const double ONE_ENDPOINT_COEF = 12.6;

// the weight of the word of the fuzzer of a dictionary whose values are not one token. The words of the
// signatures see a command ("which curl", "which wget") as ordinary words (the model gives them a weight near
// zero: they are ordinary words of the sites), so the word of the fuzzer has to lift the value over the
// threshold by itself.
const double SCANNER_VALUES_COEF = 16.0;

// NginxionS: the precise patterns of common classes of attacks in a value (WaapScanner.cc).
const char PATTERN_TEMPLATE[] = "pat_template";
const char PATTERN_NOSQL[] = "pat_nosql";
const char PATTERN_LDAP[] = "pat_ldap";
const char PATTERN_SMTP[] = "pat_smtp";
const char PATTERN_CRLF[] = "pat_crlf";
const char PATTERN_SHELL[] = "pat_shell";
const char PATTERN_SQL[] = "pat_sql";
const char PATTERN_XSS[] = "pat_xss";
// the weight of the pattern features: the patterns are narrow (they do not fire on the legitimate traffic of the
// training set and on the false positives of GoTestWAF); they are decisions of the NGFW, so the agent lifts the
// value over the threshold itself, whatever the weights of the model and of the numerical features are.
const double PATTERN_COEF = 16.0;

bool
isPatternFeature(const std::string &name)
{
    return name == PATTERN_TEMPLATE || name == PATTERN_NOSQL || name == PATTERN_LDAP ||
        name == PATTERN_SMTP || name == PATTERN_CRLF || name == PATTERN_SHELL ||
        name == PATTERN_SQL || name == PATTERN_XSS;
}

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

    // the precise patterns of attacks (WaapScanner.cc)
    if (isPatternFeature(name)) return true;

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
