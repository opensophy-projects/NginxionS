#ifndef __MODEL_FEATURES_H__
#define __MODEL_FEATURES_H__

#include <string>

// NginxionS: the features the agent adds itself to the words of a value (NumericFeatures.h, BehaviorWindow.h).
//
// The model of the image was trained before them: it does not know their names. The agent gives every word it
// does not find in the model the default coefficient (DEFAULT_KEYWORD_COEF, WaapScores.h), so with 15 numerical
// features of every value the image model saw 15 extra "attack words" in a value it should pass: it blocked 66%
// of the legitimate traffic of the test set of the training, and a new model trained on the verdicts of that run
// was compared with a baseline that had nothing to do with the image model.
//
// A feature the agent adds itself is neutral (0) for a model that does not know it: the model of the image keeps
// its own decisions, and a model trained here weighs the feature with the coefficient it learned.

namespace Waap {
namespace ModelFeatures {

// the name is a feature the agent adds itself: a numerical feature of a value or an indicator of the behavior
bool isAddedByAgent(const std::string &name);

// the word of the feature "the value holds a call of a function" (WaapScanner.cc): the value is code, not a
// word of a dictionary. Its weight is set by the agent (WaapScores.cc), not learned by the model: the call is
// code whatever the traffic of the site says, and a model trained on a few examples weighs it too low.
extern const char CODE_CALL[];
extern const double CODE_CALL_COEF;

// the word of the feature "the client asked for a path that is not there" (BehaviorWindow.cc): the scanner of
// the paths of a site. Its weight is set by the agent (WaapScores.cc): the decision of the agent, not a word the
// model learns.
extern const char SCAN_PATHS[];
extern const double SCAN_PATHS_COEF;
extern const double ONE_ENDPOINT_COEF;

// the word of the feature "the fuzzer of a dictionary asks one endpoint with one parameter name" and the value of
// it is not one token (a command, a CRLF, a path with punctuation). Its weight is set by the agent
// (WaapScores.cc).
extern const char SCANNER_VALUES[];
extern const double SCANNER_VALUES_COEF;

}
}

#endif // __MODEL_FEATURES_H__
