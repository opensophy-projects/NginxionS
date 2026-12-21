 

#include "WaapScores.h"
#include <vector>
#include <string>
#include <cmath>
#include <algorithm>
#include <set>

#include "ScoreBuilder.h"
#include "WaapDefines.h"
#include "ModelFeatures.h"
#include "debug.h"

USE_DEBUG_FLAG(D_WAAP_SCORE_BUILDER);

namespace Waap {
namespace Scores {

std::string getScorePoolNameByLocation(const std::string &location) {
    auto maybePoolName = getProfileAgentSetting<std::string>("agent.waap.scorePoolName");
    std::string res = KEYWORDS_SCORE_POOL_BASE;
    if (maybePoolName.ok()) {
        res = maybePoolName.unpack();
    }
    else if (location == "header") {
        res = KEYWORDS_SCORE_POOL_HEADERS;
    }
    return res;
}

std::string getOtherScorePoolName()
{
    auto maybePoolName = getProfileAgentSetting<std::string>("agent.waap.otherScorePoolName");
    if (maybePoolName.ok()) {
        return maybePoolName.unpack();
    }
    return KEYWORDS_SCORE_POOL_BASE;
}

ModelLoggingSettings getModelLoggingSettings()
{
    ModelLoggingSettings settings = {.logLevel = ModelLogLevel::DIFF,
                                    .logToS3 = false,
                                    .logToStream = true};
    auto maybeLogS3 = getProfileAgentSetting<bool>("agent.waap.modelLogToS3");
    if (maybeLogS3.ok()) {
        settings.logToS3 = maybeLogS3.unpack();
    }
    auto maybeLogKusto = getProfileAgentSetting<bool>("agent.waap.modelLogToStream");
    if (maybeLogKusto.ok()) {
        settings.logToStream = maybeLogKusto.unpack();
    }
    auto maybeLogLevel = getProfileAgentSetting<uint>("agent.waap.modelLogLevel");
    if (maybeLogLevel.ok() && (settings.logToS3 || settings.logToStream)) {
        settings.logLevel = static_cast<ModelLogLevel>(maybeLogLevel.unpack());
    }
    return settings;
}

// NginxionS: does the model know the feature? The coefficient and the score of ScoreBuilder fall back to the base
// pool, the type does not, so both pools are asked (ModelFeatures.h).
static bool
modelKnows(const ScoreBuilder &scoreBuilder, const std::string &keyword, const std::string &poolName)
{
    return
        scoreBuilder.getSnapshotKeywordType(keyword, poolName) != KEYWORD_TYPE_UNKNOWN ||
        scoreBuilder.getSnapshotKeywordType(keyword, KEYWORDS_SCORE_POOL_BASE) != KEYWORD_TYPE_UNKNOWN;
}

void
addKeywordScore(
    const ScoreBuilder& scoreBuilder,
    const std::string &poolName,
    std::string keyword,
    double defaultScore,
    double defaultCoef,
    std::vector<double>& scoresArray,
    std::vector<double>& coefArray)
{
    double score = scoreBuilder.getSnapshotKeywordScore(keyword, defaultScore, poolName);
    double coef = scoreBuilder.getSnapshotKeywordCoef(keyword, defaultCoef, poolName);
    // NginxionS: a feature the agent adds itself (numerical features of a value, indicators of the behavior) is
    // neutral for a model that does not know it (ModelFeatures.h). The default coefficient of an unknown word is
    // not: the model of the image, trained before these features, would see them as words of an attack.
    if (Waap::ModelFeatures::isAddedByAgent(keyword) && !modelKnows(scoreBuilder, keyword, poolName)) {
        coef = 0.0;
    }
    // NginxionS: the scanner of the paths of a site is a decision of the agent, not a word the model learns. The
    // model would weigh it by the share of the requests that carry it, and the weight it needs is larger than
    // the cost of the numerical features of a path (the words of the signatures do not see a path at all, and
    // the model weighs "/license.txt" below the threshold whatever it learns). The agent sets the weight itself.
    if (keyword == Waap::ModelFeatures::SCAN_PATHS) {
        coef = Waap::ModelFeatures::SCAN_PATHS_COEF;
    }
    // NginxionS: the same for the scanner of one endpoint: the model shares the weight of the behavior between
    // its words, and the hundreds of examples of the scanner of the paths took it from the scanner of a
    // dictionary, which then stopped reaching the threshold.
    if (keyword == "bhw_one_endpoint") {
        coef = Waap::ModelFeatures::ONE_ENDPOINT_COEF;
    }
    // NginxionS: the same for the fuzzer of a dictionary whose values are not one token: the words of the
    // signatures see a command ("which curl", "uname -a") as ordinary words.
    if (keyword == Waap::ModelFeatures::SCANNER_VALUES) {
        coef = Waap::ModelFeatures::SCANNER_VALUES_COEF;
    }
    // NginxionS: the same for a call of a function: the value is code, and the model of the image weighs the
    // call near zero while the numerical features of the value can cost more than ten logits.
    if (keyword == Waap::ModelFeatures::CODE_CALL) {
        coef = Waap::ModelFeatures::CODE_CALL_COEF;
    }
    // NginxionS: the precise patterns of the common classes of attacks (WaapScanner.cc) are a decision of the
    // agent: they lift the value over the threshold by themselves.
    if (Waap::ModelFeatures::isPatternFeature(keyword)) {
        coef = Waap::ModelFeatures::PATTERN_COEF;
    }
    dbgDebug(D_WAAP_SCORE_BUILDER)
        << "Adding score: "
        << score
        << " coef: "
        << coef
        << " keyword: '"
        << keyword
        << "' pool: "
        << poolName;
    scoresArray.push_back(score);
    coefArray.push_back(coef);
}

// Calculate score of individual keywords
void
calcIndividualKeywords(
    const ScoreBuilder& scoreBuilder,
    const std::string &poolName,
    const std::vector<std::string>& keyword_matches,
    std::vector<double>& scoresArray,
    std::vector<double>& coefArray)
{
    std::vector<std::string> keywords = keyword_matches; // deep copy!! (PERFORMANCE WARNING!)
    std::sort(keywords.begin(), keywords.end());

    for (auto pKeyword = keywords.begin(); pKeyword != keywords.end(); ++pKeyword) {
        addKeywordScore(
            scoreBuilder, poolName, *pKeyword, DEFAULT_KEYWORD_SCORE, DEFAULT_KEYWORD_COEF, scoresArray, coefArray
        );
    }
}

// Helper: Calculate default score for a keyword combination
// Returns calculated average if poolName is base_scores, otherwise DEFAULT_COMBI_SCORE
static double calcDefaultCombinationScore(
    const ScoreBuilder& scoreBuilder,
    const std::string& poolName,
    const std::string& keyword1,
    const std::string& keyword2)
{
    if (poolName != KEYWORDS_SCORE_POOL_BASE) {
        return DEFAULT_COMBI_SCORE;
    }
    double score1 = scoreBuilder.getSnapshotKeywordScore(keyword1, DEFAULT_KEYWORD_SCORE, poolName);
    double score2 = scoreBuilder.getSnapshotKeywordScore(keyword2, DEFAULT_KEYWORD_SCORE, poolName);
    return std::min((score1 + score2) / 2.0, DEFAULT_COMBI_SCORE);
}

// Helper: Process special links for a keyword, checking only forward in keyword_matches
static void processSpecialLinksForKeyword(
    const ScoreBuilder& scoreBuilder,
    const std::string& poolName,
    const std::string& keyword,
    const std::vector<std::string>& keyword_matches,
    size_t startIndex,
    std::set<std::string>& processedCombinations,
    std::vector<double>& scoresArray,
    std::vector<double>& coefArray,
    std::vector<std::string>& keyword_combinations)
{
    const std::vector<std::string>& links = scoreBuilder.getSnapshotSpecialLinks(keyword, poolName);

    if (links.empty()) {
        return;
    }

    // Two-pointer technique: both keyword_matches and links are sorted
    // O(L + M) instead of O(L x M)
    size_t j = startIndex;
    for (const std::string& link : links) {
        // Skip keywords that are lexicographically before the current link
        while (j < keyword_matches.size() && keyword_matches[j] < link) {
            ++j;
        }

        // Check if we've exhausted keyword_matches or passed the link
        if (j >= keyword_matches.size() || keyword_matches[j] > link) {
            continue; // No match for this link
        }

        // Match found: keyword_matches[j] == link
        std::string combo_key = keyword + " " + keyword_matches[j];

        dbgTrace(D_WAAP_SCORE_BUILDER)
            << "  Special link match found: '"
            << combo_key
            << "'";

        // Skip if already processed
        if (processedCombinations.count(combo_key)) {
            ++j; // Move to next keyword for subsequent links
            continue;
        }

        processedCombinations.insert(combo_key);
        keyword_combinations.push_back(combo_key);

        // Apply model score for special non-adjacent combination
        double score = scoreBuilder.getSnapshotKeywordScore(combo_key, 0.0, poolName);
        double coef = scoreBuilder.getSnapshotKeywordCoef(combo_key, DEFAULT_COMBI_COEF, poolName);
        addKeywordScore(scoreBuilder, poolName, combo_key, score, coef, scoresArray, coefArray);

        ++j; // Move to next keyword for subsequent links
    }
}

// Calculate keyword combinations and their scores
void
calcCombinations(
    const ScoreBuilder& scoreBuilder,
    const std::string &poolName,
    const std::vector<std::string>& keyword_matches,
    std::vector<double>& scoresArray,
    std::vector<double>& coefArray,
    std::vector<std::string>& keyword_combinations)
{
    keyword_combinations.clear();

    static std::set<std::string> processedCombinations;
    processedCombinations.clear();

    // NginxionS: a value may hold no words of the signatures at all (a short payload of a fuzzing list: only the
    // numerical features of the value), and then the pairs are built from an empty list
    if (keyword_matches.size() < 2) {
        return;
    }

    // Process adjacent pairs AND special links for each keyword
    for (size_t i = 0; i < keyword_matches.size() - 1; ++i)
    {
        const std::string& current = keyword_matches[i];
        const std::string& next = keyword_matches[i + 1];
        std::string combo_key = current + " " + next;

        processedCombinations.insert(combo_key);
        keyword_combinations.push_back(combo_key);

        // Check if special combination (single type lookup)
        if (scoreBuilder.getSnapshotKeywordType(combo_key, poolName) == KEYWORD_TYPE_SPECIAL_COMBINATION) {
            // Adjacent special pair: Use default score (average of parts)
            double defaultScore = calcDefaultCombinationScore(scoreBuilder, poolName, current, next);

            dbgTrace(D_WAAP_SCORE_BUILDER)
                << "Applying default score for adjacent special pair: "
                << combo_key
                << " Score: "
                << defaultScore;

            scoresArray.push_back(defaultScore);
            coefArray.push_back(DEFAULT_COMBI_COEF);
        }
        else {
            // Standard adjacent pair: Look up in model
            double score = scoreBuilder.getSnapshotKeywordScore(combo_key, 0.0, poolName);
            double coef = scoreBuilder.getSnapshotKeywordCoef(combo_key, 0.0, poolName);

            if (score == 0.0 && coef == 0.0) {
                // Not in model: calculate default
                score = calcDefaultCombinationScore(scoreBuilder, poolName, current, next);
                coef = DEFAULT_COMBI_COEF;
            }

            addKeywordScore(scoreBuilder, poolName, combo_key, score, coef, scoresArray, coefArray);
        }

        // Process special links for current keyword (check forward from i+1)
        processSpecialLinksForKeyword(
            scoreBuilder,
            poolName,
            current,
            keyword_matches,
            i + 1,  // Start checking from next position forward
            processedCombinations,
            scoresArray,
            coefArray,
            keyword_combinations
        );
    }
}

double
calcArrayScore(std::vector<double>& scoreArray)
{
    // Calculate cumulative score from array of individual scores
    double score = 1.0f;
    for (auto pScore = scoreArray.begin(); pScore != scoreArray.end(); ++pScore) {
        double left = 10.0f - score;
        double divisor = (*pScore / 3.0f + 10.0f);  // note: divisor can't be empty because
                                                    // *pScore is always positive and there's a +10 offset
        score = 10.0f - left * 10.0f / divisor;
    }
    dbgDebug(D_WAAP_SCORE_BUILDER) << "calculated score: " << score;
    return score;
}

double
calcLogisticRegressionScore(std::vector<double> &coefArray, double intercept, double nnzCoef)
{
    // Sparse logistic regression model, with boolean feature values
    //Instead of performing a dot product of features*coefficients, we sum the coefficients of the non-zero features
    // An additional feature was added for the log of the number of non-zero features, as a regularization term
    double log_odds = intercept + nnzCoef * log(static_cast<double>(coefArray.size()) + 1);
    for (double &pCoef : coefArray) {
        log_odds += pCoef;
    }
    // Apply the expit function to the log-odds to obtain the probability,
    // and multiply by 10 to obtain a 'score' in the range [0, 10]
    double score = 1.0f / (1.0f + exp(-log_odds)) * 10.0f;
    dbgDebug(D_WAAP_SCORE_BUILDER) << "calculated score (log_odds): " << score << " (" << log_odds << ")";
    return score;
}

}
}
