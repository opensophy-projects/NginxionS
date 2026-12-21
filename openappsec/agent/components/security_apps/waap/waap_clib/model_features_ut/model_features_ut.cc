#include "ModelFeatures.h"
#include "cptest.h"

using namespace std;
using namespace testing;

// NginxionS: the features the agent adds itself (NumericFeatures.h, BehaviorWindow.h) are neutral for a model that
// does not know them (WaapScores.cc): the model of the image must keep its own decisions.

TEST(ModelFeatures, the_numerical_features_of_a_value_are_added_by_the_agent)
{
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("len_16_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("words_8_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("specials_50_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("entropy_12_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("run_32_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("digits_30_"));
}

TEST(ModelFeatures, the_indicators_of_the_behavior_are_added_by_the_agent)
{
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("bhw_paths_60_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("bhw_notfound_10_"));
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent("bhw_nostatic"));
}

TEST(ModelFeatures, the_feature_of_a_call_of_a_function_is_added_by_the_agent)
{
    // NginxionS: the value holds code ("alert.call(null,1)"), not a word of a dictionary. The feature tells it
    // to the model; the model of the image does not know the name and stays neutral.
    EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent(Waap::ModelFeatures::CODE_CALL));
    EXPECT_STREQ(Waap::ModelFeatures::CODE_CALL, "code_call");
    EXPECT_DOUBLE_EQ(Waap::ModelFeatures::CODE_CALL_COEF, 16.0);
}

TEST(ModelFeatures, the_precise_patterns_of_attacks_are_added_by_the_agent)
{
    for (const char *name : {
        Waap::ModelFeatures::PATTERN_TEMPLATE, Waap::ModelFeatures::PATTERN_NOSQL, Waap::ModelFeatures::PATTERN_LDAP,
        Waap::ModelFeatures::PATTERN_SMTP, Waap::ModelFeatures::PATTERN_CRLF, Waap::ModelFeatures::PATTERN_SHELL,
        Waap::ModelFeatures::PATTERN_SQL, Waap::ModelFeatures::PATTERN_XSS})
    {
        EXPECT_TRUE(Waap::ModelFeatures::isAddedByAgent(name));
        EXPECT_TRUE(Waap::ModelFeatures::isPatternFeature(name));
    }
    EXPECT_FALSE(Waap::ModelFeatures::isPatternFeature("sqli_generic"));
    EXPECT_DOUBLE_EQ(Waap::ModelFeatures::PATTERN_COEF, 16.0);
}

TEST(ModelFeatures, the_words_of_the_signatures_are_not)
{
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("probing"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("repetition"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("jndi:"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("/etc/passwd"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("<script"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("len_"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent("lengthy_16"));
    EXPECT_FALSE(Waap::ModelFeatures::isAddedByAgent(""));
}
