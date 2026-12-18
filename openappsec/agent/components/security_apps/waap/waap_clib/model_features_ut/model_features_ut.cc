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
