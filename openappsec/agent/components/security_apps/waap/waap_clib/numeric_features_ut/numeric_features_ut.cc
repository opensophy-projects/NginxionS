#include "NumericFeatures.h"
#include "cptest.h"

using namespace std;
using namespace testing;

// NginxionS: the numerical features of a value (model/, docs/MODEL.md). They are what the model sees of a value
// of a fuzzing list, where the signatures of the agent find no word ("or 1=1", "whoami").

TEST(NumericFeatures, empty_value_has_no_features)
{
    EXPECT_THAT(Waap::NumericFeatures::ofValue("", 0), IsEmpty());
}

TEST(NumericFeatures, the_length_is_a_bucket)
{
    // the buckets are coarse: the model must not learn the length of one site
    EXPECT_THAT(Waap::NumericFeatures::ofValue("ab", 1), Contains("len_4_"));
    EXPECT_THAT(Waap::NumericFeatures::ofValue("abcdefgh", 1), Contains("len_8_"));
    EXPECT_THAT(Waap::NumericFeatures::ofValue(string(100, 'a'), 1), Contains("len_128_"));
}

TEST(NumericFeatures, the_number_of_the_words_is_a_bucket)
{
    EXPECT_THAT(Waap::NumericFeatures::ofValue("a b c d e", 5), Contains("words_8_"));
    EXPECT_THAT(Waap::NumericFeatures::ofValue("a b", 2), Contains("words_2_"));
}

TEST(NumericFeatures, the_special_characters_are_counted)
{
    // a value of a fuzzing list is mostly of the quotes and the brackets: "' OR 1=1 --" is 5 of them of 10
    EXPECT_THAT(Waap::NumericFeatures::ofValue("' OR 1=1 --", 3), Contains("specials_50_"));
    // an ordinary word of a site has almost no special characters
    EXPECT_THAT(Waap::NumericFeatures::ofValue("administrator", 1), Contains("specials_5_"));
}

TEST(NumericFeatures, the_names_are_of_the_known_kinds)
{
    for (const string &feature : Waap::NumericFeatures::ofValue("' OR 1=1 --", 3)) {
        EXPECT_THAT(feature, AnyOf(StartsWith("len_"), StartsWith("words_"), StartsWith("specials_"),
                                   StartsWith("entropy_"), StartsWith("run_"), StartsWith("digits_")));
    }
}
