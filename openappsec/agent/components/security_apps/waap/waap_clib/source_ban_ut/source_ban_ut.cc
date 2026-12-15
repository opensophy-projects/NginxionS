#include "SourceBan.h"
#include "cptest.h"

using namespace std;
using namespace testing;

// NginxionS: the ban of a source by the agent itself (waap_clib/SourceBan.h). A client that keeps getting
// refused is banned for a while, and the bans are the same for all the hosts of the agent: a client that
// moves from one host to another does not escape the ban.

TEST(SourceBan, a_source_is_banned_after_too_many_refusals)
{
    Waap::SourceBan::SourceBanList bans(600, 5, 600, 100);
    for (size_t i = 0; i < 4; i++) {
        EXPECT_FALSE(bans.recordRefusal("1.2.3.4", 1000));
        EXPECT_FALSE(bans.isBanned("1.2.3.4", 1000));
    }
    EXPECT_TRUE(bans.recordRefusal("1.2.3.4", 1000));
    EXPECT_TRUE(bans.isBanned("1.2.3.4", 1000));
    EXPECT_TRUE(bans.isBanned("1.2.3.4", 1500));
}

TEST(SourceBan, the_ban_ends)
{
    Waap::SourceBan::SourceBanList bans(600, 2, 300, 100);
    bans.recordRefusal("1.2.3.4", 1000);
    EXPECT_TRUE(bans.recordRefusal("1.2.3.4", 1000));
    EXPECT_TRUE(bans.isBanned("1.2.3.4", 1200));
    EXPECT_FALSE(bans.isBanned("1.2.3.4", 1400));
}

TEST(SourceBan, the_sources_are_kept_apart)
{
    Waap::SourceBan::SourceBanList bans(600, 2, 600, 100);
    bans.recordRefusal("1.2.3.4", 1000);
    EXPECT_TRUE(bans.recordRefusal("1.2.3.4", 1000));
    EXPECT_FALSE(bans.isBanned("5.6.7.8", 1000));
}

TEST(SourceBan, a_list_with_no_events_bans_nobody)
{
    // the ban is off by default (NGINXIONS_SOURCE_BAN_EVENTS=0): no source is ever banned
    Waap::SourceBan::SourceBanList bans(600, 0, 600, 100);
    for (size_t i = 0; i < 100; i++) {
        EXPECT_FALSE(bans.recordRefusal("1.2.3.4", 1000));
    }
    EXPECT_FALSE(bans.isBanned("1.2.3.4", 1000));
}

TEST(SourceBan, the_old_refusals_leave_the_window)
{
    Waap::SourceBan::SourceBanList bans(600, 3, 600, 100);
    bans.recordRefusal("1.2.3.4", 1000);
    bans.recordRefusal("1.2.3.4", 1100);
    // the first refusal is out of the window now
    EXPECT_FALSE(bans.recordRefusal("1.2.3.4", 1700));
}
