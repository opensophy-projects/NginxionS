#include "BehaviorWindow.h"
#include "cptest.h"
#include <ctime>

using namespace std;
using namespace testing;

// NginxionS: the behavior of a client over a sliding window (model/, docs/MODEL.md). The window is what tells a
// fuzzer from a browser: a fuzzer asks for many different paths, gets many 404, and does not load the static
// files of the site.

namespace {

Waap::Behavior::Request req(uint64_t ts, const string &path, int status, bool stat = false)
{
    Waap::Behavior::Request r;
    r.timestamp = ts;
    r.path = path;
    // no query: the path of a scanner is not a value of a path
    r.target = "";
    r.responseStatus = status;
    r.staticResource = stat;
    return r;
}

Waap::Behavior::Request reqTarget(uint64_t ts, const string &path, const string &target, int status,
    const string &queryKey)
{
    Waap::Behavior::Request r;
    r.timestamp = ts;
    r.path = path;
    r.target = target;
    r.queryKey = queryKey;
    r.responseStatus = status;
    r.staticResource = false;
    return r;
}

Waap::Behavior::Request reqTarget(uint64_t ts, const string &path, const string &target, int status)
{
    return reqTarget(ts, path, target, status, "");
}

}

TEST(BehaviorWindow, a_browser_is_not_a_fuzzer)
{
    Waap::Behavior::Window window(60, 128);
    for (uint64_t i = 0; i < 30; i++) {
        Waap::Behavior::Indicators ind = window.record("client-1", req(1000 + i, "/index.html", 200, true));
        for (const string &name : ind.names) {
            EXPECT_THAT(name, Not(HasSubstr("bhw_notfound")));
            EXPECT_THAT(name, Not(HasSubstr("bhw_nostatic")));
        }
    }
}

TEST(BehaviorWindow, a_fuzzer_is_seen)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    for (uint64_t i = 0; i < 60; i++) {
        ind = window.record("client-2", req(1000 + i, "/admin/" + to_string(i), 404));
    }
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_paths_")));
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_notfound_")));
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_nostatic")));
}

TEST(BehaviorWindow, a_fuzzer_of_one_endpoint_is_seen_by_the_values)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    for (uint64_t i = 0; i < 60; i++) {
        ind = window.record("client-7",
            reqTarget(1000 + i, "/", "/?p=" + to_string(i), 200));
    }
    // one path, a new value every time: the values of the window, not its paths
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_values_")));
    for (const string &name : ind.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_paths_")));
    }
}

TEST(BehaviorWindow, a_fuzzer_of_one_endpoint_is_seen_before_the_value_threshold)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    // a list of a fuzzer arrives in a burst: ten requests in a second
    for (uint64_t i = 0; i < 10; i++) {
        ind = window.record("client-11",
            reqTarget(1000, "/", "/?p=" + to_string(i), 200));
    }
    // the scanner of one endpoint: one path, a new value of it every time, no file of the site, in a burst; the
    // values of its path are weighed from the third value, with the scanner word
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_one_endpoint")));
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_values_")));
    // its condition already says that it loads no file: the weak word of the absence of files is not doubled
    EXPECT_THAT(ind.names, Not(Contains(HasSubstr("bhw_nostatic"))));
}

TEST(BehaviorWindow, a_slow_client_of_one_endpoint_is_not_a_scanner)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    // an API client or the learning of the cluster asks new values of one path over minutes: no burst
    for (uint64_t i = 0; i < 40; i++) {
        ind = window.record("client-slow",
            reqTarget(1000 + i, "/search", "/search?q=" + to_string(i), 200));
    }
    EXPECT_THAT(ind.names, Not(Contains(HasSubstr("bhw_one_endpoint"))));
}

TEST(BehaviorWindow, the_scanner_of_one_endpoint_is_named_from_the_third_request_of_the_burst)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    // a list of a fuzzer is often short (37-55 requests): the scanner is named from the third request of the
    // burst, not from the tenth, or a quarter of the list is lost
    for (uint64_t i = 0; i < 3; i++) {
        ind = window.record("client-13",
            reqTarget(1000, "/", "/?p=" + to_string(i), 200));
    }
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_one_endpoint")));
}

TEST(BehaviorWindow, the_parameter_name_of_the_query_is_recorded)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    // a fuzzer of a dictionary asks one endpoint with one parameter name ("p"): the window names it
    for (uint64_t i = 0; i < 10; i++) {
        ind = window.record("client-15", reqTarget(1000, "/", "/?p=" + to_string(i), 200, "p"));
    }
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_one_endpoint_stable")));
}

TEST(BehaviorWindow, a_client_with_random_parameter_names_is_not_a_stable_scanner)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    // a scanner of the WAF sends random names: the window does not name it as a fuzzer of a dictionary
    for (uint64_t i = 0; i < 10; i++) {
        ind = window.record("client-16",
            reqTarget(1000, "/", "/?a" + to_string(i) + "=" + to_string(i), 200, "a" + to_string(i)));
    }
    EXPECT_THAT(ind.names, Not(Contains(HasSubstr("bhw_one_endpoint_stable"))));
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_one_endpoint")));
}

TEST(BehaviorWindow, the_scanner_of_the_paths_is_named_with_the_first_answer_404)
{
    // NginxionS: the scanner of the paths of a site asks for what is not there. The word of the scanner of the
    // paths appears with the first answer 404, so the first requests of the list are not lost (the wave of the
    // 404s is named later).
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    ind = window.record("client-18", req(1000, "/license.txt", 404));
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_scan")));
    // the wave of the answers is named later
    EXPECT_THAT(ind.names, Not(Contains(HasSubstr("bhw_notfound"))));
}

TEST(BehaviorWindow, a_client_that_gets_no_404_is_not_a_scanner_of_the_paths)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    for (uint64_t i = 0; i < 20; i++) {
        ind = window.record("client-19", req(1000 + i, "/index.html", 200, true));
    }
    EXPECT_THAT(ind.names, Not(Contains(HasSubstr("bhw_scan"))));
}

TEST(BehaviorWindow, a_blocked_client_keeps_its_window_alive)
{
    // NginxionS: the block page answers before the server, so a blocked request is not recorded in the window.
    // The window of the client lives on while it keeps asking: without it a list of paths warmed up again
    // after the minute of the last unblocked answer.
    Waap::Behavior::Window window(60, 128);
    const uint64_t now = (uint64_t)time(nullptr);
    for (uint64_t i = 0; i < 10; i++) {
        window.record("client-17", reqTarget(now - 30, "/", "/?p=" + to_string(i), 200));
    }
    // the client is refused (the request is not recorded) but keeps asking: its window lives on
    window.touch("client-17");
    const vector<string> alive = window.indicatorsOf("client-17");
    EXPECT_THAT(alive, Contains(HasSubstr("bhw_one_endpoint")));
}

TEST(BehaviorWindow, the_window_is_shared_by_the_workers)
{
    // NginxionS: the block page closes the connection, so the next request of a client can land on another worker.
    // The two windows here are two workers of nginx (the same region in /dev/shm): the second sees the client of
    // the first without having met it.
    Waap::Behavior::Window first(60, 128, true);
    Waap::Behavior::Window second(60, 128, true);
    const uint64_t now = (uint64_t)time(nullptr);
    for (uint64_t i = 0; i < 10; i++) {
        first.record("client-shared", reqTarget(now, "/", "/?p=" + to_string(i), 200));
    }
    const vector<string> fromOther = second.indicatorsOf("client-shared");
    EXPECT_THAT(fromOther, Contains(HasSubstr("bhw_one_endpoint")));
}

TEST(BehaviorWindow, a_browser_with_an_autocomplete_endpoint_is_not_a_scanner)
{
    Waap::Behavior::Window window(60, 128);
    // the page of the site loads its files first
    window.record("client-12", req(1000, "/style.css", 200, true));
    Waap::Behavior::Indicators ind;
    for (uint64_t i = 0; i < 40; i++) {
        ind = window.record("client-12",
            reqTarget(1001 + i, "/suggest", "/suggest?prefix=" + to_string(i), 200));
    }
    // the same new value of one path on every request, but the client loads the files of the site
    for (const string &name : ind.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_values_")));
        EXPECT_THAT(name, Not(HasSubstr("bhw_one_endpoint")));
    }
}

TEST(BehaviorWindow, a_client_walking_pages_with_a_query_each_is_not_a_scanner)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    for (uint64_t i = 0; i < 40; i++) {
        ind = window.record("client-13",
            reqTarget(1000 + i, "/item/" + to_string(i), "/item/" + to_string(i) + "?id=" + to_string(i), 200));
    }
    // many paths of its own with a value each: not one endpoint, however fast the client asks
    for (const string &name : ind.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_one_endpoint")));
    }
}

TEST(BehaviorWindow, a_scanner_is_not_diluted_by_its_requests_without_a_query)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    for (uint64_t i = 0; i < 40; i++) {
        ind = window.record("client-14", reqTarget(1000, "/", "/?p=" + to_string(i), 200));
        if (i > 0) {
            // the session of attacks has requests without a query too: they must not hide the values
            ind = window.record("client-14", req(1000, "/", 200));
        }
    }
    EXPECT_THAT(ind.names, Contains(HasSubstr("bhw_one_endpoint")));
}

TEST(BehaviorWindow, a_browser_repeats_the_values_of_its_pages)
{
    Waap::Behavior::Window window(60, 128);
    for (uint64_t i = 0; i < 200; i++) {
        Waap::Behavior::Indicators ind = window.record("client-8",
            reqTarget(1000 + i, "/search", "/search?q=cats", 200));
        for (const string &name : ind.names) {
            EXPECT_THAT(name, Not(HasSubstr("bhw_values_")));
        }
    }
}

TEST(BehaviorWindow, a_browser_walks_many_pages_with_a_query_each)
{
    Waap::Behavior::Window window(60, 128);
    // every page is a path of its own with a query of its own: a client that walks a site, not a fuzzer of one
    // endpoint (the values of one path, not the values of the window)
    for (uint64_t i = 0; i < 80; i++) {
        Waap::Behavior::Indicators ind = window.record("client-9",
            reqTarget(1000 + i, "/item/" + to_string(i), "/item/" + to_string(i) + "?id=" + to_string(i), 200));
        for (const string &name : ind.names) {
            EXPECT_THAT(name, Not(HasSubstr("bhw_values_")));
        }
    }
}

TEST(BehaviorWindow, the_values_of_one_path_are_weighed_not_the_values_of_all)
{
    Waap::Behavior::Window window(60, 128);
    Waap::Behavior::Indicators ind;
    // 60 different values of the window, 20 of each of three paths: no path of its own is a fuzzer
    for (uint64_t i = 0; i < 60; i++) {
        ind = window.record("client-10",
            reqTarget(1000 + i, "/p" + to_string(i % 3), "/p" + to_string(i % 3) + "?v=" + to_string(i), 200));
    }
    for (const string &name : ind.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_values_")));
    }
    // and the same value asked for again and again is not a new value
    for (uint64_t i = 0; i < 60; i++) {
        ind = window.record("client-10", reqTarget(1100 + i, "/p0", "/p0?v=0", 200));
    }
    for (const string &name : ind.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_values_")));
    }
}

TEST(BehaviorWindow, the_indicators_are_read_without_changing_the_window)
{
    Waap::Behavior::Window window(60, 128);
    const uint64_t now = (uint64_t)time(nullptr);
    for (uint64_t i = 0; i < 60; i++) {
        window.record("client-6", req(now, "/admin/" + to_string(i), 404));
    }
    const vector<string> before = window.indicatorsOf("client-6");
    EXPECT_THAT(before, Contains(HasSubstr("bhw_paths_")));
    // reading them again changes nothing
    EXPECT_EQ(window.indicatorsOf("client-6"), before);
}

TEST(BehaviorWindow, the_clients_are_kept_apart)
{
    Waap::Behavior::Window window(60, 128);
    for (uint64_t i = 0; i < 30; i++) {
        window.record("client-3", req(1000 + i, "/admin/" + to_string(i), 404));
    }
    Waap::Behavior::Indicators other = window.record("client-4", req(2000, "/index.html", 200, true));
    for (const string &name : other.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_paths_")));
        EXPECT_THAT(name, Not(HasSubstr("bhw_notfound_")));
    }
}

TEST(BehaviorWindow, the_old_requests_leave_the_window)
{
    Waap::Behavior::Window window(10, 128);
    for (uint64_t i = 0; i < 30; i++) {
        window.record("client-5", req(1000 + i, "/admin/" + to_string(i), 404));
    }
    // an hour later the window is empty: the old requests do not count
    Waap::Behavior::Indicators later = window.record("client-5", req(1000 + 3600, "/index.html", 200, true));
    for (const string &name : later.names) {
        EXPECT_THAT(name, Not(HasSubstr("bhw_paths_")));
        EXPECT_THAT(name, Not(HasSubstr("bhw_notfound_")));
    }
}
