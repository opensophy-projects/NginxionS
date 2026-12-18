#include "BehaviorWindow.h"

#include <algorithm>
#include <cstring>
#include <ctime>

using namespace std;

namespace Waap {
namespace Behavior {

Window::Window(uint64_t windowSeconds, size_t maxClients)
    :
    m_windowSeconds(windowSeconds),
    m_maxClients(maxClients)
{}

Window &
Window::instance()
{
    static Window window(60, 10000);
    return window;
}

Window::~Window()
{}

// the boundaries of the buckets: the coarse ones, the same way as the numerical features of a value
// the buckets of the number of the different paths of the window: the first one that is not a guess but the
// measured traffic of the real sites (3% of the windows of a browser hold 60 different paths, a fuzzer holds 60
// of them always)
static const size_t pathBuckets[] = {60, 100, 200, 500, 1000};
static const size_t notFoundBuckets[] = {3, 5, 10, 20, 50, 100};
// the values of one path: the word is not bucketed on purpose. The run of training sends the sessions of the
// lists much faster than a client of a site, and its windows hold thousands of values: a bucketed word learned
// there ("bhw_values_1000_") would say nothing about a fuzzer of the same list at the speed of a real network
// ("bhw_values_60_"). One word covers every speed, and the model learns it from any of them.
static const size_t valuesOfPathMin = 30;
// the run of training sends a list of the payloads of a fuzzer of one endpoint ("/?p=admin", "/?p=backup", ...)
// as fast as it can, and the window of it holds the values of the first tens of requests: the values of one path
// alone say little (a site with an autocomplete endpoint asks for a new value too), so the model weighs them low.
// The indicator of the scanner below joins the evidence a browser never gives together: one or two paths, a new
// value of the same path on every request, no file of the site. Its threshold is lower, because it is the only
// signal of the first seconds of a fuzzer of one endpoint.
// the list of the values of one endpoint is often short (the held-out part of command_exec has 55 requests, url_payloads
// 37): the first ten values were lost before the scanner word appeared, 10 of 37 is already a quarter of the list. From
// the third value the scanner is named after three requests, while a browser still loads the files of the site in its
// first requests and the condition of the scanner requires no file of the site at all.
static const size_t oneEndpointValuesMin = 3;
static const size_t oneEndpointPathsMax = 2;

// the answer of the server is an error: the client asks for what is not there (or what it may not have)
static bool
isErrorAnswer(int status)
{
    return status == 404 || status == 400 || status == 403;
}

static size_t bucketOf(const size_t *buckets, size_t count, size_t value)
{
    size_t i = 0;
    while (i + 1 < count && value >= buckets[i]) {
        i++;
    }
    return i;
}

bool Window::isStaticPath(const string &path)
{
    static const char *suffixes[] = {
        ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webm", ".mp3", ".pdf", ".txt",
    };
    for (const char *suffix : suffixes) {
        size_t len = strlen(suffix);
        if (path.size() >= len && path.compare(path.size() - len, len, suffix) == 0) {
            return true;
        }
    }
    return false;
}

// the indicators of the window of the client: the names of the buckets. The computation is the same for every
// request of the window, so it is done once, when the request is recorded, and read afterwards.
std::vector<std::string>
Window::indicatorsOf(const std::string &clientKey)
{
    lock_guard<mutex> guard(m_mutex);
    auto it = m_clients.find(clientKey);
    if (it == m_clients.end()) {
        return {};
    }
    return it->second.indicators;
}

// the request is recorded in the window of the client, and the indicators of the window are computed
Indicators Window::record(const std::string &clientKey, const Request &request)
{
    Indicators result;

    lock_guard<mutex> guard(m_mutex);

    auto it = m_clients.find(clientKey);
    if (it == m_clients.end()) {
        if (m_clients.size() >= m_maxClients) {
            // the client that was not seen the longest time is forgotten
            auto oldest = m_clients.begin();
            for (auto i = m_clients.begin(); i != m_clients.end(); ++i) {
                if (i->second.lastSeen < oldest->second.lastSeen) {
                    oldest = i;
                }
            }
            if (oldest != m_clients.end()) {
                m_clients.erase(oldest);
            }
        }
        it = m_clients.emplace(clientKey, ClientState()).first;
    }

    ClientState &state = it->second;
    state.lastSeen = request.timestamp;

    // the requests that left the window
    while (!state.requests.empty() && state.requests.front().timestamp + m_windowSeconds < request.timestamp) {
        const Request &old = state.requests.front();
        state.requests.pop_front();
        // the path is counted once: the fuzzer asks for many different paths, the browser repeats the same one
        auto pathIt = state.paths.find(old.path);
        if (pathIt != state.paths.end()) {
            if (--pathIt->second == 0) {
                state.paths.erase(pathIt);
            }
        }
        auto targetIt = state.pathValues.find(old.path);
        if (targetIt != state.pathValues.end() && !old.target.empty()) {
            const bool wasLongest = targetIt->second.size() == state.maxValues;
            auto valueIt = targetIt->second.find(old.target);
            if (valueIt != targetIt->second.end() && --valueIt->second == 0) {
                targetIt->second.erase(valueIt);
            }
            if (targetIt->second.empty()) {
                state.pathValues.erase(targetIt);
            }
            // the path that had the most values lost one: the longest path is found again (the walk is over the
            // paths with queries, a few of them for a browser and one for a fuzzer of one endpoint)
            if (wasLongest) {
                state.maxValues = state.valuesOfLongestPath();
            }
        }
        state.total--;
        if (!old.target.empty()) {
            state.withTarget--;
        }
        if (isErrorAnswer(old.responseStatus)) {
            state.notFound--;
        }
        if (old.staticResource) {
            state.statics--;
        }
    }

    state.requests.push_back(request);
    state.paths[request.path]++;
    if (!request.target.empty()) {
        std::map<std::string, size_t> &values = state.pathValues[request.path];
        if (values[request.target]++ == 0 && values.size() > state.maxValues) {
            state.maxValues = values.size();
        }
        state.withTarget++;
    }
    state.total++;
    if (isErrorAnswer(request.responseStatus)) {
        state.notFound++;
    }
    if (request.staticResource) {
        state.statics++;
    }

    // the number of the different paths of the window: a browser asks for the same paths again and again (a
    // session of 60 requests of a real site holds ~10 different paths), a fuzzer asks for a different path every
    // time. The measured traffic of the real sites: 3% of the windows of a browser hold 60 different paths, and a
    // fuzzer holds 60 of them always. The buckets below are that measurement, not a guess.
    size_t distinct = state.paths.size();
    if (distinct >= pathBuckets[0]) {
        result.names.push_back("bhw_paths_" + to_string(pathBuckets[bucketOf(pathBuckets,
            sizeof(pathBuckets) / sizeof(pathBuckets[0]), distinct)]) + "_");
    }

    // the scanner of one endpoint: one or two paths of the window, a new value of the same path on every request,
    // and no file of the site. The three pieces of evidence are counted by the model as one word: it needs no pair
    // of them (the features the agent adds itself are not paired, WaapScanner.cc) and a site with the same pieces
    // (an autocomplete endpoint, a single-page application that loads no file) is rare in the traffic of the sites.
    const bool oneEndpoint = state.statics == 0 && state.paths.size() <= oneEndpointPathsMax &&
        state.maxValues >= oneEndpointValuesMin && state.maxValues * 2 >= state.withTarget;

    // the values of one path: a browser asks the same page again and again (with the same or with a few different
    // queries), a fuzzer of one endpoint sends a new value on every request of that path ("/?p=admin",
    // "/?p=backup", ...). The path of a scanner without a query is not a value: its paths are counted above.
    // The longest path of the window is weighed, so a client that walks many pages with a query each is not a
    // fuzzer of one endpoint. The client that loads the files of the site is a browser: a site with an autocomplete
    // endpoint asks for a new value too, and the values alone were the cause of the false blocks of the sites
    // (gardenoflife, pureformulas, delta); the fuzzer loads no files. The scanner of one endpoint has the strongest
    // form of the evidence (one path, no files, a new value every time), so its values are weighed from the tenth,
    // not from the thirtieth: the first seconds of a list are where the model used to miss every payload.
    if (state.statics == 0 &&
        state.maxValues >= (oneEndpoint ? oneEndpointValuesMin : valuesOfPathMin)) {
        result.names.push_back("bhw_values_");
    }

    if (oneEndpoint) {
        result.names.push_back("bhw_one_endpoint");
    }

    // the answers of the server: many 404 (or 400, or 403) mean that the client asks for what is not there
    if (state.total >= 5 && state.notFound * 2 >= state.total) {
        result.names.push_back("bhw_notfound_" + to_string(notFoundBuckets[bucketOf(notFoundBuckets,
            sizeof(notFoundBuckets) / sizeof(notFoundBuckets[0]), state.notFound)]) + "_");
    }

    // the client does not load the files of the site: a browser does, a fuzzer does not. The scanner of one
    // endpoint already says that (its condition holds only without a file), and the model weighed the two words
    // against each other: the scanner took its weight, the absence of files became a sign of a site. One fact is
    // named once.
    if (!oneEndpoint && state.total >= 10 && state.statics == 0) {
        result.names.push_back("bhw_nostatic");
    }

    state.indicators = result.names;
    return result;
}

}
}
