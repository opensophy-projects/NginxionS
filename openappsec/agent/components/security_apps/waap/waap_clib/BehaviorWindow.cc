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

    // the values of one path: a browser asks the same page again and again (with the same or with a few different
    // queries), a fuzzer of one endpoint sends a new value on every request of that path ("/?p=admin",
    // "/?p=backup", ...). The path of a scanner without a query is not a value: its paths are counted above.
    // The longest path of the window is weighed, so a client that walks many pages with a query each is not a
    // fuzzer of one endpoint
    if (state.maxValues >= valuesOfPathMin) {
        result.names.push_back("bhw_values_");
    }

    // the answers of the server: many 404 (or 400, or 403) mean that the client asks for what is not there
    if (state.total >= 5 && state.notFound * 2 >= state.total) {
        result.names.push_back("bhw_notfound_" + to_string(notFoundBuckets[bucketOf(notFoundBuckets,
            sizeof(notFoundBuckets) / sizeof(notFoundBuckets[0]), state.notFound)]) + "_");
    }

    // the client does not load the files of the site: a browser does, a fuzzer does not
    if (state.total >= 10 && state.statics == 0) {
        result.names.push_back("bhw_nostatic");
    }

    state.indicators = result.names;
    return result;
}

}
}
