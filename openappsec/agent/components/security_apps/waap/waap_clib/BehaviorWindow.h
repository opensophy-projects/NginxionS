#ifndef __BEHAVIOR_WINDOW_H__
#define __BEHAVIOR_WINDOW_H__

#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

// NginxionS: the behavior of a client over a sliding window (model/, docs/MODEL.md).
//
// A request alone tells little: a payload of a list of a fuzzer ("or 1=1") looks like an ordinary value, and the
// signatures of the agent do not see it. But a series of requests tells: a fuzzer asks for many different paths
// in a short time, gets many 404, and does not load the static files of the site. A browser does the opposite.
//
// The window is kept per client key: the address of the client alone is not enough (a fuzzer changes it, and the
// addresses of the NAT are shared), so the key carries the fingerprint of the client (JA3/JA4) and the network it
// comes from. The result of the check is a set of indicators, which the model weighs as any other keyword.

namespace Waap {
namespace Behavior {

// the indicators of a window: the names of them are the keywords of the model (they go to the score of the agent)
struct Indicators {
    std::vector<std::string> names;

    bool empty() const { return names.empty(); }
};

// one request of the window
struct Request {
    uint64_t timestamp;    // the seconds since the epoch
    std::string path;      // the path of the request, without the query
    std::string target;    // the path with its query (empty without a query): what a fuzzer of one endpoint
                           // changes on every request
    bool staticResource;   // the request is for a file of the site (css, js, image)
    int responseStatus;    // the answer of the server
};

class Window {
public:
    Window(uint64_t windowSeconds = 60, size_t maxClients = 4096);
    ~Window();

    // the window of the agent: one for all of them (the behavior of the clients is kept together)
    static Window &instance();

    // the indicators of the client as they are now, without changing the window: they are the words of the
    // model of the request that is being handled (the window itself is changed when the answer of the server
    // is known)
    std::vector<std::string> indicatorsOf(const std::string &clientKey);

    // the request of the window is added and the indicators of the client are returned
    Indicators record(const std::string &clientKey, const Request &request);

    // the path is for a file of the site (a browser loads them, a fuzzer does not)
    static bool isStaticPath(const std::string &path);

private:
    struct ClientState {
        std::deque<Request> requests;
        // the paths of the window and how many times each of them was asked for
        std::map<std::string, size_t> paths;
        // the values of every path: a fuzzer of one endpoint sends a new query on every request of that path,
        // a browser asks the same page with the same (or with a few) queries. The path of a request without a
        // query is not a value (a scanner of paths sends no query at all, and its paths say the rest)
        std::map<std::string, std::map<std::string, size_t>> pathValues;
        // the values of the path that has the most of them: what the indicator weighs
        size_t maxValues = 0;
        // the counters of the window: a session of a fuzzer holds thousands of requests, and every request must
        // not walk the whole window again (the counters are kept as the requests enter and leave)
        size_t total = 0;
        // the requests of the window that carry a target (a query): the share of the new values is measured
        // against them, not against all the requests — a scanner of one endpoint sends values in most of its
        // requests, but a session of attacks has requests without a query too
        size_t withTarget = 0;
        size_t notFound = 0;
        size_t statics = 0;
        // the indicators of the window as they were at the last request of the client
        std::vector<std::string> indicators;
        uint64_t lastSeen = 0;

        size_t valuesOfLongestPath() const
        {
            size_t max = 0;
            for (const auto &path : pathValues) {
                if (path.second.size() > max) {
                    max = path.second.size();
                }
            }
            return max;
        }
    };

    uint64_t m_windowSeconds;
    size_t m_maxClients;
    mutable std::mutex m_mutex;
    std::map<std::string, ClientState> m_clients;
};

}
}

#endif // __BEHAVIOR_WINDOW_H