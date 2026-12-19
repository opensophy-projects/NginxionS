#ifndef __BEHAVIOR_WINDOW_H__
#define __BEHAVIOR_WINDOW_H__

#include <cstdint>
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
//
// NginxionS: the window of the agent is kept in a shared memory region (one for every worker of nginx). The block
// page closes the keep-alive connection, so the next request of the same client lands on another worker; a window
// of one process would make every worker meet the client for the first time and warm up again. The region holds
// the last requests of every client as hashes (no addresses and no paths in plain text) and a process-shared
// mutex per client, so the workers see the same client as one.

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
    std::string queryKey;  // the name of the first query parameter (empty without a query): a fuzzer of a
                           // dictionary keeps it ("p"), a scanner of the WAF with random names does not
    bool staticResource;   // the request is for a file of the site (css, js, image)
    int responseStatus;    // the answer of the server
};

class Window {
public:
    // the state of the window (a region of shared memory): the definition is in BehaviorWindow.cc
    struct State;

    // shared: the region is a file in /dev/shm, mapped by every worker of nginx. The unit tests construct the
    // window without it (a region of their own), so that one test does not see the requests of another.
    Window(uint64_t windowSeconds = 60, size_t maxClients = 4096, bool shared = false);
    ~Window();

    Window(const Window &) = delete;
    Window &operator=(const Window &) = delete;

    // the window of the agent: one for all of them (the behavior of the clients is kept together)
    static Window &instance();

    // the indicators of the client as they are now, without changing the window: they are the words of the
    // model of the request that is being handled (the window itself is changed when the answer of the server
    // is known)
    std::vector<std::string> indicatorsOf(const std::string &clientKey);

    // the request of the window is added and the indicators of the client are returned
    Indicators record(const std::string &clientKey, const Request &request);

    // the answer of the server is not known (the agent blocked the request itself): the window of the client
    // stays alive while it keeps asking, its records and indicators do not change
    void touch(const std::string &clientKey);

    // the path is for a file of the site (a browser loads them, a fuzzer does not)
    static bool isStaticPath(const std::string &path);

private:
    State *m_state;
    uint64_t m_windowSeconds;
    size_t m_maxClients;
};

}
}

#endif // __BEHAVIOR_WINDOW_H__
