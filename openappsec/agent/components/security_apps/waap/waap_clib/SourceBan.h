#ifndef __SOURCE_BAN_H__
#define __SOURCE_BAN_H__

#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <vector>

// NginxionS: the ban of a source by the agent itself (model/, docs/MODEL.md).
//
// The agent blocks a request that looks like an attack. A client that keeps getting refused is banned for a
// while: the count of its refusals and the time of the end of the ban.
namespace Waap {
namespace SourceBan {

struct SourceBan {
    // the moments of the refusals of the source in the window (the old ones leave it)
    std::deque<uint64_t> refusals;
    // until when the source is banned (the seconds since the epoch of the monotonic clock of the agent)
    uint64_t bannedUntil = 0;
    // when the source was seen the last time
    uint64_t lastSeen = 0;
};

class SourceBanList
{
public:
    SourceBanList(uint64_t windowSeconds, size_t maxEvents, uint64_t banSeconds, size_t maxSources);
    ~SourceBanList();

    // the list of the agent: one for all of them (the ban is kept together)
    static SourceBanList &instance();

    // the parameters of the ban are set when the agent starts (they come from the environment)
    void configure(uint64_t windowSeconds, size_t maxEvents, uint64_t banSeconds);

    // the source is refused and, if it refuses too often, banned; true when it is banned
    bool recordRefusal(const std::string &source, uint64_t now);

    // true when the source is banned now
    bool isBanned(const std::string &source, uint64_t now) const;

private:
    // the sources that were not seen for a long time are forgotten
    void sweep(uint64_t now);

    uint64_t m_windowSeconds;
    size_t m_maxEvents;
    uint64_t m_banSeconds;
    size_t m_maxSources;
    mutable std::mutex m_mutex;
    std::map<std::string, SourceBan> m_sources;
};

}
}

#endif // __SOURCE_BAN_H__
