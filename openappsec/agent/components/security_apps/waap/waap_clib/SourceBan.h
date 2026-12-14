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
// The agent blocks a request that looks like an attack. A client that keeps...t the ban of a source: the count of its refusals and the time of the end of the ban
struct SourceBan {
    // the number of the refusals of the source in the window
    size_t refusals = 0;
    // until when the source is banned (the seconds since the epoch of the monotonic clock of the agent)
    uint64_t bannedUntil = 0;
};

class SourceBanList
{
public:
    SourceBanList(uint64_t windowSeconds, size_t maxEvents, uint64_t banSeconds, size_t maxSources);

    // the number of the refusals of the source in the window; the source is banned when it is too many
    bool recordRefusal(const std::string &sourceKey, uint64_t now);

    // whether the source is banned now
    bool isBanned(const std::string &sourceKey, uint64_t now) const;

    // forgets the sources that were not seen for a long time
    void sweep(uint64_t now);

private:
    struct SourceState {
        std::deque<uint64_t> refusals;
        uint64_t bannedUntil = 0;
        uint64_t lastSeen = 0;
    };

    uint64_t m_windowSeconds;
    size_t m_maxEvents;
    uint64_t m_banSeconds;
    size_t m_maxSources;
    mutable std::mutex m_mutex;
    std::map<std::string, SourceState> m_sources;
};

}
}

#endif // __SOURCE_BAN_H__
