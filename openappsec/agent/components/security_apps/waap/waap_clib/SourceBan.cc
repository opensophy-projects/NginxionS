#include "SourceBan.h"

using namespace std;

namespace Waap {
namespace SourceBan {

SourceBanList::SourceBanList(uint64_t windowSeconds, size_t maxEvents, uint64_t banSeconds, size_t maxSources) :
    m_windowSeconds(windowSeconds),
    m_maxEvents(maxEvents),
    m_banSeconds(banSeconds),
    m_maxSources(maxSources)
{
}

SourceBanList::~SourceBanList()
{
}

SourceBanList &
SourceBanList::instance()
{
    static SourceBanList list(600, 0, 600, 10000);
    return list;
}

void SourceBanList::configure(uint64_t windowSeconds, size_t maxEvents, uint64_t banSeconds)
{
    lock_guard<mutex> guard(m_mutex);
    m_windowSeconds = windowSeconds;
    m_maxEvents = maxEvents;
    m_banSeconds = banSeconds;
}

bool SourceBanList::recordRefusal(const string &sourceKey, uint64_t now)
{
    if (sourceKey.empty() || m_maxEvents == 0) {
        return false;
    }
    lock_guard<mutex> guard(m_mutex);
    SourceBan &state = m_sources[sourceKey];
    state.lastSeen = now;
    state.refusals.push_back(now);
    while (!state.refusals.empty() && state.refusals.front() + m_windowSeconds < now) {
        state.refusals.pop_front();
    }
    if (state.refusals.size() < m_maxEvents) {
        return false;
    }
    state.bannedUntil = now + m_banSeconds;
    state.refusals.clear();
    if (m_sources.size() > m_maxSources) {
        sweep(now);
    }
    return true;
}

bool SourceBanList::isBanned(const string &sourceKey, uint64_t now) const
{
    if (sourceKey.empty()) {
        return false;
    }
    lock_guard<mutex> guard(m_mutex);
    auto it = m_sources.find(sourceKey);
    if (it == m_sources.end()) {
        return false;
    }
    return it->second.bannedUntil > now;
}

void SourceBanList::sweep(uint64_t now)
{
    // the caller holds the lock (the sweep is called from recordRefusal)
    for (auto it = m_sources.begin(); it != m_sources.end();) {
        const SourceBan &state = it->second;
        if (state.bannedUntil <= now && state.lastSeen + m_windowSeconds < now) {
            it = m_sources.erase(it);
        } else {
            ++it;
        }
    }
}

}
}
