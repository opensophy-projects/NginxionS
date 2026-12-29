#include "SourceBan.h"

#include <fstream>

using namespace std;

namespace {

// NginxionS: source bans of the agent are projected to the host edge (nftables/XDP) as one JSON object per line.
// The file lives in the shared appsec-logs volume; the backend tails it and calls edge POST /bans. If the file is
// not writable or no edge is present, the agent ban still works locally and the failure is silent.
string jsonEscape(const string &value)
{
    string out;
    out.reserve(value.size() + 8);
    for (char c : value) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    out += ' ';
                } else {
                    out += c;
                }
        }
    }
    return out;
}

void writeBanEvent(const string &source, uint64_t ttlSeconds)
{
    // Fixed path inside the shared appsec-logs volume; never taken from the environment (CodeQL path-injection).
    static const char *const kEventFile = "/var/log/nano_agent/nginxions-source-bans.jsonl";
    ofstream out(kEventFile, ios::app);
    if (!out) {
        return;
    }
    out << "{\"src\":\"" << jsonEscape(source) << "\",\"ttlSeconds\":" << ttlSeconds
        << ",\"source\":\"openappsec\"}\n";
    out.flush();
}

} // namespace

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
    writeBanEvent(sourceKey, m_banSeconds);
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
