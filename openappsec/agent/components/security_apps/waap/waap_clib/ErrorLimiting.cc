 

#include "WaapAssetState.h"
#include "waap.h"
#include <string>
#include <chrono>
#include <memory>
#include <cereal/types/vector.hpp>
#include <cereal/types/unordered_map.hpp>
#include <cereal/archives/json.hpp>
#include "ErrorLimiting.h"

namespace Waap
{
namespace ErrorLimiting
{

bool
ErrorLimiter::getErrorLimitingEnforcementStatus(){
    return m_errorLimiting.enable;
}

// NginxionS: the source is already in a quarantine (set by a wave of the answers 404): every request of it is
// blocked while the quarantine lasts, not only the answers 404 that triggered it
bool isBlocked(
    const std::string& sourceIdentifier,
    const std::string& uriStr,
    const std::shared_ptr<WaapAssetState>& pWaapAssetState)
{
    std::shared_ptr<Waap::RateLimiting::State> errorLimitingState = pWaapAssetState->getErrorLimitingState();
    if (!errorLimitingState) {
        return false;
    }

    I_TimeGet* timer = Singleton::Consume<I_TimeGet>::by<WaapComponent>();
    std::chrono::seconds now = std::chrono::duration_cast<std::chrono::seconds>(timer->getMonotonicTime());
    return errorLimitingState->isBlocked(sourceIdentifier, uriStr, now);
}

bool enforce(
    const std::string& sourceIdentifier,
    const std::string& uriStr,
    const std::shared_ptr<WaapAssetState>& pWaapAssetState,
    bool& log)
    {

    dbgTrace(D_WAAP) << "ErrorLimiting::enforce:: response code: 404 :: error Limiting.";

    // Get current clock time
    I_TimeGet* timer = Singleton::Consume<I_TimeGet>::by<WaapComponent>();

    // The error limiting state tracks error limiting information for all sources
    std::shared_ptr<Waap::RateLimiting::State> errorLimitingState = pWaapAssetState->getErrorLimitingState();

    std::chrono::seconds now = std::chrono::duration_cast<std::chrono::seconds>(timer->getMonotonicTime());
    if (errorLimitingState && (errorLimitingState->execute(sourceIdentifier, uriStr, now, log) == false)) {
        // block request due to error limiting
        return true;
    }

    return false;
}

}
}
