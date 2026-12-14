 

#ifndef __WAAP_H__
#define __WAAP_H__

#include <memory>

#include "singleton.h"
#include "../security_apps/waap/waap_clib/BehaviorWindow.h"
#include "../security_apps/waap/waap_clib/SourceBan.h"
#include "i_mainloop.h"
#include "i_table.h"
#include "i_static_resources_handler.h"
#include "http_inspection_events.h"
#include "i_instance_awareness.h"
#include "table_opaque.h"
#include "component.h"

// forward decleration
class I_Telemetry;
class I_DeepAnalyzer;
class I_WaapAssetStatesManager;

class I_Messaging;
class I_AgentDetails;
class I_Encryptor;
class I_WaapModelResultLogger;

const std::string WAAP_APPLICATION_NAME = "waap application";

class WaapComponent
        :
    public Component,
    Singleton::Consume<I_StaticResourcesHandler>,
    Singleton::Consume<I_MainLoop>,
    Singleton::Consume<I_TimeGet>,
    Singleton::Consume<I_Table>,
    Singleton::Consume<I_Telemetry>,
    Singleton::Consume<I_DeepAnalyzer>,
    Singleton::Consume<I_InstanceAwareness>,
    Singleton::Consume<I_WaapAssetStatesManager>,
    Singleton::Consume<I_AgentDetails>,
    Singleton::Consume<I_Messaging>,
    Singleton::Consume<I_Encryptor>,
    Singleton::Consume<I_Environment>,
    Singleton::Consume<I_WaapModelResultLogger>
{
public:
    WaapComponent();
    ~WaapComponent();

    void preload();

    // NginxionS: the window of the behavior of a client (the scanners and the fuzzers are seen by it,
    // not by the words of one request)
    Waap::Behavior::Window &getBehaviorWindow();
    // NginxionS: the ban of a source by the agent itself (waap_clib/SourceBan.h)
    Waap::SourceBan::SourceBanList &getSourceBanList();

    void init();
    void fini();

private:
    class Impl;
    std::unique_ptr<Impl> pimpl;
};

#endif // __WAAP_H__
