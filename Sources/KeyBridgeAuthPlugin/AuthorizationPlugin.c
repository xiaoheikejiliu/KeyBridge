#include <Security/AuthorizationPlugin.h>
#include <Security/SecBase.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <stdbool.h>

extern int32_t KeyBridgeMatchesMechanism(const char *identifier);

// 只保留完成本机制所需的回调。宿主不是受信凭据会话，不读取或改写用户上下文。
typedef struct {
    OSStatus (*result)(AuthorizationEngineRef, AuthorizationResult);
    OSStatus (*deactivated)(AuthorizationEngineRef);
} Plugin;

typedef struct {
    Plugin callbacks;
    AuthorizationEngineRef engine;
    atomic_bool finished;
} Mechanism;

static OSStatus destroyPlugin(AuthorizationPluginRef plugin) {
    free(plugin);
    return errSecSuccess;
}

static OSStatus createMechanism(AuthorizationPluginRef plugin, AuthorizationEngineRef engine,
                                AuthorizationMechanismId identifier, AuthorizationMechanismRef *output) {
    if (!output) return errSecParam;
    *output = NULL;
    if (!plugin || !engine || !identifier || !KeyBridgeMatchesMechanism(identifier)) return errSecParam;
    Mechanism *mechanism = malloc(sizeof(*mechanism));
    if (!mechanism) return errSecAllocate;
    mechanism->callbacks = *(const Plugin *)plugin;
    mechanism->engine = engine;
    atomic_init(&mechanism->finished, false);
    *output = mechanism;
    return errSecSuccess;
}

static OSStatus invoke(AuthorizationMechanismRef ref) {
    // 无待落地意图：同步放行；重复 invoke 或已 deactivate 均不重发结果。
    Mechanism *mechanism = ref;
    if (atomic_exchange(&mechanism->finished, true)) return errSecSuccess;
    return mechanism->callbacks.result(mechanism->engine, kAuthorizationResultAllow);
}

static OSStatus deactivate(AuthorizationMechanismRef ref) {
    // 没有挂起结果；重复 SetResult 会破坏系统回调契约。
    Mechanism *mechanism = ref;
    atomic_store(&mechanism->finished, true);
    return mechanism->callbacks.deactivated(mechanism->engine);
}

static OSStatus destroyMechanism(AuthorizationMechanismRef mechanism) {
    free(mechanism);
    return errSecSuccess;
}

static const AuthorizationPluginInterface interface = {
    .version = kAuthorizationPluginInterfaceVersion,
    .PluginDestroy = destroyPlugin,
    .MechanismCreate = createMechanism,
    .MechanismInvoke = invoke,
    .MechanismDeactivate = deactivate,
    .MechanismDestroy = destroyMechanism,
};

__attribute__((visibility("default")))
OSStatus AuthorizationPluginCreate(const AuthorizationCallbacks *callbacks, AuthorizationPluginRef *output,
                                   const AuthorizationPluginInterface **outInterface) {
    if (!output || !outInterface) return errSecParam;
    *output = NULL;
    *outInterface = NULL;
    if (!callbacks || !callbacks->SetResult || !callbacks->DidDeactivate) return errSecParam;
    Plugin *plugin = malloc(sizeof(*plugin));
    if (!plugin) return errSecAllocate;
    plugin->result = callbacks->SetResult;
    plugin->deactivated = callbacks->DidDeactivate;
    *output = plugin;
    *outInterface = &interface;
    return errSecSuccess;
}
