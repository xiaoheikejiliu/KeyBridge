#include <Security/AuthorizationPlugin.h>
#include <Security/SecBase.h>
#include <stdlib.h>

extern int32_t KeyBridgeMatchesMechanism(const char *identifier);

// 只保留完成本机制所需的回调。宿主不是受信凭据会话，不读取或改写用户上下文。
typedef struct {
    OSStatus (*result)(AuthorizationEngineRef, AuthorizationResult);
    OSStatus (*deactivated)(AuthorizationEngineRef);
} Plugin;

typedef struct {
    Plugin callbacks;
    AuthorizationEngineRef engine;
} Mechanism;

static OSStatus destroyPlugin(AuthorizationPluginRef plugin) {
    free(plugin);
    return errSecSuccess;
}

static OSStatus createMechanism(AuthorizationPluginRef plugin, AuthorizationEngineRef engine,
                                AuthorizationMechanismId identifier, AuthorizationMechanismRef *output) {
    *output = NULL;
    if (!KeyBridgeMatchesMechanism(identifier)) return errSecParam;
    Mechanism *mechanism = malloc(sizeof(*mechanism));
    if (!mechanism) return errSecAllocate;
    mechanism->callbacks = *(const Plugin *)plugin;
    mechanism->engine = engine;
    *output = mechanism;
    return errSecSuccess;
}

static OSStatus invoke(AuthorizationMechanismRef ref) {
    // 每次 Invoke 都同步提交一次，无网络、UI 或待取消任务。仍由下游验证本地密码。
    const Mechanism *mechanism = ref;
    return mechanism->callbacks.result(mechanism->engine, kAuthorizationResultAllow);
}

static OSStatus deactivate(AuthorizationMechanismRef ref) {
    // 没有挂起结果；重复 SetResult 会破坏系统回调契约。
    const Mechanism *mechanism = ref;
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
    *output = NULL;
    *outInterface = NULL;
    Plugin *plugin = malloc(sizeof(*plugin));
    if (!plugin) return errSecAllocate;
    plugin->result = callbacks->SetResult;
    plugin->deactivated = callbacks->DidDeactivate;
    *output = plugin;
    *outInterface = &interface;
    return errSecSuccess;
}
