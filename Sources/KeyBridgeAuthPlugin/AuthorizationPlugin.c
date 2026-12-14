#include <Security/AuthorizationPlugin.h>
#include <Security/SecBase.h>
#include <stdlib.h>
#include <string.h>

extern int32_t KeyBridgeMatchesMechanism(const char *identifier);
extern void *KeyBridgeMechanismCreate(const char *identifier,
                                      const AuthorizationCallbacks *callbacks,
                                      AuthorizationEngineRef engine,
                                      int32_t hasContextIO);
extern void KeyBridgeMechanismInvoke(void *handle);
extern void KeyBridgeMechanismDeactivate(void *handle);
extern void KeyBridgeMechanismDestroy(void *handle);

typedef struct {
    AuthorizationCallbacks callbacks;
} Plugin;

typedef struct {
    AuthorizationCallbacks callbacks;
    AuthorizationEngineRef engine;
    void *swiftHandle;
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
    Mechanism *mechanism = calloc(1, sizeof(*mechanism));
    if (!mechanism) return errSecAllocate;
    mechanism->callbacks = ((const Plugin *)plugin)->callbacks;
    mechanism->engine = engine;
    int32_t hasIO = (mechanism->callbacks.GetContextValue != NULL &&
                     mechanism->callbacks.GetHintValue != NULL &&
                     mechanism->callbacks.SetHintValue != NULL) ? 1 : 0;
    mechanism->swiftHandle = KeyBridgeMechanismCreate(identifier, &mechanism->callbacks, engine, hasIO);
    if (!mechanism->swiftHandle) {
        free(mechanism);
        return errSecAllocate;
    }
    *output = mechanism;
    return errSecSuccess;
}

static OSStatus invoke(AuthorizationMechanismRef ref) {
    if (!ref) return errSecParam;
    Mechanism *mechanism = (Mechanism *)ref;
    KeyBridgeMechanismInvoke(mechanism->swiftHandle);
    return errSecSuccess;
}

static OSStatus deactivate(AuthorizationMechanismRef ref) {
    if (!ref) return errSecParam;
    Mechanism *mechanism = (Mechanism *)ref;
    KeyBridgeMechanismDeactivate(mechanism->swiftHandle);
    return mechanism->callbacks.DidDeactivate(mechanism->engine);
}

static OSStatus destroyMechanism(AuthorizationMechanismRef ref) {
    if (!ref) return errSecParam;
    Mechanism *mechanism = (Mechanism *)ref;
    if (mechanism->swiftHandle) {
        KeyBridgeMechanismDestroy(mechanism->swiftHandle);
        mechanism->swiftHandle = NULL;
    }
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
    Plugin *plugin = calloc(1, sizeof(*plugin));
    if (!plugin) return errSecAllocate;
    plugin->callbacks = *callbacks;
    *output = plugin;
    *outInterface = &interface;
    return errSecSuccess;
}
