#!/bin/bash
# 在普通测试进程内调用已构建的 bundle；不加载系统插件、不修改 auth.db。
set -eu
bundle=${1:-DerivedData/Build/Products/Debug/KeyBridgeAuth.bundle/Contents/MacOS/KeyBridgeAuth}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
xcrun clang -x c -o "$work/check" - <<'EOF'
#include <Security/AuthorizationPlugin.h>
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

struct engine {
    pthread_mutex_t mu;
    unsigned results;
    unsigned deactivated;
    unsigned cleared_intent;
    unsigned cleared_secret;
    AuthorizationResult last_result;
};
static OSStatus result_cb(AuthorizationEngineRef ref, AuthorizationResult value) {
    struct engine *engine = (struct engine *)ref;
    pthread_mutex_lock(&engine->mu);
    assert(!engine->deactivated && !engine->results && value == kAuthorizationResultAllow);
    engine->results++;
    engine->last_result = value;
    pthread_mutex_unlock(&engine->mu);
    return 0;
}
static OSStatus deactivate_cb(AuthorizationEngineRef ref) {
    struct engine *engine = (struct engine *)ref;
    pthread_mutex_lock(&engine->mu);
    engine->deactivated++;
    pthread_mutex_unlock(&engine->mu);
    return 0;
}
static OSStatus get_ctx_empty(AuthorizationEngineRef ref, AuthorizationString key,
                              AuthorizationContextFlags *flags, const AuthorizationValue **value) {
    (void)ref; (void)key; (void)flags; (void)value;
    return errAuthorizationInternal;
}
static OSStatus get_hint_empty(AuthorizationEngineRef ref, AuthorizationString key,
                               const AuthorizationValue **value) {
    (void)ref; (void)key; (void)value;
    return errAuthorizationInternal;
}
static OSStatus set_hint_track(AuthorizationEngineRef ref, AuthorizationString key,
                               const AuthorizationValue *value) {
    struct engine *engine = (struct engine *)ref;
    pthread_mutex_lock(&engine->mu);
    if (value && value->length == 0) {
        if (strcmp(key, "com.keybridge.auth.stage-intent") == 0) engine->cleared_intent++;
        if (strcmp(key, "com.keybridge.auth.old-credential") == 0) engine->cleared_secret++;
    }
    pthread_mutex_unlock(&engine->mu);
    return 0;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    assert(lib);
    __typeof__(&AuthorizationPluginCreate) create = dlsym(lib, "AuthorizationPluginCreate");
    assert(create);

    // 1) 最小 ABI 回调：同步单次 SetResult 与重复 invoke/deactivate 防护
    AuthorizationCallbacks minimal = { .version = kAuthorizationCallbacksVersion,
        .SetResult = result_cb, .DidDeactivate = deactivate_cb };
    AuthorizationPluginRef plugin = NULL;
    const AuthorizationPluginInterface *ops = NULL;
    assert(!create(&minimal, &plugin, &ops));
    const char *names[] = {"login", "apply"};
    for (unsigned i = 0; i < 2; i++) {
        for (unsigned invoke = 0; invoke < 2; invoke++) {
            struct engine state = { .mu = PTHREAD_MUTEX_INITIALIZER };
            AuthorizationEngineRef engine = (AuthorizationEngineRef)&state;
            AuthorizationMechanismRef mech = NULL;
            assert(ops->MechanismCreate(plugin, engine, "unknown", &mech) != 0 && !mech);
            assert(!ops->MechanismCreate(plugin, engine, names[i], &mech));
            if (invoke) {
                assert(!ops->MechanismInvoke(mech));
                assert(!ops->MechanismInvoke(mech));
            }
            assert(!ops->MechanismDeactivate(mech));
            assert(!ops->MechanismInvoke(mech));
            assert(!ops->MechanismDestroy(mech));
            assert(state.results == invoke && state.deactivated == 1);
        }
    }
    assert(!ops->PluginDestroy(plugin));

    // 2) 含完整上下文/Hint 回调：空上下文安全 fail-open 放行且清空私有 Hint 键
    AuthorizationCallbacks full = { .version = kAuthorizationCallbacksVersion,
        .SetResult = result_cb, .DidDeactivate = deactivate_cb,
        .GetContextValue = get_ctx_empty, .GetHintValue = get_hint_empty, .SetHintValue = set_hint_track };
    assert(!create(&full, &plugin, &ops));
    for (unsigned i = 0; i < 2; i++) {
        struct engine state = { .mu = PTHREAD_MUTEX_INITIALIZER };
        AuthorizationEngineRef engine = (AuthorizationEngineRef)&state;
        AuthorizationMechanismRef mech = NULL;
        assert(!ops->MechanismCreate(plugin, engine, names[i], &mech));
        assert(!ops->MechanismInvoke(mech));
        for (unsigned wait = 0; wait < 200; wait++) {
            pthread_mutex_lock(&state.mu);
            unsigned r = state.results;
            pthread_mutex_unlock(&state.mu);
            if (r > 0) break;
            usleep(10000);
        }
        assert(!ops->MechanismDeactivate(mech));
        assert(!ops->MechanismDestroy(mech));
        assert(state.results == 1 && state.deactivated == 1);
        assert(state.cleared_intent >= 1 && state.cleared_secret >= 1);
    }
    assert(!ops->PluginDestroy(plugin));
    dlclose(lib);
    return 0;
}
EOF
"$work/check" "$bundle"
echo "PASS: KeyBridgeAuth.bundle 原生 ABI 与上下文清零夹具验证通过"
