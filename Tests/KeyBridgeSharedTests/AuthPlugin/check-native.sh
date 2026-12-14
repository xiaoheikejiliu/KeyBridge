#!/bin/bash
# 在普通测试进程内调用已构建的 bundle；不加载系统插件、访问凭据或修改 auth.db。
set -eu
bundle=${1:-DerivedData/Build/Products/Debug/KeyBridgeAuth.bundle/Contents/MacOS/KeyBridgeAuth}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
xcrun clang -x c -o "$work/check" - <<'EOF'
#include <Security/AuthorizationPlugin.h>
#include <assert.h>
#include <dlfcn.h>

struct engine { unsigned results, deactivated; };
static OSStatus result(AuthorizationEngineRef ref, AuthorizationResult value) {
    struct engine *engine = (struct engine *)ref;
    assert(!engine->deactivated && !engine->results && value == kAuthorizationResultAllow);
    engine->results++;
    return 0;
}
static OSStatus deactivate(AuthorizationEngineRef ref) {
    ((struct engine *)ref)->deactivated++;
    return 0;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    assert(lib);
    __typeof__(&AuthorizationPluginCreate) create = dlsym(lib, "AuthorizationPluginCreate");
    assert(create);
    AuthorizationCallbacks callbacks = { .version = kAuthorizationCallbacksVersion,
        .SetResult = result, .DidDeactivate = deactivate };
    AuthorizationPluginRef plugin = NULL;
    const AuthorizationPluginInterface *ops = NULL;
    assert(!create(&callbacks, &plugin, &ops));
    const char *names[] = {"login", "apply"};
    for (unsigned i = 0; i < 2; i++) {
        for (unsigned invoke = 0; invoke < 2; invoke++) {
            struct engine state = {0};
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
    dlclose(lib);
    return 0;
}
EOF
"$work/check" "$bundle"
