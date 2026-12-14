// 仅处理文件，无权访问 Authorization DB。由 emergency-recovery.sh 调用。
ObjC.import('Foundation');

const policyMechanism = 'KeyBridgeAuth:login';

function readRule(path) {
    const data = $.NSData.dataWithContentsOfFile(path);
    if (!data || data.isNil() || data.length === 0 || data.length > 1048576) throw Error('invalid rule size');
    const rule = $.NSPropertyListSerialization.propertyListWithDataOptionsFormatError(data, 0, null, null);
    if (!rule || rule.isNil() || !rule.isKindOfClass($.NSDictionary) ||
        ObjC.unwrap(rule.objectForKey('class')) !== 'evaluate-mechanisms') throw Error('invalid rule class');
    const mechanisms = rule.objectForKey('mechanisms');
    if (!mechanisms.isKindOfClass($.NSArray) || mechanisms.count === 0) throw Error('missing mechanisms');
    const chain = ObjC.deepUnwrap(mechanisms);
    if (!chain.every(item => typeof item === 'string' && item.trim() && !/[\x00-\x1f\x7f-\x9f]/.test(item))) {
        throw Error('invalid mechanisms');
    }
    return {rule, chain};
}

function validateNative(chain) {
    for (const anchor of ['loginwindow:login', 'builtin:authenticate']) {
        if (chain.filter(item => item === anchor || item === anchor + ',privileged').length !== 1) {
            throw Error('missing or ambiguous native login anchor');
        }
    }
    // 不猜测如何处理插件其他机制或变体；此时不能隔离仍被引用的 bundle。
    if (chain.some(item => /^keybridgeauth$/i.test(item.split(/[:,]/, 1)[0].trim()))) {
        throw Error('unexpected KeyBridgeAuth reference');
    }
}

function xml(rule) {
    return $.NSPropertyListSerialization.dataWithPropertyListFormatOptionsError(rule, $.NSPropertyListXMLFormat_v1_0, 0, null);
}

function equivalent(lhs, rhs, ignoreTimes) {
    const left = lhs.mutableCopy;
    const right = rhs.mutableCopy;
    for (const key of ignoreTimes) {
        left.removeObjectForKey(key);
        right.removeObjectForKey(key);
    }
    return xml(left).isEqualToData(xml(right));
}

function run(args) {
    const action = args[0];
    const current = readRule(args[1]);
    if (action === 'prepare') {
        const native = current.chain.filter(item => item !== policyMechanism);
        validateNative(native);
        let target = current.rule.mutableCopy;
        target.setObjectForKey($(native), 'mechanisms');
        if (args.length === 4) {
            // 快照只在与当前规则的最小修改等价时才可恢复。旧系统快照不可覆盖当前原生链或策略。
            const snapshot = readRule(args[3]);
            validateNative(snapshot.chain);
            if (!equivalent(snapshot.rule, target, ['modified'])) throw Error('snapshot would change unrelated rule fields');
            target = snapshot.rule;
        }
        if (!xml(target).writeToFileAtomically(args[2], false)) throw Error('cannot save target');
        return native.length === current.chain.length ? 'unchanged' : 'remove';
    }
    const expected = readRule(args[2]);
    if (action === 'verify') {
        validateNative(current.chain);
        // authd 自动更新 modified；该字段不属于登录策略。
        if (equivalent(current.rule, expected.rule, ['modified'])) return;
    } else if (action === 'unchanged' && equivalent(current.rule, expected.rule, [])) {
        return;
    }
    throw Error('login rule differs from expected');
}
