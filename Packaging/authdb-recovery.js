// 仅处理文件，无权访问 Authorization DB。由 emergency-recovery.sh 调用。
ObjC.import('Foundation');

const knownMechanisms = new Set(['KeyBridgeAuth:login', 'KeyBridgeAuth:apply,privileged']);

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
    function position(anchor) {
        const matches = chain.filter(item => item.split(',', 1)[0].trim() === anchor);
        if (matches.length !== 1 || (matches[0] !== anchor && matches[0] !== anchor + ',privileged')) {
            throw Error('missing or ambiguous native login anchor');
        }
        return chain.indexOf(matches[0]);
    }
    if (position('loginwindow:login') >= position('builtin:authenticate')) {
        throw Error('reversed native login anchors');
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

function withoutPlugin(current) {
    const native = current.chain.filter(item => !knownMechanisms.has(item));
    validateNative(native);
    const rule = current.rule.mutableCopy;
    rule.setObjectForKey($(native), 'mechanisms');
    return {rule, chain: native};
}

function save(rule, path) {
    const data = xml(rule);
    if (!data || data.isNil() || !data.writeToFileAtomically(path, true)) throw Error('cannot save target');
}

function run(args) {
    const action = args[0];
    if (action === 'select-snapshot' && args.length === 4) {
        const expected = readRule(args[1]);
        validateNative(expected.chain);
        let snapshot;
        try {
            snapshot = readRule(args[2]);
            validateNative(snapshot.chain);
        } catch (_) {
            return 'skip';
        }
        // 快照只在与最小修改等价时才可恢复。保存错误不同于快照不匹配，必须中止。
        if (!equivalent(snapshot.rule, expected.rule, ['modified'])) return 'skip';
        save(snapshot.rule, args[3]);
        return 'selected';
    }
    if (args.length !== 3) throw Error('invalid arguments');
    const current = readRule(args[1]);
    if (action === 'prepare') {
        const target = withoutPlugin(current);
        save(target.rule, args[2]);
        return target.chain.length === current.chain.length ? 'unchanged' : 'remove';
    }
    const expected = readRule(args[2]);
    if (action === 'validate-target') {
        validateNative(current.chain);
        if (equivalent(current.rule, withoutPlugin(expected).rule, ['modified'])) return;
    }
    if (action === 'verify') {
        validateNative(current.chain);
        // authd 自动更新 modified；该字段不属于登录策略。
        if (equivalent(current.rule, expected.rule, ['modified'])) return;
    } else if (action === 'unchanged' && equivalent(current.rule, expected.rule, [])) {
        return;
    }
    throw Error('login rule differs from expected');
}
