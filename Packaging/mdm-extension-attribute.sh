#!/bin/bash
# 只读 M12 健康快照；不依赖 Python、jq 或 Xcode。
set -u
health_file=${KEYBRIDGE_HEALTH_FILE:-'/Library/Application Support/KeyBridge/health.json'}
summary=$(/usr/bin/perl -T - "$health_file" 2>/dev/null <<'PERL'
use strict;
use warnings;
use Fcntl qw(O_RDONLY O_NOFOLLOW O_NONBLOCK);
use JSON::PP qw(decode_json encode_json);
use Time::Local qw(timegm_modern);

sub load_health {
    my ($path) = @_;
    sysopen my $file, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK or return;
    return unless -f $file;
    my $bytes = '';
    while (length($bytes) <= 8192) {
        my $n = sysread($file, $bytes, 8193 - length($bytes), length($bytes));
        return unless defined $n;
        last if $n == 0;
    }
    return if length($bytes) > 8192;
    return decode_json($bytes);
}

# 对重新编码后的 JSON 标量做白名单匹配，以区分字符串、数字和布尔值。
sub token {
    my ($value, $allowed) = @_;
    return unless defined($value) && !ref($value);
    return $1 if encode_json($value) =~ /\A"($allowed)"\z/;
    return;
}

sub timestamp {
    my ($value) = @_;
    my $s = token($value, qr/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z/);
    return unless defined $s;
    my ($y, $m, $d, $h, $min, $sec) = $s =~ /([0-9]+)/g;
    return if $y < 1970;
    timegm_modern($sec, $min, $h, $d, $m - 1, $y);  # 拒绝越界日期
    return $s;
}

sub summarize {
    my ($j) = @_;
    return unless ref($j) eq 'HASH' && encode_json($j->{schemaVersion}) eq '1'
        && token($j->{clientVersion}, qr/[0-9]{1,6}(?:\.[0-9]{1,6}){2}/) && timestamp($j->{updatedAt});
    my $kerberos = token($j->{kerberosStatus}, qr/healthy|expired|unavailable|unknown/);
    my $authdb = token($j->{authDBStatus}, qr/healthy|drifted|unknown/);
    my $network = token($j->{networkMode}, qr/online|offline|unknown/);
    return unless defined($kerberos) && defined($authdb) && defined($network);
    my $errors = $j->{recentErrorCodes};
    return unless ref($errors) eq 'ARRAY' && @$errors <= 16;
    for my $code (@$errors) {
        return unless token($code, qr/invalidConfiguration|authenticationFailed|policyRejected|directoryUnavailable|networkUnavailable|timedOut|localAccountFailed|syncFailed|migrationFailed|authDBMismatch|selfHealFailed|unauthorizedCaller|rateLimited|internalFailure|fileVaultVerificationFailed|fileVaultRefreshFailed|keychainNotUpdated/);
    }
    my $outcome = token($j->{lastSyncOutcome}, qr/success|failure|degraded|blocked/);
    my $sync = timestamp($j->{lastSyncAt});
    my $days = encode_json($j->{passwordDaysRemaining});
    return if defined($j->{lastSyncOutcome}) && !defined($outcome);
    return if defined($j->{lastSyncAt}) && !defined($sync);
    return if defined($j->{lastSelfHealAt}) && !timestamp($j->{lastSelfHealAt});
    return unless $days eq 'null' || $days =~ /\A-?[0-9]{1,19}\z/;
    my $status = 'UNKNOWN';
    if ($kerberos =~ /\A(?:expired|unavailable)\z/ || $authdb eq 'drifted' || $network eq 'offline'
        || (defined($outcome) && $outcome ne 'success') || ($days ne 'null' && $days <= 0)) {
        $status = 'DEGRADED';
    } elsif ($kerberos eq 'healthy' && $authdb eq 'healthy' && $network eq 'online'
        && ($outcome // '') eq 'success' && defined($sync)) {
        $status = 'OK';
    }
    $days = 'unknown' if $days eq 'null';
    $sync //= 'unknown';
    return "$status|days=$days|authdb=$authdb|sync=$sync";
}

my $summary = eval { summarize(load_health($ARGV[0])) };
print $summary if defined $summary;
PERL
) || summary=''
printf '<result>%s</result>\n' "${summary:-UNKNOWN|days=unknown|authdb=unknown|sync=unknown}"
