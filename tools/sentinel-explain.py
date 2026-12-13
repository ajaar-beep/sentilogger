#!/usr/bin/env python3
"""sentinel-explain: turn decrypted sentinel logs into a who/what/when digest.

usage: python3 sentinel-explain.py FILE [FILE...] [-o digest.md] [--rare N] [--max-rare 300]

Input: decrypted .txt (logcat threadtime lines, optionally with '===== name =====' section
markers and '##### item | feed=X | ok' snapshot sections). Stdlib only, streaming.
Every rule below is written against lines seen in real SM-A127F logs (2026-12-06);
rules are data (RULES / NOISE) so extend them as new lines show up.
"""
import argparse, collections, re, sys

LINE = re.compile(r'^(\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+(\d+)\s+(\d+) ([VDIWEF]) (.*?)\s*: (.*)$')
SECTION = re.compile(r'^===== (?:\d+_)?(\w+?)(?:\.txt)? =====')
ITEM = re.compile(r'^##### (\S+) \| feed=(\w) \| (ok|empty|fail.*)$')

# tags whose lines are known periodic/system chatter (counted, never listed)
NOISE = {
    'FastPrintWriter', 'BinderCallsStats', 'bauth_FPBAuthService', 'ImsServiceController',
    'DefaultPermGrantPolicy', 'KernelWakelockReader', 'BatteryStatsImpl', 'io_stats', 'SDHMS',
    'SDHMS:D', 'power_partial_wake_state', 'service_manager_stats', 'servicemanager',
    'hwservicemanager', 'android_os_HwBinder', 'LastMileLogger', 'QSClockBellTower',
    'android.system.suspend@1.0-service', 'BatteryExternalStatsWorker', 'RILJ', 'RILC',
    'SemTelephonyHandlerHelper', 'DeviceIdleController', 'device_idle_light_step',
    'MobileSignalController(0/2147483647)',
}

# (name, tag-regex or None, message-regex, severity, plain-English template using groups)
# severity: 3 = look at this, 2 = notable, 1 = routine
RULES = [
    ('proc-start', 'ActivityManager', r'^Start proc (\d+):(\S+?)/(\S+) for (.*)$', 2,
     'app process STARTED: {2} (pid {1}) because: {4}'),
    ('admin-suspend', 'DevicePolicyManager', r'^Packages subject to suspension: (.*)$', 3,
     'a device-admin app asked to SUSPEND {n1} packages: {1}'),
    ('admin-refuse', 'PackageManager', r'^Cannot suspend package "([^"]+)": (.*)$', 2,
     'suspend refused for {1}: {2}'),
    ('perm-denial', 'ActivityManager', r'^Permission Denial: (.*)$', 3, 'permission denied: {1}'),
    ('perm-denial2', None, r'^Permission Denial: (.*)$', 3, 'permission denied: {1}'),
    ('pkg-change', 'PackageManager', r'(?i)(install|uninstall|package (added|removed|replaced)|dexopt|delete package)', 3,
     'package change: {0}'),
    ('pkg-installer', 'PackageInstaller', r'.*', 3, 'package installer: {0}'),
    ('pkg-broadcast', None, r'(?i)android\.intent\.action\.PACKAGE_(ADDED|REMOVED|REPLACED|CHANGED)', 3,
     'package broadcast: {0}'),
    ('usb', r'Usb(Device|Port|Host)Manager|UsbService', r'^(?!Ignore missing legacy kernel path|USB HAL HIDL version).*$', 3,
     'USB event: {0}'),
    ('usb-gadget', None, r'(?i)(sys\.usb\.(config|state)|usb_state|ACTION_USB_(DEVICE|ACCESSORY)_ATTACHED)', 3, 'USB state: {0}'),
    ('sim', None, r'(?i)(SIM_STATE_CHANGED|iccState|UICC (card|removed|inserted)|EVT:(PRESENT|LOADED|READY|ABSENT)|simState=)', 3,
     'SIM/UICC change: {0}'),
    ('call', None, r'newState=(RINGING|OFFHOOK)', 3, 'phone call state: {0}'),
    ('sms', None, r'UNSOL_RESPONSE_NEW_SMS', 3, 'SMS received'),
    ('airplane', None, r'(?i)airplane mode (change|is)', 2, 'airplane mode: {0}'),
    ('adb', r'adbd|AdbService|AdbDebuggingManager', r'.*', 3, 'adb: {0}'),
    ('adb-setting', None, r'(?i)(adb_enabled|adb_wifi_enabled|wireless debugging)', 3, 'adb setting: {0}'),
    ('net-change', 'ConnectivityService', r'^NetworkReassignment : (?!no changes).*$', 3, 'default network changed: {0}'),
    ('vpn', None, r'(?i)\bvpn\b.*(start|stop|connect|establish|prepare)', 3, 'VPN: {0}'),
    ('screen', None, r'(?i)(screen_toggled|onStartedWakingUp|onFinishedGoingToSleep|Display Power: state=|keyguard (shown|hidden)|user.*unlocked)', 2,
     'screen/lock: {0}'),
    ('boot', None, r'(?i)(sys\.boot_completed|BOOT_COMPLETED|Booting)', 2, 'boot: {0}'),
    ('account', 'AccountManagerService', r'.*', 3, 'account: {0}'),
    ('finsky', r'Finsky|vending|PlayCommon', r'(?i)(install|download|verif|update|package)', 2, 'Play Store: {0}'),
    ('gms-job', None, r'gms_scheduler\*/([\w.]+)/([\w.]+)', 2, 'Google Play services job ran: {2}'),
    ('job', 'JobScheduler', r'(?i)(started|scheduled)', 1, 'job: {0}'),
    ('shell', None, r'^(?:am|pm|cmd|settings|dumpsys|input|svc|content)\b.*', 3, 'shell-style command: {0}'),
]
RULES = [(n, re.compile(t) if t else None, re.compile(m), s, tpl) for n, t, m, s, tpl in RULES]

AUDIT_AVC = re.compile(r'avc:\s+denied\s+\{ ([^}]+) \}.*?comm="?([^" ]+)"?.*?scontext=u:r:([\w]+):s0\S*\s+tcontext=u:object_r:(\w+):s0\s+tclass=(\w+)')
AUDIT_PROCTITLE = re.compile(r'proctitle=("?)([^"\s]+)\1')
UID_MAP = re.compile(r'\[UID\] (\d+), \[PackageName\] ([\w.]+)')
UNAME = re.compile(r'\bu(\d+)a(\d+)\b')


def decode_title(v):
    if re.fullmatch(r'[0-9A-F]+', v) and len(v) % 2 == 0:
        try:
            return bytes.fromhex(v).replace(b'\0', b' ').decode('utf-8', 'replace').strip()
        except ValueError:
            pass
    return v


NOTIF = re.compile(r'notification_enqueue: \[(\d+),\d+,([\w.]+),')
BARPKG = re.compile(r'\|([\w.]+)\|\d+\|null\|(\d+)')
STARTP = re.compile(r'Start proc (\d+):([\w.]+)/')


def prepass(files, uid_pkg, pid_pkg):
    """first pass so names are known even for lines logged before the process-start line"""
    for path in files:
        with open(path, errors='replace') as fh:
            for l in fh:
                for m in UID_MAP.finditer(l):
                    uid_pkg[int(m.group(1))] = m.group(2)
                m = NOTIF.search(l)
                if m:
                    uid_pkg[int(m.group(1))] = m.group(2)
                m = BARPKG.search(l)
                if m:
                    uid_pkg[int(m.group(2))] = m.group(1)
                m = STARTP.search(l)
                if m:
                    pid_pkg[int(m.group(1))] = m.group(2)


def annotate(text, uid_pkg):
    def f(m):
        uid = int(m.group(1)) if m.lastindex == 1 else 10000 + int(m.group(3))
        return m.group(0) + (f'[={uid_pkg[uid]}]' if uid in uid_pkg else '')
    return re.sub(r'(?<=uid=)(\d+)|\bu(\d+)a(\d+)\b', lambda m: (m.group(0) + (f'[={uid_pkg[int(m.group(1))]}]' if m.group(1) and int(m.group(1)) in uid_pkg else (f'[={uid_pkg[10000 + int(m.group(3))]}]' if m.group(3) and 10000 + int(m.group(3)) in uid_pkg else ''))), text)


def template(msg):
    msg = re.sub(r'0x[0-9a-fA-F]+', '0xN', msg)
    msg = re.sub(r'[0-9a-f]{8}-[0-9a-f-]{27}', 'UUID', msg)
    return re.sub(r'\d+', 'N', msg)[:200]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('files', nargs='+')
    ap.add_argument('-o', '--out', default='-')
    ap.add_argument('--rare', type=int, default=3, help='templates seen <= N times are listed as "rare"')
    ap.add_argument('--max-rare', type=int, default=300)
    a = ap.parse_args()

    pid_pkg, uid_pkg = {}, {}
    prepass(a.files, uid_pkg, pid_pkg)
    events = []  # (sev, time, who_pid, name, text)
    noise = collections.Counter()
    tmpl = collections.Counter(); tmpl_first = {}
    avc = collections.Counter(); avc_first = {}
    titles = collections.Counter(); title_first = {}
    first = last = None
    n_lines = n_cont = 0
    sections = collections.Counter(); items = collections.Counter(); item_fail = {}
    snapshot_flags = []
    feed_events = []
    section = None; cur_item = None

    def who(pid, tag):
        p = pid_pkg.get(pid)
        return p or f'pid {pid}'

    for path in a.files:
        with open(path, errors='replace') as fh:
            for raw in fh:
                l = raw.rstrip('\n')
                m = SECTION.match(l)
                if m:
                    section = m.group(1); sections[section] += 1; cur_item = None; continue
                if l.startswith('FEED-LOST') or l.startswith('FEED-BACK') or l.startswith('GAP') or l.startswith('LOG-CMD-FAIL'):
                    feed_events.append(l[:240]); continue
                m = ITEM.match(l)
                if m:
                    cur_item = m.group(1); items[(m.group(1), m.group(2), m.group(3).split(':')[0].strip())] += 1
                    if m.group(3).startswith('fail'):
                        item_fail[m.group(1)] = m.group(3)[:200]
                    continue
                if section in ('conn_light', 'conn_heavy') and cur_item:
                    if re.search(r'host_connected=true|USB powered: true|  connected=true|configured=true', l):
                        snapshot_flags.append(f'{cur_item}: {l.strip()}')
                    for um in UID_MAP.finditer(l):
                        uid_pkg[int(um.group(1))] = um.group(2)
                    continue
                m = LINE.match(l)
                if not m:
                    n_cont += 1
                    for um in UID_MAP.finditer(l):
                        uid_pkg[int(um.group(1))] = um.group(2)
                    continue
                n_lines += 1
                ts, pid, tid, lvl, tag, msg = m.group(1), int(m.group(2)), m.group(3), m.group(4), m.group(5), m.group(6)
                first = first or ts; last = ts
                for um in UID_MAP.finditer(msg):
                    uid_pkg[int(um.group(1))] = um.group(2)
                if tag == 'audit':
                    am = AUDIT_AVC.search(msg)
                    if am:
                        k = f'{am.group(3)} {am.group(1).strip()} {am.group(4)}:{am.group(5)} (comm {am.group(2)})'
                        avc[k] += 1; avc_first.setdefault(k, ts)
                    pm = AUDIT_PROCTITLE.search(msg)
                    if pm:
                        t = decode_title(pm.group(2)); titles[t] += 1; title_first.setdefault(t, ts)
                    continue
                if tag == 'ActivityManager':
                    sm = re.match(r'^Start proc (\d+):(\S+?)/(\S+) for (.*)$', msg)
                    if sm:
                        pid_pkg[int(sm.group(1))] = sm.group(2)
                if tag in NOISE or tag.startswith('Tile.') or tag in ('Watchdog', 'dvm_lock_sample', 'SEM_RILJ', 'NetworkController'):
                    noise[tag] += 1; continue
                hit = False
                for name, tre, mre, sev, tpl in RULES:
                    if tre is not None and not tre.search(tag):
                        continue
                    mm = mre.search(msg)
                    if not mm:
                        continue
                    groups = (mm.group(0),) + mm.groups()
                    g = {str(i): (v if v is not None else '') for i, v in enumerate(groups)}
                    g['n1'] = str(len(g.get('1', '').split(',')))
                    try:
                        text = tpl.format(**g)
                    except (KeyError, IndexError):
                        text = msg
                    events.append((sev, ts, pid, name, tag, annotate(text, uid_pkg)[:(1500 if name == 'admin-suspend' else 400)]))
                    hit = True
                    break
                if not hit:
                    t = tag + ': ' + template(msg)
                    tmpl[t] += 1; tmpl_first.setdefault(t, (ts, pid, l[:240]))

    out = open(a.out, 'w') if a.out != '-' else sys.stdout
    w = lambda s='': print(s, file=out)
    w('# sentinel digest')
    w(f'window: {first} -> {last}  | logcat lines: {n_lines}  | continuation lines: {n_cont}')
    w(f'sections: ' + ', '.join(f'{k}={v}' for k, v in sections.items()))
    w()
    w('## 1. Things that happened (who / what / when)')
    ev = sorted(events, key=lambda e: e[1])
    if not ev:
        w('(none matched a rule)')
    seen = collections.Counter()
    for sev, ts, pid, name, tag, text in ev:
        key = (name, re.sub(r'\d+', 'N', text)[:80])
        seen[key] += 1
        if seen[key] > 3:
            continue
        who_ = pid_pkg.get(pid) or f'pid {pid}'
        w(f'- [{"!!!" if sev == 3 else "!!" if sev == 2 else "!"}] {ts}  {who_:<32} {name}: {text}')
    for (name, t), c in seen.items():
        if c > 3:
            w(f'  ... "{name}: {t}" repeated {c} times in total (first 3 shown)')
    w()
    w('## 2. Commands recorded by the audit log (proctitle)')
    for t, c in titles.most_common():
        w(f'- {title_first[t]}  x{c}  {t}')
    if not titles:
        w('(none)')
    w()
    w('## 3. SELinux denials (who tried something it may not do)')
    for k, c in avc.most_common(30):
        w(f'- x{c}  first {avc_first[k]}  {k}')
    if not avc:
        w('(none)')
    w()
    w('## 4. Snapshot sections')
    w('USB/power flags set to true: ' + ('; '.join(snapshot_flags[:10]) if snapshot_flags else 'none'))
    for (n, f, st), c in sorted(items.items()):
        if st != 'ok':
            w(f'- {n} feed={f} {st} x{c}' + (f'  [{item_fail.get(n, "")}]' if n in item_fail else ''))
    w(f'items ok: {sum(c for (n, f, st), c in items.items() if st == "ok")}')
    w()
    w('## 5. Feed / gap events')
    for e in feed_events[:50]:
        w('- ' + e)
    if not feed_events:
        w('(none)')
    w()
    w('## 6. Suppressed known chatter (count only)')
    for t, c in noise.most_common():
        w(f'- {t}: {c}')
    w()
    w(f'## 7. Rare unclassified lines (template seen <= {a.rare} times; the likeliest place for surprises)')
    rare = [(t, c) for t, c in tmpl.items() if c <= a.rare]
    rare.sort(key=lambda x: tmpl_first[x[0]][0])
    for t, c in rare[:a.max_rare]:
        ts, pid, line = tmpl_first[t]
        w(f'- x{c} {ts} {pid_pkg.get(pid, "pid " + str(pid))}: {line[19:]}')
    if len(rare) > a.max_rare:
        w(f'... {len(rare) - a.max_rare} more rare templates not shown (raise --max-rare)')
    w()
    w(f'## 8. Frequent unclassified templates (top 25 of {len(tmpl) - len(rare)})')
    for t, c in tmpl.most_common(60):
        if c > a.rare:
            w(f'- x{c} {t}')
    w()
    w('Limits: logcat records only what apps/services chose to log; pid->app names exist only for processes that')
    w('started inside the window; no match is not proof of absence.')


if __name__ == '__main__':
    main()
