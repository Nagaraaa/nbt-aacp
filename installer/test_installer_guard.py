# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Valentin Radu
"""The installer's safety net (user 2026-12-07): python installer/test_installer_guard.py

A stand-in head unit (no SSH) runs the real install, uninstall and "Save diagnostic logs" with the payload in
installer/payload: every command they send must pass the check, the slot cleanup must not see '.' and '..' (the head
unit's ls lists them for root), and the dry run must send only commands that read. Then the commands the check must
refuse: the two of the 2026-12-07 slot cleanup and others outside our folders. Last the personal data "Save diagnostic
logs" removes from the zip."""
import os
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nbt_aa_installer as m  # noqa: E402

FAILED = []


def check(ok, what):
    print(('ok    ' if ok else 'FAIL  ') + what)
    if not ok:
        FAILED.append(what)


class StandIn(m.Nbt):
    """The head unit as the installer sees it: files written with cat, read back, renamed; ls lists '.' and '..'."""

    def __init__(self, dry_run=False):   # no SSH
        self.log = lambda text: None
        self.root = ''
        self.dry_run = dry_run
        self.files = {m.RT_DIR + '/slot-a/old_program': b'x'}
        self.sent = []

    def execute(self, command, stdin, timeout, check):
        self.sent.append(command)
        words = command.split()
        if command.startswith('cat > '):
            self.files[command[7:-1]] = bytes(stdin)
            return 0, b'', b''
        if command.startswith("cat '"):
            path = command[5:-1]
            return (0, self.files[path], b'') if path in self.files else (1, b'', b'')
        if 'mv ' in command and command.startswith('chmod'):
            tmp, target = command.split("'")[3], command.split("'")[5]
            self.files[target] = self.files.pop(tmp)
            return 0, b'', b''
        if words and words[0] == 'ls' and len(words) == 2:
            folder = command[4:-1]
            names = sorted({p[len(folder) + 1:].split('/')[0] for p in self.files if p.startswith(folder + '/')})
            return 0, ('\n'.join(['.', '..'] + names) + '\n').encode(), b''
        if command.startswith('uname -s'):
            return 0, b'QNX\nx86pc\n6.5.0\n', b''
        if command.startswith('test -d /opt/hmi/ID5') or command.startswith('test -e'):   # no NbtAad; removed
            return 1, b'', b''
        return 0, b'', b''

    def close(self):
        pass


# --- install, uninstall, logs through the check
unit = StandIn()
try:
    m.install(unit, lambda text: None)
    check(True, 'install: every command passed the check (%d sent)' % len(unit.sent))
except m.InstallError as exc:
    check(False, 'install: %s' % exc)
cleanup = [c for c in unit.sent if c.startswith("rm -rf '%s/slot-a/" % m.RT_DIR)]
check(cleanup == ["rm -rf '%s/slot-a/old_program'" % m.RT_DIR], "slot cleanup: only old_program, never '.' / '..': %s"
      % cleanup)
check(m.RT_DIR + '/slot-a/version' in unit.files, 'install: the slot version written')
for name, call in (('uninstall', lambda u: m.uninstall(u, lambda t: None)),
                   ('logs', lambda u: m.save_logs(u, lambda t: None, os.path.join(tempfile.mkdtemp(), 'l.zip')))):
    unit = StandIn()
    try:
        call(unit)
        check(True, '%s: every command passed the check (%d sent)' % (name, len(unit.sent)))
    except m.InstallError as exc:
        check(False, '%s: %s' % (name, exc))

# --- the dry run sends only what reads
unit = StandIn(dry_run=True)
m.install(unit, lambda text: None)
changing = [c for c in unit.sent if not m.reads_only(c)]
check(not changing and unit.sent, 'dry run: %d commands sent, all reading; nothing changing: %s'
      % (len(unit.sent), changing))
check(m.RT_DIR + '/slot-a/version' not in unit.files, 'dry run: nothing written')

# --- refused
S = m.RT_DIR + '/slot-a'
for command in ["rm -rf '%s/.'" % S, "rm -rf '%s/..'" % S, "rm -rf '%s/../..'" % S, 'rm -rf /var/opt/hmi/data/rw',
                "rm -f '/opt/sys/bin/HmiMain3D'", 'cd /tmp && rm -f x', "rm -f '%s/'*.log" % S, 'rm -rf $R',
                'slay natp', 'slay -f -Q -s TERM io-nme', "echo x > '/etc/passwd'",
                "mv '%s/a' '/opt/sys/a'" % m.RT_DIR, "cd '%s' && rm -f '../Plugins'" % m.RT_DIR, 'rm -rf .',
                "touch '/var/opt/hmi/data/rw/NbtAndroidAutoRTx'", "chmod 777 /", "mkdir -p '%s/../x'" % m.RT_DIR]:
    problem = m.refused(command)
    check(problem is not None, 'refused %-60s %s' % (command, problem))
# got through before 2026-12-11: programs not looked at, a name from ls with a quote in it (the slot cleanup), operators
# shlex returns as one run or that were quoted, command substitution, slay of a second name, a cd that did not hold
for command in ['reboot', 'dd if=/dev/zero of=/dev/hd0', "rm -rf '%s/x';reboot;'y'" % S,
                "(cd '%s');rm -rf /opt" % m.RT_DIR, 'true&&(rm -rf /opt)', 'echo x >| /etc/passwd',
                'echo x &> /etc/passwd', 'echo x >&/etc/passwd', 'cat "$(rm -rf /opt)"', 'test -e "`reboot`"',
                "rm -rf '%s/x' '&&' cat /opt" % S, 'slay natp native_service', 'slay -f -Q -s TERM natp native_service',
                "cd '%s' || rm -f 'x'" % m.RT_DIR, "(cd '%s') && rm -f 'x'" % m.RT_DIR, "cd '%s'; rm -f 'x'" % m.RT_DIR]:
    problem = m.refused(command)
    check(problem is not None, 'refused %-60s %s' % (command, problem))
for command in ["rm -rf '%s/old'" % S, "rm -f '%s/unproven'" % m.SLOT_LINK, "rm -r '%s'" % m.PLUGIN_DIR,
                'slay -f -Q -s TERM native_service', "cd '%s' && rm -f 'boot.sh' 'VERSION'" % m.RT_DIR,
                "test -f '%s/vid.dpi' || echo 100 > '%s/vid.dpi'" % (m.RT_DIR, m.RT_DIR),
                "cksum '%s/boot.sh' 2>/dev/null" % S, "cd '%s' && rm -f 'a' && rm -f 'b'" % m.RT_DIR,
                'uname -a; pidin 2>&1 | grep -e native_service', "cat '%s/logs/a$(b)`c`'" % m.RT_DIR]:
    check(m.refused(command) is None, 'allowed %s' % command)

# --- personal data in the saved zip: the logs' lines (made-up values) and what is left of them
for before, after in [
        ("[NAV] msg 0x8006 status=1 type=5 angle=-1 dist=120m '120' road='Rue de l'\u00c9glise'\n",
         "[NAV] msg 0x8006 status=1 type=5 angle=-1 dist=120m '120' road='<15 letters>'\n"),
        ("  812.345 [cluster] big arrow: type 5 (120 m), next: type 7 'Hauptstrasse'\r\n",
         "  812.345 [cluster] big arrow: type 5 (120 m), next: type 7 '<12 letters>'\r\n"),
        ('AA_WIFI_LINK_UP ssid="My "home" net" ch=36 ip=192.168.7.2',
         'AA_WIFI_LINK_UP ssid="<removed>" ch=36 ip=192.168.7.2'),
        ('AA_WIFI_PHONE_JOINED mac=a4:75:b9:01:02:03', 'AA_WIFI_PHONE_JOINED mac=a4:75:b9:xx:xx:xx'),
        ('wifi: access point "BMW 12345" up on channel 36, BSSID 02:11:22:33:44:55, WPA2-PSK (CCMP)',
         'wifi: access point "<removed>" up on channel 36, BSSID 02:11:22:xx:xx:xx, WPA2-PSK (CCMP)'),
        ('wifi: "car", channel 36, country DE (/x/wifi.conf)',
         'wifi: "<removed>", channel 36, country DE (/x/wifi.conf)'),
        ('wireless: Wi-Fi "car" (02:11:22:33:44:55), channel 36, our address fe80::11:22ff:fe33:4455; head unit',
         'wireless: Wi-Fi "<removed>" (02:11:22:xx:xx:xx), channel 36, our address fe80::<removed>; head unit'),
        ('mdns: re-announced "BMW 12345" (192.168.7.1:7000)', 'mdns: re-announced "<removed>" (192.168.7.1:7000)'),
        ('btstack: local name BMW 12345 set', 'btstack: local name BMW xxxxx set'),
        ('hostapd: wpa_passphrase=abcd1234', 'hostapd: wpa_passphrase=<removed>'),
        ('{ deviceID: "A4:75:B9:01:02:03", name: "Ana "A" B", model: "iPhone16,1" }',
         '{ deviceID: "A4:75:B9:xx:xx:xx", name: "<removed>", model: "iPhone16,1" }'),
        ('airplay: iPhone "Ana\u2019s phone" (iPhone16,1, 23A1)', 'airplay: iPhone "<removed>" (iPhone16,1, 23A1)'),
        ('[Cluster] recent calls (opened), list 0A: Ana | 0612345678; focus 1',
         '[Cluster] recent calls (opened), list 0A: <removed>; focus 1'),
        ('[Cluster] push on "dial 0612345678" (recent calls)', '[Cluster] push on "dial <removed>" (recent calls)'),
        ('[Cluster] to the iPhone: dial 0612345678', '[Cluster] to the iPhone: dial <removed>'),
        ('airplay: showUI tel:0612345678', 'airplay: showUI tel:<removed>'),
        ('call from +33612345678', 'call from <number removed>'),
        ('pair: record from the state directory (HostID 1A2B-3C)',
         'pair: record from the state directory (HostID <removed>)'),
        ('airplay: identity 1a2b-3c, key 0123456789abcdef...', 'airplay: identity <removed>'),
        ('airplay: pair-verify done: iPhone 1A2B-3C, control', 'airplay: pair-verify done: iPhone <removed>, control'),
        ('usb serial number: R5CX1234', 'usb serial number: <removed>'),
        ('pos lat=48.858370 lon=2.294481', 'pos lat=<removed> lon=<removed>'),
        ('$GPRMC,120000,A,4851.5022,N,00217.6689,E', '$GPRMC,<removed>'),
        ('VIN WBA00000000000001 read', 'VIN <VIN removed> read')]:
    out = m.scrub(before.encode())[0].decode()
    check(out == after, 'removed from %s%s' % (ascii(before.strip()), '' if out == after else ': ' + ascii(out)))
# what a report needs stays: times, versions, ids, hex dumps, BMW's part names, an empty street
for line in ["[NAV] msg 0x8006 status=1 type=5 angle=-1 dist=120m '120' road=''",
             '12345.678 0142->2020 CA/00 fkt=C03 len=6: a4 75 b9 01 02 03', 'version 2026.12.21-5901f8ab+CLEAN (slot-a)',
             '10:20:30 state=running kind=android', 'NBT_O16255A', '_ZN14CDSIConnection3addER10CDSIClient',
             'BMW NAVIG', 'ip=192.168.7.2', 'wifi: a passphrase was made',
             '[Cluster] track (new), list 0B: a song; focus 0', 'cksum 4294967295 1186884', 'dr: 0.0123456 m per tick']:
    check(m.scrub(line.encode()) == (line.encode(), {}), 'kept    %s' % line)
unit = StandIn()
unit.files = {m.RT_DIR + '/logs/capture-last.log': b"\0\0\0\0\0\0[NAV] msg 0x8006 dist=120m '120' road='Rue Fictive'\n",
              m.NATIVE_DIR + '/native.log': b'ok\n',
              m.NATIVE_DIR + '/capture-3.log': b'AA_WIFI_PHONE_JOINED mac=a4:75:b9:01:02:03\n'}
run = unit.execute
unit.execute = lambda c, *a: (0, b'BMW 12345', b'') if c.startswith(('sloginfo', 'uname -a', 'tail')) else run(c, *a)
target, said = os.path.join(tempfile.mkdtemp(), 'l.zip'), []
m.save_logs(unit, said.append, target)
with zipfile.ZipFile(target) as archive:
    files = {name: archive.read(name) for name in archive.namelist()}
check(not [n for n, d in files.items() if b'Fictive' in d or b'01:02:03' in d or b'12345' in d],
      'zip: removed from every file')
check(files[m.NATIVE_DIR[1:] + '/native.log'] == b'ok\n', 'zip: a file without personal data is unchanged')
privacy = files['privacy.txt'].decode()
check(m.RT_DIR[1:] + '/logs/capture-last.log: street name x1' in privacy and 'native.log' not in privacy,
      'zip: privacy.txt names the changed files')
check(m.tr('privacy_done') % 5 in said, 'zip: the window says how many places')

print('FAILED: %d' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
