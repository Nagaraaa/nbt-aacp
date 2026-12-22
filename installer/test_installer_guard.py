# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Valentin Radu
"""The installer's safety net (user 2026-12-07): python installer/test_installer_guard.py

A stand-in head unit (no SSH) runs the real install, uninstall and "Save diagnostic logs" with the payload in
installer/payload: every command they send must pass the check, the slot cleanup must not see '.' and '..' (the head
unit's ls lists them for root), and the dry run must send only commands that read. Then the commands the check must
refuse: the two of the 2026-12-07 slot cleanup and others outside our folders. Last the cable pulled out in the middle."""
import os
import socket
import sys
import tempfile
import types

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

# --- the cable pulled out: one message that says what to do, whatever paramiko raises
LOST = m.tr('lost').split('%s')[1]
if m.paramiko is None:   # as in CI, where this runs before paramiko is installed
    m.paramiko = types.SimpleNamespace(SSHException=type('SSHException', (Exception,), {}))


def lost(call, unit):
    """(the message, what was logged) of an action that must end with an InstallError"""
    said = []
    try:
        call(unit, said.append)
    except m.InstallError as exc:
        return str(exc), said
    except Exception as exc:
        return 'not translated: %r' % exc, said
    return 'no error', said


def save(unit, log):
    m.save_logs(unit, log, os.path.join(tempfile.mkdtemp(), 'l.zip'))


for error in (socket.timeout(), EOFError(), OSError('Socket is closed'), m.paramiko.SSHException('SSH session not active')):
    unit = StandIn()

    def cut(command, *rest, error=error, run=unit.execute):
        if command.startswith('cat > '):
            raise error
        return run(command, *rest)
    unit.execute = cut
    message, _ = lost(m.install, unit)
    check(LOST in message and '()' not in message, 'cut off, %r: %s' % (error, message))


class Cut:
    """paramiko's client, transport and channel of a connection that ends during a command: no exit status (-1)"""
    closed = eof_received = True
    active = False

    def recv_ready(self):
        return False

    def exit_status_ready(self):
        return True

    def recv_exit_status(self):
        return -1

    def is_active(self):
        return self.active

    def get_transport(self):
        return self

    def open_session(self, timeout):
        return self

    def nothing(self, *args):
        pass
    recv_stderr_ready = recv_ready
    settimeout = exec_command = shutdown_write = join = close = nothing


# the last command cut off, sent with check=False: said "removed" / "saved" before
for name, call, last, done in (('uninstall', m.uninstall, "test -e '%s'" % m.RT_DIR, m.tr('done_uninstall')),
                               ('logs', save, 'sloginfo', 'files saved')):
    unit = StandIn()
    unit.client = Cut()
    unit.execute = lambda command, *rest, unit=unit, last=last: (m.Nbt if command.startswith(last) else StandIn).execute(
        unit, command, *rest)
    message, said = lost(call, unit)
    check(LOST in message and not any(done in line for line in said), '%s, last command cut off: %s' % (name, message))
unit = StandIn()
unit.client = Cut()
unit.client.active = True
check(m.Nbt.execute(unit, 'true', b'', 1, False)[0] == -1, 'a program killed by a signal is no lost connection')

print('FAILED: %d' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
