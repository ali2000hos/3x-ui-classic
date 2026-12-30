"""Destructive fault injection only inside the disposable panel quota lab."""
from pathlib import Path
import sqlite3
import urllib.error

from quota_lab import api, arch, core_pid, login, switch_build

login()
state = 'server/xrayBuild'
initial = api(state)
assert initial['available'] and initial['running'] and initial['selected'] == 'official'
pid = core_pid()
try:
    api(state+'/quota', {})
except urllib.error.HTTPError as error:
    assert error.code == 403
else:
    raise AssertionError('missing confirmation accepted')
assert core_pid() == pid

# Simulate failure after launch, when the panel tries to persist approval.
db_path, = Path('/etc/x-ui').glob('*.db')
with sqlite3.connect(db_path) as db:
    db.execute("""CREATE TRIGGER reject_choice BEFORE INSERT ON settings
                  WHEN NEW.key = 'xrayQuotaBuildSHA256'
                  BEGIN SELECT RAISE(ABORT, 'lab persistence failure'); END""")
    try:
        switch_build('quota')
    except AssertionError as error:
        assert 'lab persistence failure' in str(error), error
    else:
        raise AssertionError('failed write reported success')
    finally:
        db.execute('DROP TRIGGER reject_choice')
assert api(state) == initial and core_pid() != pid

api('server/stopXrayService', {})
assert not switch_build('quota')['running']
assert not switch_build('official')['running']
api('server/restartXrayService', {})
assert switch_build('quota')['running']
pid = core_pid()
assert switch_build('quota')['running'] and core_pid() == pid
try:
    api('server/installXray/v26.12.22', {})
except RuntimeError as error:
    assert 'official' in str(error)
else:
    raise AssertionError('update accepted while optional build selected')
assert switch_build('official')['running']
print('PASS confirmation, automatic rollback, stopped state, idempotency, update guard, official restore')
